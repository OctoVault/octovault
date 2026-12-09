package controller

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	ctrl "sigs.k8s.io/controller-runtime"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
	"github.com/octovault/octovault/internal/apierr"
	ghclient "github.com/octovault/octovault/internal/github"
)

// failingChecker err 로 실패한다.
type failingChecker struct{ err error }

func (c failingChecker) CheckAccess(context.Context, string, string) (ghclient.AccessResult, error) {

	return ghclient.AccessResult{}, c.err
}

func failureOf(t *testing.T, err error) *syncFailure {

	t.Helper()
	var f *syncFailure
	require.ErrorAs(t, err, &f)

	return f
}

// syncFailure.Error 는 settle 과 controller-runtime 이 남기는 로그 한 줄이다. status 문구(msg)는 원인을 status 에
// 써도 되는 형태로 이미 담으므로 다시 붙이지 않고, status 에서 뺀 원본(apierr.Detail)만 한 번 덧붙인다.
// status 문구는 바뀌지 않는다.
func TestSyncFailure_ErrorNamesTheCauseOnce(t *testing.T) {

	ctx := context.Background()

	t.Run("values.yaml fetch", func(t *testing.T) {
		rec := &OctoVaultReconciler{Git: failingFetcher{err: apierr.Temporary("503 Service Unavailable",
			errors.New("GET https://140.82.112.6/repos: 503"))}}
		_, _, err := rec.tryFetch(ctx, repoAccess{})

		f := failureOf(t, err)
		assert.Equal(t, "failed to fetch values: 503 Service Unavailable", f.msg)
		assert.Equal(t,
			"FetchFailed: failed to fetch values: 503 Service Unavailable (cause: GET https://140.82.112.6/repos: 503)",
			f.Error())
	})

	t.Run("external source", func(t *testing.T) {
		cause := apierr.Temporary("ThrottlingException", errors.New("operation error: RequestID: req-123"))
		rec := &OctoVaultReconciler{AwsSM: errSource(cause)}
		doc := valuesDoc{}
		doc.Spec.Data = []valuesItem{{Key: "K", Type: "AwsSecretManager", Name: "n"}}
		_, err := rec.applyOutput(noAllowlistCtx(), &octovaultv1alpha1.OctoVault{}, doc, secretKind{}, gitRevision{}, "ns")

		f := failureOf(t, err)
		assert.Equal(t, `failed to fetch from AWS secret manager "n": ThrottlingException`, f.msg)
		assert.Equal(t, octovaultv1alpha1.ReasonAwsSecretFetchFailed+`: failed to fetch from AWS secret manager "n": `+
			`ThrottlingException (cause: operation error: RequestID: req-123)`, f.Error())
	})

	t.Run("kubernetes API rejection", func(t *testing.T) {
		err := (&OctoVaultReconciler{}).applyError(&octovaultv1alpha1.OctoVault{}, "secret",
			apierrors.NewInternalError(errors.New("etcd")))

		f := failureOf(t, err)
		assert.Equal(t, "failed to apply secret: Internal error occurred: etcd", f.msg)
		assert.Equal(t, "ApplyFailed: failed to apply secret: Internal error occurred: etcd", f.Error())
	})

	t.Run("kubernetes API unreachable", func(t *testing.T) {
		var f *syncFailure
		dialErr := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connect: connection refused")}
		_, _ = settle(ctx, ctrl.Result{}, fmt.Errorf("get configmap: %w", dialErr), time.Minute,
			recordOnly(func(got *syncFailure) { f = got }))

		require.NotNil(t, f)
		assert.Equal(t, "kubernetes API request failed: network error", f.msg)
		assert.Equal(t, "ReconcileError: kubernetes API request failed: network error (cause: get configmap: dial "+
			"tcp: connect: connection refused)", f.Error())
		assert.ErrorIs(t, f, dialErr, "the cause stays inspectable")
	})

	t.Run("access check", func(t *testing.T) {
		raw := fmt.Errorf("Get https://140.82.112.5/orgs/acme: %w", context.DeadlineExceeded)
		te := &ghclient.AccessCheckError{Subject: "organization", Owner: "acme", Cause: "timeout",
			Err: apierr.Transport(raw), RetryAfter: time.Minute}
		r := &OctoRepositoryReconciler{Checker: failingChecker{err: te}}
		_, err := r.checkAccess(ctx, &octovaultv1alpha1.OctoRepository{}, "pwd")

		f := failureOf(t, err)
		assert.Equal(t, `cannot verify organization "acme": timeout`, f.msg)
		assert.Equal(t, `AccessCheckFailed: cannot verify organization "acme": timeout (cause: Get `+
			`https://140.82.112.5/orgs/acme: context deadline exceeded)`, f.Error())
	})
}

// 이전 대상 여러 개를 정리하다 각각 실패하면 status 는 요약을, 로그는 각 실패의 원본을 남긴다.
func TestKubeCause_SummarizesForStatusAndKeepsTheRawForLogs(t *testing.T) {

	dial := func(ip string) error {
		return &net.OpError{Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: net.ParseIP(ip), Port: 443},
			Err: errors.New("connection refused")}
	}

	a, b := kubeCause(dial("10.0.0.1")), kubeCause(dial("10.0.0.2"))
	assert.Equal(t, "kubernetes API request failed: network error", a.Error())
	assert.Equal(t, a.Error(), b.Error(), "the status text does not depend on the address")

	rejected := apierrors.NewForbidden(schema.GroupResource{Resource: "configmaps"}, "x", errors.New("quota"))
	assert.Equal(t, rejected, kubeCause(rejected), "an API server rejection is already safe for status")

	f := failureOf(t, kubeFailure("StaleTargetCleanupFailed", "m", errors.Join(a, b)))
	assert.Equal(t, "StaleTargetCleanupFailed: m (cause: dial tcp 10.0.0.1:443: connection refused; dial tcp "+
		"10.0.0.2:443: connection refused)", f.Error())
}
