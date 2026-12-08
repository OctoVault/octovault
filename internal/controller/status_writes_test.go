package controller

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/go-logr/logr/funcr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/tools/events"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	ctrl "sigs.k8s.io/controller-runtime"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

var (
	errConflict  = apierrors.NewConflict(schema.GroupResource{Resource: "x"}, "x", errors.New("stale"))
	errForbidden = apierrors.NewForbidden(schema.GroupResource{Resource: "x"}, "x", errors.New("no RBAC"))
)

// 에러로 끝난 reconcile 은 5s 부터 두 배씩, poll 주기를 넘지 않게 다시 시도한다. controller-runtime 기본값(5ms 부터)
// 이면 처음 몇 초 사이에 reconcile 과 그 안의 GitHub/AWS 호출이 수십 번 돈다.
func TestRateLimiter_StartsAtSecondsAndCapsAtPoll(t *testing.T) {

	rl := newRateLimiter(func(reconcile.Request) time.Duration { return 5 * time.Minute })
	req := reconcile.Request{NamespacedName: client.ObjectKey{Namespace: "ns", Name: "ov"}}

	got := make([]time.Duration, 0, 8)
	for range 8 {
		got = append(got, rl.When(req))
	}

	assert.Equal(t, []time.Duration{
		5 * time.Second, 10 * time.Second, 20 * time.Second, 40 * time.Second,
		80 * time.Second, 160 * time.Second, 5 * time.Minute, 5 * time.Minute,
	}, got)

	other := reconcile.Request{NamespacedName: client.ObjectKey{Namespace: "ns", Name: "other"}}
	assert.Equal(t, ErrorRetryBaseInterval, rl.When(other), "each object has its own backoff")

	rl.Forget(req)
	assert.Equal(t, ErrorRetryBaseInterval, rl.When(req), "a successful reconcile resets the backoff")
}

// 재시도 간격의 상한은 객체마다 그 객체의 poll 주기다. 하나의 전역 상한(기본 poll)을 쓰면 pollInterval 이 긴
// 객체가 오래 가는 장애 동안 자기 poll 보다 자주 GitHub/외부 소스를 부르고, 짧은 객체는 poll 보다 늦게 다시 본다.
func TestRateLimiter_CapsAtEachObjectsPollInterval(t *testing.T) {

	long := reconcile.Request{NamespacedName: client.ObjectKey{Namespace: "ns", Name: "hourly"}}
	short := reconcile.Request{NamespacedName: client.ObjectKey{Namespace: "ns", Name: "fast"}}
	rec := &OctoVaultReconciler{}
	rec.states.update(long.NamespacedName, "", func(s *objectState) { s.pollInterval = time.Hour })
	rec.states.update(short.NamespacedName, "", func(s *objectState) { s.pollInterval = 30 * time.Second })
	rl := rec.controllerOptions().RateLimiter

	var lastLong, lastShort time.Duration
	for range 20 {
		lastLong = rl.When(long)
		lastShort = rl.When(short)
	}

	assert.Equal(t, time.Hour, lastLong, "a 1h poll interval caps retries at 1h, not at the default poll")
	assert.Equal(t, 30*time.Second, lastShort)

	unknown := reconcile.Request{NamespacedName: client.ObjectKey{Namespace: "ns", Name: "new"}}
	var lastUnknown time.Duration
	for range 20 {
		lastUnknown = rl.When(unknown)
	}
	assert.Equal(t, DefaultPollInterval, lastUnknown, "an object not reconciled yet uses the default poll interval")
}

// 실패는 시도마다 한 번 로그로 남는다. TerminalError 는 err 를 돌려주지 않아 controller-runtime 이 남기지
// 않으므로 settle 이 남기고, 일시적 실패는 controller-runtime 이 남기므로 settle 은 남기지 않는다.
func TestSettle_LogsTerminalFailuresOnly(t *testing.T) {

	var lines []string
	ctx := logf.IntoContext(context.Background(), funcr.New(func(prefix, args string) {
		lines = append(lines, args)
	}, funcr.Options{}))
	noop := func(*syncFailure) {}

	_, err := settle(ctx, ctrl.Result{}, permanentFailure("ApplyFailed", "invalid configmap"), time.Minute, noop)
	require.NoError(t, err)
	require.Len(t, lines, 1)
	assert.Contains(t, lines[0], "invalid configmap")

	lines = nil
	_, err = settle(ctx, ctrl.Result{}, errConflict, time.Minute, noop)
	require.Error(t, err)
	assert.Empty(t, lines, "controller-runtime logs returned errors")
}

func TestControllerOptions_UseTheRateLimiter(t *testing.T) {

	req := reconcile.Request{NamespacedName: client.ObjectKey{Namespace: "ns", Name: "x"}}

	ovOpts := (&OctoVaultReconciler{}).controllerOptions()
	require.NotNil(t, ovOpts.RateLimiter)
	assert.Equal(t, ErrorRetryBaseInterval, ovOpts.RateLimiter.When(req))
	assert.Equal(t, 1, ovOpts.MaxConcurrentReconciles)

	repoOpts := (&OctoRepositoryReconciler{Workers: 3}).controllerOptions()
	require.NotNil(t, repoOpts.RateLimiter)
	assert.Equal(t, ErrorRetryBaseInterval, repoOpts.RateLimiter.When(req))
	assert.Equal(t, 3, repoOpts.MaxConcurrentReconciles)

	var last time.Duration
	for range 20 {
		last = repoOpts.RateLimiter.When(req)
	}
	assert.Equal(t, DefaultCredentialRecheckInterval, last, "OctoRepository retries never wait longer than its recheck interval")
}

func TestSettle(t *testing.T) {

	poll := 5 * time.Minute
	var recorded []string
	recordFailure := func(f *syncFailure) { recorded = append(recorded, f.reason+": "+f.msg) }

	t.Run("permanent failures are recorded and polled, not retried", func(t *testing.T) {
		recorded = nil
		res, err := settle(context.Background(), ctrl.Result{}, permanentFailure("FetchFailed", "boom"), poll, recordFailure)
		require.NoError(t, err, "returning the error would make controller-runtime drop the poll requeue")
		assertRequeueAfter(t, poll, res.RequeueAfter)
		assert.Equal(t, []string{"FetchFailed: boom"}, recorded)
	})

	t.Run("retryAfter overrides the poll interval", func(t *testing.T) {
		recorded = nil
		f := &syncFailure{reason: "RateLimited", msg: "wait", retryAfter: time.Minute}
		res, err := settle(context.Background(), ctrl.Result{}, reconcile.TerminalError(f), poll, recordFailure)
		require.NoError(t, err)
		assertRequeueAfter(t, time.Minute, res.RequeueAfter)
		assert.Equal(t, []string{"RateLimited: wait"}, recorded)
	})

	t.Run("transient failures are recorded and returned", func(t *testing.T) {
		recorded = nil
		cause := apierrors.NewInternalError(errors.New("etcd"))
		_, err := settle(context.Background(), ctrl.Result{}, &syncFailure{reason: "ApplyFailed", msg: "x", err: cause}, poll, recordFailure)
		require.ErrorIs(t, err, cause)
		assert.Equal(t, []string{"ApplyFailed: x"}, recorded)
	})

	t.Run("unclassified errors are returned and recorded as temporary", func(t *testing.T) {
		recorded = nil
		var got *syncFailure
		_, err := settle(context.Background(), ctrl.Result{}, errConflict, poll, func(f *syncFailure) { got = f })
		require.ErrorIs(t, err, errConflict)
		require.NotNil(t, got, "a failure only in the logs leaves the previous Ready=True in place")
		assert.Equal(t, octovaultv1alpha1.ReasonReconcileError, got.reason)
		assert.True(t, got.temporary)
		assert.Equal(t, errConflict.Error(), got.msg)
	})

	t.Run("network errors are summarized so the message stays the same between attempts", func(t *testing.T) {
		var got *syncFailure
		dialErr := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connect: connection refused")}
		_, err := settle(context.Background(), ctrl.Result{}, fmt.Errorf("get configmap: %w", dialErr), poll, func(f *syncFailure) { got = f })
		require.Error(t, err)
		require.NotNil(t, got)
		assert.Equal(t, "kubernetes API request failed: network error", got.msg)
	})

	t.Run("silent retries and cancellation are not recorded", func(t *testing.T) {
		recorded = nil
		_, err := settle(context.Background(), ctrl.Result{}, silentRetry{err: errConflict}, poll, recordFailure)
		require.ErrorIs(t, err, errConflict)
		_, err = settle(context.Background(), ctrl.Result{}, context.Canceled, poll, recordFailure)
		require.ErrorIs(t, err, context.Canceled)
		assert.Empty(t, recorded)
	})

	t.Run("success passes through", func(t *testing.T) {
		recorded = nil
		res, err := settle(context.Background(), ctrl.Result{RequeueAfter: poll}, nil, poll, recordFailure)
		require.NoError(t, err)
		assertRequeueAfter(t, poll, res.RequeueAfter)
		assert.Empty(t, recorded)
	})
}

// OctoVault 도 status 기록이 실패하면 poll 주기까지 기다리지 않는다. 에러를 돌려 rate limiter 가 곧 다시 시도하고,
// 기록하지 못한 상태를 Synced 이벤트로 알리지 않는다.
func TestOctoVault_StatusWriteFailure_IsReturned(t *testing.T) {

	for _, tc := range []struct {
		name string
		err  error
	}{
		{name: "conflict", err: errConflict},
		{name: "forbidden", err: errForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			const path = "values/status.yaml"

			rec, cl, ov := newUpdateMetaReconciler(t, path, &staticFetcher{files: map[string][]byte{path: sampleConfigMapYAML}, rev: "rev1"})
			recorder := events.NewFakeRecorder(64)
			rec.Recorder = recorder
			rec.Client = interceptor.NewClient(cl.(client.WithWatch), interceptor.Funcs{
				SubResourcePatch: func(ctx context.Context, c client.Client, sub string, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
					return tc.err
				},
			})

			res, err := rec.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace}})
			require.ErrorIs(t, err, tc.err)
			assert.Zero(t, res)
			assert.Zero(t, drainSyncedEvents(recorder), "no event may claim a status that was not written")
		})
	}
}

// OctoRepository 에서 conflict 가 아닌 status 기록 실패도 에러로 돌려 rate limiter 간격으로 다시 시도한다.
func TestOctoRepository_NonConflictStatusWriteFailure_IsReturned(t *testing.T) {

	ctx := context.Background()
	scheme := schemeForRepoTests(t)
	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{LabelRepo: LabelRepoTrue}, Name: "creds", Namespace: "devops"},
		Data:       map[string][]byte{"password": []byte("dummy")},
	}
	orepo := &octovaultv1alpha1.OctoRepository{
		ObjectMeta: metav1.ObjectMeta{Name: "orepo"},
		Spec: octovaultv1alpha1.OctoRepositorySpec{
			Organization:   "github.com/octovault",
			CredentialsRef: octovaultv1alpha1.NamespacedObjectRef{Name: "creds", Namespace: "devops"},
		},
	}

	cl := fake.NewClientBuilder().
		WithScheme(scheme).
		WithStatusSubresource(&octovaultv1alpha1.OctoRepository{}).
		WithObjects(sec, orepo).
		WithInterceptorFuncs(interceptor.Funcs{
			SubResourcePatch: func(ctx context.Context, c client.Client, sub string, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
				return errForbidden
			},
		}).
		Build()

	r := &OctoRepositoryReconciler{Client: cl, Scheme: scheme, Recorder: events.NewFakeRecorder(64), Checker: deniedChecker{}}

	_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: "orepo"}})
	require.ErrorIs(t, err, errForbidden)
}

// status 는 resourceVersion 을 함께 보내 쓴다. 오래된 캐시로 계산한 상태는 conflict 로 거부된다.
func TestPatchStatus_UsesOptimisticLock(t *testing.T) {

	ctx := context.Background()
	scheme := schemeForRepoTests(t)
	orepo := &octovaultv1alpha1.OctoRepository{ObjectMeta: metav1.ObjectMeta{Name: "orepo"}}
	cl := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(orepo).WithObjects(orepo).Build()

	var stale octovaultv1alpha1.OctoRepository
	require.NoError(t, cl.Get(ctx, client.ObjectKey{Name: "orepo"}, &stale))

	fresh := stale.DeepCopy()
	fresh.Status.Phase = "Synced"
	require.NoError(t, patchStatus(ctx, cl, stale.DeepCopy(), fresh))

	before := stale.DeepCopy()
	stale.Status.Phase = "Failed"
	err := patchStatus(ctx, cl, before, &stale)
	require.True(t, apierrors.IsConflict(err), "got %v", err)
}

// 다음 reconcile 까지의 시간은 객체마다 조금씩 어긋나야 한다. 모두 같은 주기로 돌면 같은 PAT 를 쓰는 OctoVault 들이
// 매 주기 같은 순간에 GitHub 를 부른다. 리셋 시각보다 일찍 부르지 않도록 jitter 는 더하기만 한다.
func TestSettle_JittersRequeue(t *testing.T) {

	seen := map[time.Duration]bool{}
	for range 50 {

		res, err := settle(context.Background(), ctrl.Result{RequeueAfter: DefaultPollInterval}, nil, DefaultPollInterval, func(*syncFailure) {})
		require.NoError(t, err)
		assertRequeueAfter(t, DefaultPollInterval, res.RequeueAfter)
		seen[res.RequeueAfter] = true

		limited := reconcile.TerminalError(&syncFailure{reason: "RateLimited", msg: "m", retryAfter: time.Minute})
		res, err = settle(context.Background(), ctrl.Result{}, limited, DefaultPollInterval, func(*syncFailure) {})
		require.NoError(t, err)
		assertRequeueAfter(t, time.Minute, res.RequeueAfter, "never earlier than the rate limit reset")
	}

	assert.Greater(t, len(seen), 1, "requeues must not all land on the same instant")

	res, _ := settle(context.Background(), ctrl.Result{}, nil, DefaultPollInterval, func(*syncFailure) {})
	assert.Zero(t, res.RequeueAfter, "no requeue stays no requeue")
}
