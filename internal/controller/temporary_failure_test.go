package controller

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
	"github.com/octovault/octovault/internal/apierr"
	ghclient "github.com/octovault/octovault/internal/github"
)

// failingFetcher err 로 실패한다.
type failingFetcher struct{ err error }

func (f failingFetcher) Fetch(context.Context, ghclient.ContentRef, string) ([]byte, string, error) {

	return nil, "", f.err
}

// 일시적 실패(5xx, 네트워크)는 대상이 낡았다는 뜻이 아니다. Ready=Unknown 으로 남기고 phase 와
// observedGeneration 은 그대로 둔다. 실패로 바뀔 때 Warning 이벤트를 한 번 남긴다. 고쳐야 하는 실패는
// 이전처럼 Ready=False, phase Failed 다.
func TestOctoVault_TemporaryFailureIsReadyUnknown(t *testing.T) {

	ctx := context.Background()
	const path = "values/temporary.yaml"
	fx := newFixture(t, withValues(path, sampleConfigMapYAML))
	rec, cl, ov := fx.rec, fx.cl, fx.ov
	key := client.ObjectKeyFromObject(ov)

	reconcileOnce := func() octovaultv1alpha1.OctoVault {

		_, err := rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		require.NoError(t, err)

		var got octovaultv1alpha1.OctoVault
		require.NoError(t, cl.Get(ctx, key, &got))

		return got
	}

	synced := reconcileOnce()
	require.Equal(t, octovaultv1alpha1.OVPhaseSynced, synced.Status.Phase)
	drainEvents(rec.Recorder)

	var cur octovaultv1alpha1.OctoVault
	require.NoError(t, cl.Get(ctx, key, &cur))
	cur.Spec.PollInterval = "10m"
	require.NoError(t, cl.Update(ctx, &cur))

	rec.Git = failingFetcher{err: apierr.Temporary(apierr.StatusMessage(503), errors.New("upstream"))}
	for range 2 {
		got := reconcileOnce()
		ready := meta.FindStatusCondition(got.Status.Conditions, CondReady)
		require.NotNil(t, ready)
		assert.Equal(t, metav1.ConditionUnknown, ready.Status)
		assert.Equal(t, "FetchFailed", ready.Reason)
		assert.Equal(t, octovaultv1alpha1.OVPhaseSynced, got.Status.Phase, "the target still holds the last synced values")
		assert.Equal(t, synced.Status.ObservedGeneration, got.Status.ObservedGeneration, "the new spec was not processed")
	}
	assert.Equal(t, 1, countEvents(drainEvents(rec.Recorder), "Warning FetchFailed"), "the same failure is reported once")

	rec.Git = failingFetcher{err: apierr.New("404 Not Found", nil)}
	got := reconcileOnce()
	ready := meta.FindStatusCondition(got.Status.Conditions, CondReady)
	require.NotNil(t, ready)
	assert.Equal(t, metav1.ConditionFalse, ready.Status)
	assert.Equal(t, octovaultv1alpha1.OVPhaseFailed, got.Status.Phase)
	assert.Equal(t, got.Generation, got.Status.ObservedGeneration)
}
