package controller

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
	ghclient "github.com/octovault/octovault/internal/github"
)

func TestSpecOrRequestChanged(t *testing.T) {

	obj := func(gen int64, requested string) *octovaultv1alpha1.OctoVault {

		o := &octovaultv1alpha1.OctoVault{ObjectMeta: metav1.ObjectMeta{Name: "ov", Generation: gen}}
		if requested != "" {

			o.Annotations = map[string]string{octovaultv1alpha1.ReconcileRequestAnnotation: requested}
		}

		return o
	}
	p := specOrRequestChanged()
	update := func(old, cur *octovaultv1alpha1.OctoVault) bool {

		return p.Update(event.UpdateEvent{ObjectOld: old, ObjectNew: cur})
	}

	assert.True(t, update(obj(1, ""), obj(2, "")), "a spec change reconciles")
	assert.True(t, update(obj(1, ""), obj(1, "1")), "a new request reconciles")
	assert.True(t, update(obj(1, "1"), obj(1, "2")), "a changed request reconciles")
	assert.False(t, update(obj(1, "1"), obj(1, "1")), "status writes and other metadata changes do not")
	assert.False(t, update(obj(1, "1"), obj(1, "")), "removing the request does not")
	assert.True(t, p.Create(event.CreateEvent{Object: obj(1, "")}))
}

func TestOctoVault_RecordsHandledReconcileRequest(t *testing.T) {

	ctx := context.Background()
	const path = "values/request.yaml"
	fx := newFixture(t, withValues(path, sampleConfigMapYAML))
	rec, cl, ov := fx.rec, fx.cl, fx.ov
	key := client.ObjectKeyFromObject(ov)

	var current octovaultv1alpha1.OctoVault
	for _, requested := range []string{"1700000000", "1700000060"} {
		require.NoError(t, cl.Get(ctx, key, &current))
		current.Annotations = map[string]string{octovaultv1alpha1.ReconcileRequestAnnotation: requested}
		require.NoError(t, cl.Update(ctx, &current))

		_, err := rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		require.NoError(t, err)

		require.NoError(t, cl.Get(ctx, key, &current))
		assert.Equal(t, requested, current.Status.LastHandledReconcileAt)
	}
}

func TestOctoRepository_RecordsHandledReconcileRequest(t *testing.T) {

	ctx := context.Background()
	fx := newFixture(t,
		withoutOctoVault(),
		withoutCredentials(),
		withOrganization("octovault"), // 실패한 reconcile 도 요청을 처리한 것이다.
		withRepository(func(r *octovaultv1alpha1.OctoRepository) {
			r.Annotations = map[string]string{octovaultv1alpha1.ReconcileRequestAnnotation: "1700000000"}
		}),
	)
	cl, r := fx.cl, fx.repo

	_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: "orepo"}})
	require.NoError(t, err)

	var got octovaultv1alpha1.OctoRepository
	require.NoError(t, cl.Get(ctx, client.ObjectKey{Name: "orepo"}, &got))
	assert.Equal(t, "1700000000", got.Status.LastHandledReconcileAt)
	assert.Equal(t, octovaultv1alpha1.OctoRepoPhaseFailed, got.Status.Phase)
}

// 결과 없이 곧 다시 시도하는 회차(같은 토큰의 차례를 기다리다 GitHub 를 부르지 않음)는 요청을 처리한 것이 아니다.
// 처리했다고 남기면 값이 같아지기를 기다린 스크립트가 아직 이전 결과인 Ready 를 읽는다. 요청은 결과를 남기는 다음
// 회차가 그 결과와 함께 처리한다.
func TestOctoVault_SilentRetryDoesNotHandleTheRequest(t *testing.T) {

	ctx := context.Background()
	const path = "values/request.yaml"
	fx := newFixture(t, withValues(path, sampleConfigMapYAML))
	key := client.ObjectKeyFromObject(fx.ov)

	var current octovaultv1alpha1.OctoVault
	require.NoError(t, fx.cl.Get(ctx, key, &current))
	current.Annotations = map[string]string{octovaultv1alpha1.ReconcileRequestAnnotation: "1700000000"}
	require.NoError(t, fx.cl.Update(ctx, &current))

	git := fx.rec.Git
	fx.rec.Git = failingFetcher{err: fmt.Errorf("commit lookup: %w", ghclient.ErrTokenBusy)}
	res, err := fx.rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
	require.NoError(t, err)
	require.Positive(t, res.RequeueAfter, "retried shortly")

	require.NoError(t, fx.cl.Get(ctx, key, &current))
	assert.Empty(t, current.Status.LastHandledReconcileAt, "nothing was synced for the request yet")

	fx.rec.Git = git
	_, err = fx.rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
	require.NoError(t, err)

	require.NoError(t, fx.cl.Get(ctx, key, &current))
	assert.Equal(t, "1700000000", current.Status.LastHandledReconcileAt)
	assert.Equal(t, octovaultv1alpha1.OVPhaseSynced, current.Status.Phase, "recorded together with the outcome")
}

func TestOctoRepository_SilentRetryDoesNotHandleTheRequest(t *testing.T) {

	ctx := context.Background()
	fx := newFixture(t,
		withoutOctoVault(),
		withRepository(func(r *octovaultv1alpha1.OctoRepository) {
			r.Annotations = map[string]string{octovaultv1alpha1.ReconcileRequestAnnotation: "1700000000"}
		}),
	)
	key := client.ObjectKey{Name: "orepo"}

	checker := fx.repo.Checker
	fx.repo.Checker = failingChecker{err: ghclient.ErrTokenBusy}
	_, err := fx.repo.Reconcile(ctx, reconcile.Request{NamespacedName: key})
	require.NoError(t, err)

	var got octovaultv1alpha1.OctoRepository
	require.NoError(t, fx.cl.Get(ctx, key, &got))
	assert.Empty(t, got.Status.LastHandledReconcileAt)

	fx.repo.Checker = checker
	_, err = fx.repo.Reconcile(ctx, reconcile.Request{NamespacedName: key})
	require.NoError(t, err)

	require.NoError(t, fx.cl.Get(ctx, key, &got))
	assert.Equal(t, "1700000000", got.Status.LastHandledReconcileAt)
}
