package controller

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/client-go/tools/events"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

// 재시도해도 같은 이유로 거부되는 적용 실패를 백오프로 재시도하면 매번 GitHub 과 외부 소스를 다시 조회한다.
// 그런 실패는 상태에 남기고 poll 주기로 물러나야 한다.

func TestValidateDataKeys_RejectsInvalidConfigMapKey(t *testing.T) {

	for _, k := range []string{"a/b", "a b", "..", "-é"} {

		f := validateDataKeys([]valuesItem{{Key: k}})
		require.NotNil(t, f, "key %q", k)
		assert.Equal(t, "InvalidData", f.reason)
		assert.Contains(t, f.msg, k)
	}

	assert.Nil(t, validateDataKeys([]valuesItem{{Key: "app.properties"}, {Key: "DB_PASSWORD"}, {Key: "-a_b.c"}}))
}

func TestOctoVault_InvalidKey_BacksOffWithoutApply(t *testing.T) {

	for _, typ := range []string{"ConfigMap", "Secret"} {
		t.Run(typ, func(t *testing.T) {

			ctx := context.Background()
			const path = "values/invalid-key.yaml"
			yaml := []byte("metadata:\n  type: " + typ + "\nspec:\n  data:\n    - key: a/b\n      value: x\n")

			fx := newFixture(t, withValues(path, yaml))
			rec, cl, ov := fx.rec, fx.cl, fx.ov
			writes := 0
			rec.Client = interceptor.NewClient(cl.(client.WithWatch), interceptor.Funcs{
				Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {

					writes++
					return c.Create(ctx, obj, opts...)
				},
			})
			key := client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace}

			res, err := rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			require.NoError(t, err)
			assertRequeueAfter(t, DefaultPollInterval, res.RequeueAfter)
			assert.Zero(t, writes, "an invalid key must not reach the API server")

			var updated octovaultv1alpha1.OctoVault
			require.NoError(t, cl.Get(ctx, key, &updated))
			cond := meta.FindStatusCondition(updated.Status.Conditions, CondReady)
			require.NotNil(t, cond)
			assert.Equal(t, "InvalidData", cond.Reason)
			assert.Contains(t, updated.Status.Message, `"a/b"`)
		})
	}
}

func TestOctoVault_ApplyError_PermanentBacksOff_TransientRetries(t *testing.T) {

	gr := schema.GroupResource{Resource: "configmaps"}
	cases := []struct {
		name      string
		err       error
		permanent bool
	}{
		{name: "Invalid", permanent: true, err: apierrors.NewInvalid(schema.GroupKind{Kind: "ConfigMap"}, "target",
			field.ErrorList{field.TooLong(field.NewPath("data"), "", 1048576)})},
		// 403 은 RBAC 뿐 아니라 quota 초과, 네임스페이스 준비 전 같은 저절로 풀리는 상태에서도 난다.
		{name: "Forbidden", err: apierrors.NewForbidden(gr, "target", errors.New("no create permission"))},
		{name: "ForbiddenQuota", err: apierrors.NewForbidden(gr, "target",
			errors.New("exceeded quota: q, requested: configmaps=1, used: configmaps=10, limited: configmaps=10"))},
		{name: "BadRequest", permanent: true, err: apierrors.NewBadRequest("bad")},
		{name: "TooLarge", permanent: true, err: apierrors.NewRequestEntityTooLargeError("too large")},
		{name: "ServerTimeout", err: apierrors.NewServerTimeout(gr, "create", 1)},
		{name: "InternalError", err: apierrors.NewInternalError(errors.New("etcd unavailable"))},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {

			ctx := context.Background()
			const path = "values/apply-error.yaml"

			fx := newFixture(t, withValues(path, sampleConfigMapYAML))
			rec, cl, ov := fx.rec, fx.cl, fx.ov
			rec.Client = interceptor.NewClient(cl.(client.WithWatch), interceptor.Funcs{
				Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
					if _, ok := obj.(*corev1.ConfigMap); ok {

						return tc.err
					}

					return c.Create(ctx, obj, opts...)
				},
			})
			key := client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace}

			res, err := rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			if tc.permanent {

				require.NoError(t, err)
				assertRequeueAfter(t, DefaultPollInterval, res.RequeueAfter)
			} else {

				require.Error(t, err, "transient errors keep the controller-runtime backoff")
			}

			var updated octovaultv1alpha1.OctoVault
			require.NoError(t, cl.Get(ctx, key, &updated))
			cond := meta.FindStatusCondition(updated.Status.Conditions, CondReady)
			require.NotNil(t, cond)
			assert.Equal(t, "ApplyFailed", cond.Reason)
		})
	}
}

// 연속 conflict 를 세는 값은 conflict 가 아닌 실패에도 끊겨야 한다. 남아 있으면 한참 뒤의 conflict 하나가
// 이전 conflict 들과 이어진 것으로 세어져, 조용한 재시도 없이 곧바로 ApplyFailed 가 된다.
func TestOctoVault_ApplyError_NonConflictResetsConflictCount(t *testing.T) {

	ctx := context.Background()
	const path = "values/apply-error.yaml"
	gr := schema.GroupResource{Resource: "configmaps"}

	fx := newFixture(t, withValues(path, sampleConfigMapYAML))
	rec, cl, ov := fx.rec, fx.cl, fx.ov
	var next error
	rec.Client = interceptor.NewClient(cl.(client.WithWatch), interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if _, ok := obj.(*corev1.ConfigMap); ok {

				return next
			}

			return c.Create(ctx, obj, opts...)
		},
	})
	key := client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace}
	conflict := apierrors.NewConflict(gr, "target", errors.New("modified"))
	invalid := apierrors.NewBadRequest("bad")

	readyMessage := func() string {

		var updated octovaultv1alpha1.OctoVault
		require.NoError(t, cl.Get(ctx, key, &updated))
		if cond := meta.FindStatusCondition(updated.Status.Conditions, CondReady); cond != nil {

			return cond.Message
		}

		return ""
	}

	for range maxSilentTargetConflicts {
		next = conflict
		_, err := rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		require.Error(t, err)
		require.NotContains(t, readyMessage(), "cannot be fulfilled", "a tolerated conflict must not be recorded")
	}

	next = invalid
	_, err := rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
	require.NoError(t, err)

	next = conflict
	_, err = rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
	require.Error(t, err)
	assert.NotContains(t, readyMessage(), "cannot be fulfilled",
		"the conflict after a non-conflict failure is the first of a new run")
}

// 대상 쓰기의 conflict 가 계속되면(다른 주체가 대상을 계속 고침) 조용한 재시도를 멈추고 ApplyFailed 로 드러낸다.
func TestOctoVault_ApplyError_PersistentConflictBecomesApplyFailed(t *testing.T) {

	ctx := context.Background()
	const path = "values/apply-error.yaml"

	fx := newFixture(t, withValues(path, sampleConfigMapYAML))
	rec, cl, ov := fx.rec, fx.cl, fx.ov
	key := client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace}
	_, err := rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
	require.NoError(t, err)

	changedValues := []byte("metadata:\n  type: ConfigMap\nspec:\n  data:\n    - key: k\n      value: changed\n")
	rec.Git = &staticFetcher{files: map[string][]byte{path: changedValues}, rev: "rev2"}
	conflict := apierrors.NewConflict(schema.GroupResource{Resource: "configmaps"}, "target", errors.New("modified"))
	rec.Client = interceptor.NewClient(cl.(client.WithWatch), interceptor.Funcs{
		Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch,
			opts ...client.PatchOption) error {
			if _, ok := obj.(*octovaultv1alpha1.OctoVault); ok {

				return c.Patch(ctx, obj, patch, opts...)
			}

			return conflict
		},
	})

	for range maxSilentTargetConflicts {
		_, err := rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		require.Error(t, err)
	}

	_, err = rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
	require.Error(t, err)

	var updated octovaultv1alpha1.OctoVault
	require.NoError(t, cl.Get(ctx, key, &updated))
	cond := meta.FindStatusCondition(updated.Status.Conditions, CondReady)
	require.NotNil(t, cond)
	assert.Equal(t, "ApplyFailed", cond.Reason)
}

// 이전 대상을 지우는 쓰기(종류 전환 뒤 deleteStaleTarget 의 UID 전제 조건, 이름 변경 뒤 releaseRenamedTargets 의
// optimistic lock)도 대상 쓰기다. 그 conflict(그사이 다른 주체가 대상을 고침)는 적용의 conflict 와 같은 규칙으로 몇
// 번은 조용히 다시 시도하고, 계속되면 StaleTargetCleanupFailed 로 드러낸다. 곧바로 실패로 남기면 한 번의 경합으로
// Ready 가 Unknown 으로 바뀌고 Warning 이벤트가 남는다. 조용히 다시 시도하는 회차는 상태도 이벤트도 남기지 않는다.
// 새 종류의 대상은 이미 적용했지만, 정리가 끝나지 않은 동기화를 Synced 로 알리면 안 된다.
func TestOctoVault_CleanupConflict_FollowsTheTargetConflictRule(t *testing.T) {

	ctx := context.Background()
	const path = "values/type-switch.yaml"
	fx := newFixture(t, withValues(path, sampleConfigMapYAML))
	rec, cl, ov := fx.rec, fx.cl, fx.ov
	key := client.ObjectKeyFromObject(ov)
	_, err := rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
	require.NoError(t, err)

	var current octovaultv1alpha1.OctoVault
	require.NoError(t, cl.Get(ctx, key, &current))
	require.Equal(t, "ConfigMap", current.Status.ResolvedType)
	statusBefore := current.Status
	recorder := rec.Recorder.(*events.FakeRecorder)
	eventsBefore := len(recorder.Events)

	rec.Git = &staticFetcher{files: map[string][]byte{path: []byte(
		"metadata:\n  type: Secret\nspec:\n  data:\n    - key: k\n      value: v\n")}, rev: "rev2"}
	conflict := apierrors.NewConflict(schema.GroupResource{Resource: "configmaps"}, ov.Spec.TargetName,
		errors.New("the object has been modified"))
	rec.Client = interceptor.NewClient(cl.(client.WithWatch), interceptor.Funcs{
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			if _, ok := obj.(*corev1.ConfigMap); ok {

				return conflict
			}

			return c.Delete(ctx, obj, opts...)
		},
	})

	readyReason := func() string {

		var updated octovaultv1alpha1.OctoVault
		require.NoError(t, cl.Get(ctx, key, &updated))
		if cond := meta.FindStatusCondition(updated.Status.Conditions, CondReady); cond != nil {

			return cond.Reason
		}

		return ""
	}

	for range maxSilentTargetConflicts {
		_, err := rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		require.Error(t, err)
		require.True(t, apierrors.IsConflict(err))

		var got octovaultv1alpha1.OctoVault
		require.NoError(t, cl.Get(ctx, key, &got))
		require.Equal(t, statusBefore, got.Status, "a pass without a result leaves the status as it was read")
		require.Len(t, recorder.Events, eventsBefore, "and records no event")
	}

	_, err = rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
	require.Error(t, err)
	assert.Equal(t, octovaultv1alpha1.ReasonStaleTargetCleanupFailed, readyReason())
}

func TestOnlyConflicts(t *testing.T) {

	conflict := apierrors.NewConflict(schema.GroupResource{Resource: "configmaps"}, "x", errors.New("modified"))
	internal := apierrors.NewInternalError(errors.New("etcd"))

	assert.True(t, onlyConflicts(conflict))
	assert.True(t, onlyConflicts(errors.Join(conflict, conflict)))
	assert.False(t, onlyConflicts(errors.Join(conflict, internal)), "another failure must surface")
	assert.False(t, onlyConflicts(internal))
	assert.False(t, onlyConflicts(errors.Join()))
	assert.False(t, onlyConflicts(fmt.Errorf("cleanup: %w", errors.Join(conflict, internal))),
		"a join under a wrapper is still walked")
	assert.False(t, onlyConflicts(silentRetry{err: errors.Join(internal, conflict)}),
		"the order of the join does not matter")
	assert.True(t, onlyConflicts(silentRetry{err: errors.Join(conflict, conflict)}))
}
