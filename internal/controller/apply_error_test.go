package controller

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation/field"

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

			rec, cl, ov := newUpdateMetaReconciler(t, path, &staticFetcher{files: map[string][]byte{path: yaml}, rev: "rev1"})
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
		{name: "ForbiddenQuota", err: apierrors.NewForbidden(gr, "target", errors.New("exceeded quota: q, requested: configmaps=1, used: configmaps=10, limited: configmaps=10"))},
		{name: "BadRequest", permanent: true, err: apierrors.NewBadRequest("bad")},
		{name: "TooLarge", permanent: true, err: apierrors.NewRequestEntityTooLargeError("too large")},
		{name: "ServerTimeout", err: apierrors.NewServerTimeout(gr, "create", 1)},
		{name: "InternalError", err: apierrors.NewInternalError(errors.New("etcd unavailable"))},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {

			ctx := context.Background()
			const path = "values/apply-error.yaml"

			rec, cl, ov := newUpdateMetaReconciler(t, path, &staticFetcher{files: map[string][]byte{path: sampleConfigMapYAML}, rev: "rev1"})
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

	rec, cl, ov := newUpdateMetaReconciler(t, path, &staticFetcher{files: map[string][]byte{path: sampleConfigMapYAML}, rev: "rev1"})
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
	assert.NotContains(t, readyMessage(), "cannot be fulfilled", "the conflict after a non-conflict failure is the first of a new run")
}

// 대상 쓰기의 conflict 가 계속되면(다른 주체가 대상을 계속 고침) 조용한 재시도를 멈추고 ApplyFailed 로 드러낸다.
func TestOctoVault_ApplyError_PersistentConflictBecomesApplyFailed(t *testing.T) {

	ctx := context.Background()
	const path = "values/apply-error.yaml"

	rec, cl, ov := newUpdateMetaReconciler(t, path, &staticFetcher{files: map[string][]byte{path: sampleConfigMapYAML}, rev: "rev1"})
	key := client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace}
	_, err := rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
	require.NoError(t, err)

	rec.Git = &staticFetcher{files: map[string][]byte{path: []byte("metadata:\n  type: ConfigMap\nspec:\n  data:\n    - key: k\n      value: changed\n")}, rev: "rev2"}
	conflict := apierrors.NewConflict(schema.GroupResource{Resource: "configmaps"}, "target", errors.New("modified"))
	rec.Client = interceptor.NewClient(cl.(client.WithWatch), interceptor.Funcs{
		Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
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
