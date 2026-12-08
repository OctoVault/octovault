package controller

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

// 파이널라이저는 Update 가 아니라 resourceVersion 을 함께 보내는 merge patch 로 붙이고 지운다. Update 는 컨트롤러가
// 아는 필드만 담은 객체 전체를 보내므로, 더 새로운 CRD 의 필드를 이전 컨트롤러가 지운다. 컨트롤러는 octovaults 에
// update 권한도 없다(config/rbac/role.yaml).
func TestOctoVault_Finalizer_IsPatchedWithOptimisticLock(t *testing.T) {

	ctx := context.Background()
	const path = "values/finalizer.yaml"

	rec, cl, ov := newUpdateMetaReconciler(t, path, &staticFetcher{files: map[string][]byte{path: sampleConfigMapYAML}, rev: "rev1"})
	key := client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace}

	var patches []map[string]any
	rec.Client = interceptor.NewClient(cl.(client.WithWatch), interceptor.Funcs{
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if _, ok := obj.(*octovaultv1alpha1.OctoVault); ok {

				return apierrors.NewForbidden(schema.GroupResource{Group: "octovault.it", Resource: "octovaults"}, obj.GetName(), nil)
			}

			return c.Update(ctx, obj, opts...)
		},
		Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
			if _, ok := obj.(*octovaultv1alpha1.OctoVault); ok {

				data, err := patch.Data(obj)
				require.NoError(t, err)

				var p map[string]any
				require.NoError(t, json.Unmarshal(data, &p))
				patches = append(patches, p)
			}

			return c.Patch(ctx, obj, patch, opts...)
		},
	})

	_, err := rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
	require.NoError(t, err)

	var current octovaultv1alpha1.OctoVault
	require.NoError(t, cl.Get(ctx, key, &current))
	assert.Contains(t, current.Finalizers, FinalizerOV)

	require.NoError(t, cl.Delete(ctx, &current))
	_, err = rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
	require.NoError(t, err)

	err = cl.Get(ctx, key, &current)
	assert.True(t, apierrors.IsNotFound(err), "removing the finalizer lets the deletion finish: %v", err)

	require.Len(t, patches, 2, "one patch adds the finalizer, one removes it")
	for _, p := range patches {

		meta, _ := p["metadata"].(map[string]any)
		assert.NotEmpty(t, meta["resourceVersion"], "a merge patch replaces the whole finalizers list, so it must carry the resourceVersion")
		assert.Contains(t, meta, "finalizers")
		assert.NotContains(t, p, "spec", "only the finalizers are sent")
	}
}
