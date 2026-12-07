package controller

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

// data 가 빈 values.yaml 은 비어 있지만 nil 이 아닌 맵을 만들고, API 서버는 빈 data 를 nil 로 돌려준다.
// 둘을 다르게 보면 바뀐 것이 없어도 poll 마다 대상을 Update 한다.

func TestOctoVault_EmptyData_NoUpdateWhenUnchanged(t *testing.T) {

	for _, typ := range []string{"ConfigMap", "Secret"} {
		t.Run(typ, func(t *testing.T) {

			ctx := context.Background()
			const path = "values/empty-data.yaml"
			yaml := []byte("metadata:\n  type: " + typ + "\nspec:\n  data: []\n")

			rec, cl, ov := newUpdateMetaReconciler(t, path, &staticFetcher{files: map[string][]byte{path: yaml}, rev: "rev1"})
			updates := 0
			rec.Client = interceptor.NewClient(cl.(client.WithWatch), interceptor.Funcs{
				Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
					switch obj.(type) {
					case *corev1.ConfigMap, *corev1.Secret:

						updates++
					}

					return c.Update(ctx, obj, opts...)
				},
			})
			key := client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace}

			for range 3 {

				_, err := rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
				require.NoError(t, err)
			}

			assert.Zero(t, updates, "an unchanged empty target must not be updated")
		})
	}
}
