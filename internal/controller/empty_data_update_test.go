package controller

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

// data 가 빈 values.yaml 은 비어 있지만 nil 이 아닌 맵을 만들고, API 서버는 빈 data 를 nil 로 돌려준다.
// 바뀐 것이 없으면 poll 마다 대상을 다시 쓰지 않아야 한다(resourceVersion 이 그대로다). 대상은 Server-Side
// Apply 로 쓰므로, 생성 직후 한 번은 Create 의 Update 소유를 Apply 소유로 옮기느라 쓴다.

func TestOctoVault_EmptyData_NoUpdateWhenUnchanged(t *testing.T) {

	for _, typ := range []string{"ConfigMap", "Secret"} {
		t.Run(typ, func(t *testing.T) {

			ctx := context.Background()
			const path = "values/empty-data.yaml"
			yaml := []byte("metadata:\n  type: " + typ + "\nspec:\n  data: []\n")

			rec, cl, ov := newUpdateMetaReconciler(t, path, &staticFetcher{files: map[string][]byte{path: yaml}, rev: "rev1"})
			key := client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace}
			target := client.ObjectKey{Name: ov.Spec.TargetName, Namespace: ov.Namespace}

			var obj client.Object = &corev1.ConfigMap{}
			if typ == "Secret" {

				obj = &corev1.Secret{}
			}

			for range 2 {

				_, err := rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
				require.NoError(t, err)
			}
			require.NoError(t, cl.Get(ctx, target, obj))
			rv := obj.GetResourceVersion()

			for range 3 {

				_, err := rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
				require.NoError(t, err)
			}

			require.NoError(t, cl.Get(ctx, target, obj))
			assert.Equal(t, rv, obj.GetResourceVersion(), "an unchanged empty target must not be written")
		})
	}
}
