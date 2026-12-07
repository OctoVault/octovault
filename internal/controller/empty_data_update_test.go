package controller

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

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

			// 대상이 실제로 만들어져야 nil 과 빈 맵 비교가 일어난다. 대상이 없으면 쓰지 않은 것이 아무것도 보장하지 않는다.
			require.NoError(t, cl.Get(ctx, target, obj))
			assert.Equal(t, string(ov.UID), obj.GetAnnotations()[AnnoOVOwnerUID])
			assert.Equal(t, rv, obj.GetResourceVersion(), "an unchanged empty target must not be written")
		})
	}
}

// targetChanged 도 applyConfigMap 과 같은 기준으로 비교한다. nil 과 빈 맵 차이로 reconcile 하면 apply 는
// 바뀐 것이 없다고 보므로 헛 reconcile 이다.
func TestTargetChanged_EmptyAndNilDataAreEqual(t *testing.T) {

	meta := metav1.ObjectMeta{Name: "t", Namespace: "ns"}
	oldCM := &corev1.ConfigMap{ObjectMeta: meta, Data: map[string]string{}, BinaryData: map[string][]byte{}}
	newCM := &corev1.ConfigMap{ObjectMeta: meta}

	assert.False(t, targetChanged(oldCM, newCM))
}
