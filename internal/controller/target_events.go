package controller

import (
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
)

// 대상 리소스 watch 가 반응할 변경만 고른다.
//
// reconcile 은 values.yaml 을 GitHub 에서 다시 받고 외부 소스를 조회하므로, 대상의 아무 변경에나 반응하면
// 다른 주체(mutating webhook, Kyverno, Argo CD 추적 어노테이션 등)가 메타데이터를 고칠 때마다 그 비용이 든다.
// 그래서 컨트롤러가 책임지는 부분이 바뀐 경우에만 reconcile 한다. 그 밖의 메타데이터 변경은 poll 주기에
// 맞춘다. 삭제와 생성은 항상 반응한다.
//
// 대상을 Update 로 통째로 다시 쓰던 때는 이 필터가 "컨트롤러가 지움 → 상대가 다시 붙임" 루프도 막았다.
// Server-Side Apply 로는 다른 주체의 라벨/어노테이션을 지우지 않으므로 그 루프는 생기지 않는다.

// systemLabelKeys / systemAnnotationKeys 컨트롤러가 직접 관리하는 키.
var (
	systemLabelKeys = []string{
		LabelManagedBy, LabelOVOwnerNS, LabelOVOwnerName,
		"reconcile.octovault.it/managed-by", "reconcile.octovault.it/owner", "reconcile.octovault.it/revision",
	}
	systemAnnotationKeys = []string{AnnoDataHash, AnnoOVOwnerFull, AnnoOVOwnerUID}
)

func targetEventFilter[T client.Object]() predicate.TypedFuncs[T] {
	return predicate.TypedFuncs[T]{
		UpdateFunc: func(e event.TypedUpdateEvent[T]) bool {
			return targetChanged(e.ObjectOld, e.ObjectNew)
		},
	}
}

// targetChanged 컨트롤러가 되돌려야 하는 변경인지 본다.
func targetChanged(oldObj, newObj client.Object) bool {
	// owner-uid 는 systemAnnotationKeys 로 비교한다. 이전 버전이 붙인 ownerReference 변화도 본다.
	if controllerUID(oldObj) != controllerUID(newObj) {

		return true
	}

	if !sameKeys(oldObj.GetLabels(), newObj.GetLabels(), systemLabelKeys) ||
		!sameKeys(oldObj.GetAnnotations(), newObj.GetAnnotations(), systemAnnotationKeys) {

		return true
	}

	// Secret 은 메타데이터만 watch 하므로 데이터 변경은 여기서 보이지 않는다(poll 주기에 맞춘다).
	oldCM, okOld := oldObj.(*corev1.ConfigMap)
	newCM, okNew := newObj.(*corev1.ConfigMap)
	if okOld && okNew {

		// applyConfigMap 과 같은 기준(equality.Semantic: nil 과 빈 맵을 같게 본다)으로 비교한다.
		return !equality.Semantic.DeepEqual(oldCM.Data, newCM.Data) || !equality.Semantic.DeepEqual(oldCM.BinaryData, newCM.BinaryData)
	}

	return false
}

func controllerUID(obj client.Object) string {
	if ref := metav1.GetControllerOf(obj); ref != nil {

		return string(ref.UID)
	}

	return ""
}

func sameKeys(a, b map[string]string, keys []string) bool {
	for _, k := range keys {
		if a[k] != b[k] {

			return false
		}
	}

	return true
}
