package controller

import (
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
)

// reconcileRequested 요청 annotation(ReconcileRequestAnnotation)의 값이 바뀐 update 를 통과시킨다.
// GenerationChangedPredicate 와 Or 로 묶어, spec 변경이나 수동 요청 중 하나면 reconcile 한다.
// status 쓰기나 다른 metadata 변경은 걸러진다.
var reconcileRequested = predicate.Funcs{
	UpdateFunc: func(e event.UpdateEvent) bool {
		if e.ObjectOld == nil || e.ObjectNew == nil {

			return false
		}

		v := reconcileRequestOf(e.ObjectNew)

		return v != "" && v != reconcileRequestOf(e.ObjectOld)
	},
}

// specOrRequestChanged 두 컨트롤러가 자신이 관리하는 객체(For)에 거는 predicate.
func specOrRequestChanged() predicate.Predicate {

	return predicate.Or(predicate.GenerationChangedPredicate{}, reconcileRequested)
}

// reconcileRequestOf 객체에 걸린 수동 reconcile 요청 값. 없으면 "".
func reconcileRequestOf(obj client.Object) string {

	return obj.GetAnnotations()[octovaultv1alpha1.ReconcileRequestAnnotation]
}
