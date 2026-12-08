package v1alpha1

// ReconcileRequestAnnotation 이 annotation 의 값을 바꾸면 spec 이 바뀌지 않아도 즉시 다시 reconcile 한다.
// 값은 아무 문자열이나 되지만 보통 시각을 쓴다(kubectl annotate ... reconcile.octovault.it/requestedAt="$(date +%s)" --overwrite).
// 처리한 값은 status.lastHandledReconcileAt 에 남는다. 외부 값과 접근 확인은 캐시 TTL 동안 캐시된 결과를 쓴다.
const ReconcileRequestAnnotation = "reconcile.octovault.it/requestedAt"
