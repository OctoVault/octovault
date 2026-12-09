package metrics

// 지표 라벨 이름. 같은 이름을 쓰는 지표끼리 PromQL 로 이어 볼 수 있게 한 곳에서 정한다. 지표를 정의할 때 라벨
// 이름을 문자열로 직접 쓰지 않는다.
const (
	labelResource   = "resource"
	labelCredential = "credential"
	labelKind       = "kind"
	labelCode       = "code"
	labelReason     = "reason"
	labelResult     = "result"
	labelProvider   = "provider"
	labelOperation  = "operation"
)
