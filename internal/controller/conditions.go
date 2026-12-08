package controller

import (
	"slices"
	"unicode/utf8"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// MaxStatusMessageLen metav1.Condition.Message 의 CRD 상한(maxLength, 문자 수). 넘으면 API 서버가 status 쓰기를
// 통째로 거부해, 실패가 기록되지 않고 이전 상태(예: Ready=True)가 남는다.
const MaxStatusMessageLen = 32768

const truncatedSuffix = " ... (truncated)"

// 이벤트의 action(events.k8s.io/v1 에서 필수). 이벤트가 어떤 동작에서 나왔는지 나타낸다.
const (
	// ActionSync OctoVault 동기화(values.yaml 을 받아 대상에 적용).
	ActionSync = "Sync"
	// ActionCheckAccess OctoRepository 자격증명 검증.
	ActionCheckAccess = "CheckAccess"
	// ActionDelete 삭제 처리(대상 놓아주기).
	ActionDelete = "Delete"
)

// MaxEventMessageLen 이벤트 메시지의 상한(문자 수). events.k8s.io/v1 의 note 상한(1KB)에 맞춘다. 실패 메시지는
// status 에 온전히 남으므로 이벤트에는 앞부분만 싣는다.
const MaxEventMessageLen = 1024

// eventMessage 이벤트에 넣을 메시지. 상한을 넘으면 앞부분만 남기고 잘렸다고 표시한다.
func eventMessage(msg string) string {

	return truncate(msg, MaxEventMessageLen)
}

// statusMessage status 에 넣을 메시지. 상한을 넘으면 앞부분만 남기고 잘렸다고 표시한다. 메시지는 외부 응답,
// values.yaml 파싱 오류처럼 길이를 알 수 없는 곳에서 오므로 status 에 넣는 길목에서 자른다.
func statusMessage(msg string) string {

	return truncate(msg, MaxStatusMessageLen)
}

// truncate msg 가 limit 문자를 넘으면 앞부분과 truncatedSuffix 를 합쳐 limit 문자로 만든다.
func truncate(msg string, limit int) string {
	if utf8.RuneCountInString(msg) <= limit {

		return msg
	}

	r := []rune(msg)

	return string(r[:limit-utf8.RuneCountInString(truncatedSuffix)]) + truncatedSuffix
}

// upsertReadyCondition Ready condition 을 넣거나 갱신한 새 슬라이스를 반환한다. msg 는 statusMessage 로 자른다.
// generation 은 이 condition 을 계산한 객체의 metadata.generation 이다(ObservedGeneration).
//
// 입력 슬라이스는 건드리지 않는다. 제자리에서 고치면 호출자가 들고 있는 이전 상태까지
// 바뀌어, 이전/다음 상태를 비교하는 statusEqual 류가 변경을 감지하지 못한다.
// Kubernetes 관례대로 LastTransitionTime 은 Status 가 바뀔 때만 갱신한다(meta.SetStatusCondition).
// Reason/Message 만 바뀐 것(예: Failed 사유 변경)은 전이가 아니다.
func upsertReadyCondition(conds []metav1.Condition, generation int64, status metav1.ConditionStatus, reason, msg string) []metav1.Condition {

	out := slices.Clone(conds)
	meta.SetStatusCondition(&out, metav1.Condition{
		Type:               CondReady,
		Status:             status,
		ObservedGeneration: generation,
		Reason:             reason,
		Message:            statusMessage(msg),
	})

	return out
}

// readyConditionEqual 두 condition 목록의 Ready 가 Status, Reason, Message, ObservedGeneration 기준으로 같은지 본다.
func readyConditionEqual(a, b []metav1.Condition) bool {

	ar := meta.FindStatusCondition(a, CondReady)
	br := meta.FindStatusCondition(b, CondReady)
	if ar == nil || br == nil {

		return ar == br
	}

	return ar.Status == br.Status && ar.Reason == br.Reason && ar.Message == br.Message &&
		ar.ObservedGeneration == br.ObservedGeneration
}

// conditionsWithoutGeneration ObservedGeneration 을 지운 condition 사본. 입력 슬라이스는 건드리지 않는다.
func conditionsWithoutGeneration(conds []metav1.Condition) []metav1.Condition {

	out := slices.Clone(conds)
	for i := range out {
		out[i].ObservedGeneration = 0
	}

	return out
}
