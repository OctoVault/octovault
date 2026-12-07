package controller

import (
	"unicode/utf8"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// MaxStatusMessageLen metav1.Condition.Message 의 CRD 상한(maxLength, 문자 수). 넘으면 API 서버가 status 쓰기를
// 통째로 거부해, 실패가 기록되지 않고 이전 상태(예: Ready=True)가 남는다.
const MaxStatusMessageLen = 32768

const truncatedSuffix = " ... (truncated)"

// statusMessage status 에 넣을 메시지. 상한을 넘으면 앞부분만 남기고 잘렸다고 표시한다. 메시지는 외부 응답,
// values.yaml 파싱 오류처럼 길이를 알 수 없는 곳에서 오므로 status 에 넣는 길목에서 자른다.
func statusMessage(msg string) string {
	if utf8.RuneCountInString(msg) <= MaxStatusMessageLen {

		return msg
	}

	r := []rune(msg)

	return string(r[:MaxStatusMessageLen-utf8.RuneCountInString(truncatedSuffix)]) + truncatedSuffix
}

// upsertReadyCondition Ready condition 을 넣거나 갱신한 새 슬라이스를 반환한다. msg 는 statusMessage 로 자른다.
//
// 입력 슬라이스는 건드리지 않는다. 제자리에서 고치면 호출자가 들고 있는 이전 상태까지
// 바뀌어, 이전/다음 상태를 비교하는 statusEqual 류가 변경을 감지하지 못한다.
// LastTransitionTime 은 Status 가 바뀔 때만 갱신한다.
func upsertReadyCondition(conds []metav1.Condition, status metav1.ConditionStatus, reason, msg string) []metav1.Condition {

	msg = statusMessage(msg)
	out := append([]metav1.Condition(nil), conds...)
	now := metav1.Now()
	for i := range out {
		if out[i].Type != CondReady {

			continue
		}

		// Kubernetes 관례대로 LastTransitionTime 은 Status 가 바뀔 때만 갱신한다.
		// Reason/Message 만 바뀐 것(예: Failed 사유 변경)은 전이가 아니다.
		if out[i].Status != status {

			out[i].LastTransitionTime = now
		}

		out[i].Status = status
		out[i].Reason = reason
		out[i].Message = msg

		return out
	}

	return append(out, metav1.Condition{
		Type:               CondReady,
		Status:             status,
		Reason:             reason,
		Message:            msg,
		LastTransitionTime: now,
	})
}

// readyConditionEqual 두 condition 목록의 Ready 가 Status, Reason, Message 기준으로 같은지 본다.
func readyConditionEqual(a, b []metav1.Condition) bool {

	ar := meta.FindStatusCondition(a, CondReady)
	br := meta.FindStatusCondition(b, CondReady)
	if ar == nil || br == nil {

		return ar == br
	}

	return ar.Status == br.Status && ar.Reason == br.Reason && ar.Message == br.Message
}
