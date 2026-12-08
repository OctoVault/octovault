package controller

import (
	"context"
	"fmt"
	"strings"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// ReasonStaleTargetCleanupFailed 타입 전환 후 이전 종류의 대상을 지우지 못했다. 다음 poll 에서 다시 시도한다.
const ReasonStaleTargetCleanupFailed = "StaleTargetCleanupFailed"

// ReasonNamespaceNotAllowed OctoVault 의 네임스페이스가 OctoRepository 의 allowedNamespaces 에 없다(또는
// 컨트롤러가 목록을 요구하는데 비어 있다). 자격증명 Secret 은 읽지 않는다.
const ReasonNamespaceNotAllowed = "NamespaceNotAllowed"

// syncedStatus 적용 결과를 반영한 Synced 상태. 기록은 호출자가 한다.
func (r *OctoVaultReconciler) syncedStatus(ov *octovaultv1alpha1.OctoVault, out appliedOutput) octovaultv1alpha1.OctoVaultStatus {

	next := ov.Status
	next.ObservedGeneration = ov.Generation
	next.Phase = octovaultv1alpha1.OVPhaseSynced
	next.Message = ""
	next.ObservedRevision = out.rev
	next.ObservedRef = r.effectiveRef(ov)
	next.ResolvedType = out.resolvedType
	next.TargetUID = string(out.targetUID)
	next.ExternalRefs = out.extRefs
	next.ExternalRefsSummary = summarizeExtRefs(out.extRefs)
	next.Conditions = upsertReadyCondition(next.Conditions, ov.Generation, metav1.ConditionTrue, "Synced", "values applied")

	if out.revLookupErr != nil {

		next.Message = statusMessage(revisionUnresolvedMessage(out))
		next.Conditions = upsertReadyCondition(next.Conditions, ov.Generation, metav1.ConditionTrue, ReasonRevisionUnresolved, next.Message)
	}

	// LastSyncedTime 지금의 동기화 결과를 처음 기록한 시각. 결과(리비전, 대상, 외부 참조, Ready)가 바뀔 때만
	// 새로 찍는다. poll 마다 찍으면 결과가 같아도 매번 status 를 써야 한다. 결과가 그대로인지는
	// observedRevision 과 Ready 의 lastTransitionTime 으로도 볼 수 있다.
	if next.LastSyncedTime == nil || !statusEqualOV(withoutGeneration(ov.Status), withoutGeneration(next)) {

		now := metav1.Now()
		next.LastSyncedTime = &now
	}

	return next
}

func revisionUnresolvedMessage(out appliedOutput) string {

	return fmt.Sprintf("values applied, but the commit revision could not be resolved (%v); recorded revision %q", out.revLookupErr, out.rev)
}

// writeStatus reconcile 이 계산한 ov.Status 가 before 와 다르면 한 번 기록한다. 이번 reconcile 이 새로운 것을
// 동기화했으면 Synced 이벤트도 남긴다.
//
// status.observedGeneration 은 여기서 올리지 않는다. 이번 generation 으로 상태를 계산한 곳(syncedStatus, fail)이
// 올린다. 상태를 계산하지 못한 일시적 실패(조용히 다시 시도하는 conflict, API 에러)에서 올리면 아직 처리하지
// 않은 spec 을 처리했다고 알리게 된다.
//
// 이벤트는 동기화 결과(대상, 리비전, 데이터, 외부 참조, Ready)가 실제로 바뀌어 기록됐을 때만 남긴다.
// observedGeneration 만 바뀐 것(동기화 결과가 같은 spec 변경, 업그레이드 뒤 첫 기록)은 새 동기화가 아니다.
// 매 폴링마다 남기면 OctoVault 수에 비례해 의미 없는 이벤트가 쌓이고, 기록하지 못한 상태를 이벤트로 알리면
// 상태와 이벤트가 서로 다른 말을 하게 된다.
func (r *OctoVaultReconciler) writeStatus(ctx context.Context, before, ov *octovaultv1alpha1.OctoVault) error {
	if statusEqualOV(before.Status, ov.Status) {

		return nil
	}

	if err := patchStatus(ctx, r.Client, before, ov); err != nil {

		return err
	}

	ready := meta.FindStatusCondition(ov.Status.Conditions, CondReady)
	if ready == nil || statusEqualOV(withoutGeneration(before.Status), withoutGeneration(ov.Status)) {

		return nil
	}

	// 실패(Ready=False/Unknown)는 바뀌었을 때 한 번 Warning 으로 알린다. 같은 실패가 이어지면 상태가 같으므로
	// 다시 남기지 않는다.
	if ready.Status != metav1.ConditionTrue {

		r.Recorder.Eventf(ov, corev1.EventTypeWarning, ready.Reason, "%s", eventMessage(ready.Message))
		return nil
	}

	targetNS := ov.Spec.TargetNamespace
	if targetNS == "" {

		targetNS = ov.Namespace
	}

	r.Recorder.Eventf(ov, corev1.EventTypeNormal, "Synced",
		"OctoVault synced: revision=%s, type=%s, target=%s/%s", ov.Status.ObservedRevision, ov.Status.ResolvedType, targetNS, ov.Spec.TargetName)

	if ready.Reason == ReasonRevisionUnresolved {

		r.Recorder.Eventf(ov, corev1.EventTypeWarning, ReasonRevisionUnresolved, "%s", eventMessage(ready.Message))
	}

	return nil
}

// fail 직전 상태를 바탕으로 실패 상태를 만든다.
//
// ResolvedType, ObservedRevision, LastSyncedTime, ExternalRefs 는 마지막으로 성공한
// 동기화의 기록이므로 실패해도 지우지 않는다. 실패 한 번으로 상태가 실제 대상과 어긋나지 않게 한다.
// 일시적 실패는 phase 를 바꾸지 않고 Ready=Unknown 으로 남긴다(syncFailure.temporary).
func fail(prev octovaultv1alpha1.OctoVaultStatus, generation int64, f *syncFailure) octovaultv1alpha1.OctoVaultStatus {

	msg := statusMessage(f.msg)
	next := prev
	next.Message = msg

	// 일시적 실패는 새 spec 을 처리했다는 뜻이 아니므로 observedGeneration 을 올리지 않는다.
	if !f.temporary {

		next.ObservedGeneration = generation
		next.Phase = octovaultv1alpha1.OVPhaseFailed
	}

	next.Conditions = upsertReadyCondition(prev.Conditions, next.ObservedGeneration, f.readyStatus(), f.reason, msg)

	return next
}

// withoutGeneration s 에서 observedGeneration(status 와 Ready condition)을 지운 사본. 동기화 결과만 비교할 때 쓴다.
func withoutGeneration(s octovaultv1alpha1.OctoVaultStatus) octovaultv1alpha1.OctoVaultStatus {

	s.ObservedGeneration = 0
	s.Conditions = conditionsWithoutGeneration(s.Conditions)

	return s
}

// statusEqualOV 기록할 만큼 바뀌었는지 본다. LastSyncedTime 은 결과가 바뀔 때만 찍으므로(syncedStatus)
// 보지 않는다. 결과가 같으면 시각도 같다.
func statusEqualOV(a, b octovaultv1alpha1.OctoVaultStatus) bool {

	return sameStatus(a, b, func(s *octovaultv1alpha1.OctoVaultStatus) *[]metav1.Condition {

		s.LastSyncedTime = nil
		return &s.Conditions
	})
}

// sameStatus 두 status 가 기록할 만큼 다른지 본다. normalize 는 비교에서 뺄 필드(시각)를 지우고 conditions 를
// 돌려준다. Ready condition 은 readyConditionEqual 로(LastTransitionTime 제외) 비교하고, 나머지 필드는
// equality.Semantic 으로 비교한다.
//
// Semantic 은 nil 과 빈 슬라이스/맵을 같게 본다. reflect.DeepEqual 로 비교하면 외부 시크릿의 VersionStages 가
// nil 로 돌아오는지 [] 로 돌아오는지에 따라 매번 바뀐 것으로 보고 쓰기와 이벤트를 반복할 수 있다. 외부 시크릿이
// 회전돼 값은 같고 버전만 바뀐 경우는 ExternalRefs 가 달라지므로 기록된다.
func sameStatus[S any](a, b S, normalize func(*S) *[]metav1.Condition) bool {

	ac, bc := normalize(&a), normalize(&b)
	if !readyConditionEqual(*ac, *bc) {

		return false
	}

	*ac, *bc = nil, nil

	return equality.Semantic.DeepEqual(a, b)
}

func summarizeExtRefs(refs []octovaultv1alpha1.ExternalRefStatus) string {
	if len(refs) == 0 {

		return ""
	}

	parts := make([]string, 0, len(refs))
	for _, r := range refs {

		st := ""
		if len(r.VersionStages) > 0 {

			st = "[" + strings.Join(r.VersionStages, ",") + "]"
		}

		// key=name@vid[stages]. 버전 ID 가 비어 있으면 key=name[stages].
		vid := ""
		if r.VersionID != "" {

			vid = "@" + r.VersionID
		}
		parts = append(parts, fmt.Sprintf("%s=%s%s%s", r.Key, r.Name, vid, st))
	}

	// 너무 길어지는 경우, k8s printer가 자르겠지만 기본 합침
	return strings.Join(parts, "; ")
}
