package controller

import (
	"context"
	"fmt"
	"strings"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

func (r *OctoVaultReconciler) ensurePendingInit(ctx context.Context, ov *octovaultv1alpha1.OctoVault) {
	if ov.Status.Phase == "" {

		desired := ov.Status
		desired.Phase = octovaultv1alpha1.OVPhasePending
		desired.Message = "initializing"
		r.updateStatusIfChanged(ctx, ov, desired)
	}
}

// targetNotOwned TargetNotOwned 실패 상태. 대상이 더는 이 OctoVault 의 것이 아니므로(예: 다른 OctoVault 가
// adopt 로 가져감) status.targetUID 도 비운다. 남겨 두면 나중에 owner-uid 가 지워졌을 때 그 대상을 다시
// 자기 것으로 볼 수 있다.
func targetNotOwned(prev octovaultv1alpha1.OctoVaultStatus, err error) octovaultv1alpha1.OctoVaultStatus {

	next := fail(prev, "TargetNotOwned", err.Error())
	next.TargetUID = ""

	return next
}

// ReasonStaleTargetCleanupFailed 타입 전환 후 이전 종류의 대상을 지우지 못했다. 다음 poll 에서 다시 시도한다.
const ReasonStaleTargetCleanupFailed = "StaleTargetCleanupFailed"

func (r *OctoVaultReconciler) setSyncedStatus(ctx context.Context, ov *octovaultv1alpha1.OctoVault, out appliedOutput) {

	targetNS := ov.Spec.TargetNamespace
	if targetNS == "" {

		targetNS = ov.Namespace
	}

	// 이벤트는 상태가 실제로 바뀔 때만 남긴다. 매 폴링마다 남기면 OctoVault 수에 비례해
	// 의미 없는 이벤트가 쌓인다.
	if r.updateStatusIfChanged(ctx, ov, r.syncedStatus(ov, out)) {

		r.Recorder.Eventf(ov, corev1.EventTypeNormal, "Synced",
			"OctoVault synced: revision=%s, type=%s, target=%s/%s", out.rev, out.resolvedType, targetNS, ov.Spec.TargetName)
	}
}

// syncedStatus 적용 결과를 반영한 Synced 상태. 기록은 호출자가 한다.
func (r *OctoVaultReconciler) syncedStatus(ov *octovaultv1alpha1.OctoVault, out appliedOutput) octovaultv1alpha1.OctoVaultStatus {

	now := metav1.Now()
	next := ov.Status
	next.Phase = octovaultv1alpha1.OVPhaseSynced
	next.Message = ""
	next.ObservedRevision = out.rev
	next.ObservedRef = r.effectiveRef(ov)
	next.LastSyncedTime = &now
	next.AppliedDataHash = out.hash
	next.ResolvedType = out.resolvedType
	next.TargetUID = string(out.targetUID)
	next.ExternalRefs = out.extRefs
	next.ExternalRefsSummary = summarizeExtRefs(out.extRefs)
	next.Conditions = upsertReadyCondition(next.Conditions, metav1.ConditionTrue, "Synced", "values applied")

	return next
}

// updateStatusIfChanged 상태가 바뀌어 기록에 성공했으면 true 를 반환한다.
func (r *OctoVaultReconciler) updateStatusIfChanged(ctx context.Context, ov *octovaultv1alpha1.OctoVault, desired octovaultv1alpha1.OctoVaultStatus) bool {

	prev := ov.Status
	if statusEqualOV(prev, desired) {

		return false
	}

	ov.Status = desired
	if err := r.Status().Update(ctx, ov); err != nil {

		logf.FromContext(ctx).Error(err, "status update failed")
		noteStatusWriteError(ctx, err)
		return false
	}

	return true
}

// fail 직전 상태를 바탕으로 실패 상태를 만든다.
//
// ResolvedType, ObservedRevision, LastSyncedTime, ExternalRefs 는 마지막으로 성공한
// 동기화의 기록이므로 실패해도 지우지 않는다. 실패 한 번으로 상태가 실제 대상과 어긋나지 않게 한다.
func fail(prev octovaultv1alpha1.OctoVaultStatus, reason, msg string) octovaultv1alpha1.OctoVaultStatus {

	msg = statusMessage(msg)
	next := prev
	next.Phase = octovaultv1alpha1.OVPhaseFailed
	next.Message = msg

	next.Conditions = upsertReadyCondition(prev.Conditions, metav1.ConditionFalse, reason, msg)

	return next
}

func statusEqualOV(a, b octovaultv1alpha1.OctoVaultStatus) bool {
	if a.Phase != b.Phase || a.Message != b.Message || a.ObservedRevision != b.ObservedRevision || a.ObservedRef != b.ObservedRef || a.AppliedDataHash != b.AppliedDataHash || a.ResolvedType != b.ResolvedType || a.TargetUID != b.TargetUID {

		return false
	}

	// 외부 시크릿이 회전돼 값은 같고 버전만 바뀐 경우도 상태에 남아야 한다.
	// Semantic 은 nil 과 빈 슬라이스를 같게 본다. reflect.DeepEqual 로 비교하면 VersionStages 가
	// nil 로 돌아오는지 [] 로 돌아오는지에 따라 매번 바뀐 것으로 보고 쓰기와 이벤트를 반복할 수 있다.
	if !equality.Semantic.DeepEqual(a.ExternalRefs, b.ExternalRefs) {

		return false
	}

	return readyConditionEqual(a.Conditions, b.Conditions)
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
