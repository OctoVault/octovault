package controller

import (
	"context"
	"fmt"
	"strings"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// syncedStatus 적용 결과를 반영한 Synced 상태. 기록은 호출자가 한다.
func (r *OctoVaultReconciler) syncedStatus(ov *octovaultv1alpha1.OctoVault,
	out appliedOutput) octovaultv1alpha1.OctoVaultStatus {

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
	next.Conditions = upsertReadyCondition(next.Conditions, ov.Generation, metav1.ConditionTrue,
		octovaultv1alpha1.ReasonSynced, "values applied")

	if out.revLookupErr != nil {

		next.Message = statusMessage(revisionUnresolvedMessage(out))
		next.Conditions = upsertReadyCondition(next.Conditions, ov.Generation, metav1.ConditionTrue,
			octovaultv1alpha1.ReasonRevisionUnresolved, next.Message)
	}

	// LastSyncedTime 지금의 동기화 결과를 처음 기록한 시각. 결과(리비전, 대상, 외부 참조, Ready)가 바뀔 때만
	// 새로 찍는다. poll 마다 찍으면 결과가 같아도 매번 status 를 써야 한다. 결과가 그대로인지는
	// observedRevision 과 Ready 의 lastTransitionTime 으로도 볼 수 있다.
	if next.LastSyncedTime == nil || !ovStatus.equal(ovStatus.result(ov.Status), ovStatus.result(next)) {

		now := metav1.Now()
		next.LastSyncedTime = &now
	}

	return next
}

func revisionUnresolvedMessage(out appliedOutput) string {

	return fmt.Sprintf("values applied, but the commit revision could not be resolved (%v); recorded revision %q",
		out.revLookupErr, out.rev)
}

// writeStatus reconcile 이 계산한 ov.Status 가 before 와 다르면 한 번 기록한다(statusRules.write). 이번 reconcile 이
// 새로운 것을 동기화했으면(대상, 리비전, 데이터, 외부 참조, Ready 가 실제로 바뀌어 기록됐으면) Synced 이벤트도 남긴다.
func (r *OctoVaultReconciler) writeStatus(ctx context.Context, before, ov *octovaultv1alpha1.OctoVault) error {

	return ovStatus.write(ctx, r.Client, before, ov, before.Status, ov.Status, func(ready *metav1.Condition) {

		// 실패(Ready=False/Unknown)는 바뀌었을 때 한 번 Warning 으로 알린다. 같은 실패가 이어지면 상태가 같으므로
		// 다시 남기지 않는다.
		if ready.Status != metav1.ConditionTrue {

			r.Recorder.Eventf(ov, nil, corev1.EventTypeWarning, ready.Reason, ActionSync, "%s", ready.Message)
			return
		}

		r.Recorder.Eventf(ov, nil, corev1.EventTypeNormal, octovaultv1alpha1.ReasonSynced, ActionSync,
			"OctoVault synced: revision=%s, type=%s, target=%s/%s", ov.Status.ObservedRevision, ov.Status.ResolvedType,
			ov.Namespace, ov.Spec.TargetName)

		if ready.Reason == octovaultv1alpha1.ReasonRevisionUnresolved {

			r.Recorder.Eventf(ov, nil, corev1.EventTypeWarning, octovaultv1alpha1.ReasonRevisionUnresolved, ActionSync,
				"%s", ready.Message)
		}
	})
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

	// kubectl 은 열을 자르지 않는다. -o wide 에서만 보이는 열이라 길어도 기본 출력은 그대로다.
	return strings.Join(parts, "; ")
}
