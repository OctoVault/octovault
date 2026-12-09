package controller

import (
	"context"

	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
)

// reconcileStatus OctoVaultStatus, OctoRepositoryStatus 의 포인터. 두 리소스의 status 규칙(statusRules)을 한 번만
// 쓰도록 규칙이 다루는 공통 필드(ReconcileStatus, observedGeneration)와 phase 만 메서드로 요구한다(Flux 의
// conditions.Getter/Setter 와 같은 방식).
type reconcileStatus[S any] interface {
	*S
	GetReconcileStatus() *octovaultv1alpha1.ReconcileStatus
	GetObservedGeneration() int64
	SetObservedGeneration(generation int64)
	SetFailedPhase()
}

// statusRules 한 리소스 종류의 status 를 다루는 규칙: 실패 기록(failed), 결과만 남긴 사본(result), 기록할 만큼
// 바뀌었는지(equal), 기록(write). 규칙은 두 리소스가 같고, 종류마다 다른 것은 unrecorded 뿐이다.
type statusRules[S any, P reconcileStatus[S]] struct {
	// unrecorded 기록할 만큼 바뀌었는지 볼 때 비교하지 않는 필드를 지운다. nil 이면 시각 말고는 모두 비교한다.
	unrecorded func(P)
}

var (
	// ovStatus LastSyncedTime 은 결과가 바뀔 때만 찍으므로(syncedStatus) 보지 않는다. 결과가 같으면 시각도 같다.
	ovStatus = statusRules[octovaultv1alpha1.OctoVaultStatus, *octovaultv1alpha1.OctoVaultStatus]{
		unrecorded: func(s *octovaultv1alpha1.OctoVaultStatus) { s.LastSyncedTime = nil },
	}

	orepoStatus = statusRules[octovaultv1alpha1.OctoRepositoryStatus, *octovaultv1alpha1.OctoRepositoryStatus]{}
)

// failed 직전 상태 prev 를 바탕으로 실패 상태를 만든다.
//
// 그 밖의 필드(OctoVault 의 ResolvedType, ObservedRevision, LastSyncedTime, ExternalRefs, OctoRepository 의
// SyncedSecretName)는 마지막으로 성공한 결과의 기록이므로 실패해도 지우지 않는다. 실패 한 번으로 상태가 실제
// 대상과 어긋나지 않게 한다. 일시적 실패는 phase 를 바꾸지 않고 Ready=Unknown 으로 남긴다(syncFailure.temporary).
func (statusRules[S, P]) failed(prev S, generation int64, f *syncFailure) S {

	next := prev
	s := P(&next)
	rs := s.GetReconcileStatus()

	msg := statusMessage(f.msg)
	rs.Message = msg

	// 일시적 실패는 새 spec 을 처리했다는 뜻이 아니므로 observedGeneration 을 올리지 않는다.
	if !f.temporary {

		s.SetObservedGeneration(generation)
		s.SetFailedPhase()
	}

	rs.Conditions = upsertReadyCondition(rs.Conditions, s.GetObservedGeneration(), f.readyStatus(), f.reason, msg)

	return next
}

// pass settle 이 이번 회차의 끝을 상태에 반영할 방법(passOutcome). obj 는 reconcile 하는 객체, status 는 그 status,
// read 는 이번 회차가 읽었을 때의 status(사본)다.
//
// 결과가 있는 회차(record): 실패(f)면 failed 로 바꾸고, 성공이면 호출자(sync)가 이미 계산한 상태를 둔다. 결과가 없는
// 회차(discard)는 status 를 read 로 되돌려, 결과 없이 곧 다시 시도하는 회차가 상태를 바꾸지 않게 한다.
//
// 수동 요청(requestedAt)을 처리했다는 기록(lastHandledReconcileAt)은 여기서, 결과와 함께 남긴다(Flux 와 같은 규칙:
// 회차가 끝날 때 그 회차의 결과와 같은 쓰기로 남긴다). 회차를 시작할 때 남기면, 결과 없이 곧 다시 시도하는
// 회차(토큰 차례 기다림, 허용한 대상 conflict, 취소)도 요청을 처리했다고 알린다. 그러면 값이 같아지기를 기다리는
// 스크립트가 아직 이전 결과를 보여 주는 Ready 를 읽는다. 그런 회차는 settle 이 outcome 을 부르지 않으므로 요청은
// 결과를 남기는 다음 회차가 처리한다.
func (k statusRules[S, P]) pass(obj client.Object, status P, read S) passOutcome {
	return passOutcome{
		record: func(f *syncFailure) {
			if f != nil {

				*status = k.failed(*status, obj.GetGeneration(), f)
			}

			if v := reconcileRequestOf(obj); v != "" {

				status.GetReconcileStatus().LastHandledReconcileAt = v
			}
		},
		discard: func() { *status = read },
	}
}

// result s 에서 결과가 아닌 기록을 지운 사본. 결과가 바뀌었는지(이벤트, OctoVault 의 LastSyncedTime) 볼 때 쓴다.
//   - observedGeneration(status 와 Ready condition): 결과가 같은 spec 변경은 새 결과가 아니다.
//   - lastHandledReconcileAt: 수동 요청(requestedAt)은 처리했다는 기록만 남긴다. 다시 확인한 결과가 같으면
//     이벤트로 알리지 않는다.
func (statusRules[S, P]) result(s S) S {

	p := P(&s)
	p.SetObservedGeneration(0)

	rs := p.GetReconcileStatus()
	rs.LastHandledReconcileAt = ""
	rs.Conditions = conditionsWithoutGeneration(rs.Conditions)

	return s
}

// equal 두 status 가 기록할 만큼 다른지 본다. Ready condition 은 readyConditionEqual 로(LastTransitionTime 제외)
// 비교하고, unrecorded 가 지운 필드를 뺀 나머지는 equality.Semantic 으로 비교한다.
//
// Semantic 은 nil 과 빈 슬라이스/맵을 같게 본다. reflect.DeepEqual 로 비교하면 외부 시크릿의 VersionStages 가
// nil 로 돌아오는지 [] 로 돌아오는지에 따라 매번 바뀐 것으로 보고 쓰기와 이벤트를 반복할 수 있다. 외부 시크릿이
// 회전돼 값은 같고 버전만 바뀐 경우는 ExternalRefs 가 달라지므로 기록된다.
func (k statusRules[S, P]) equal(a, b S) bool {

	ac, bc := k.normalize(&a), k.normalize(&b)
	if !readyConditionEqual(*ac, *bc) {

		return false
	}

	*ac, *bc = nil, nil

	return equality.Semantic.DeepEqual(a, b)
}

// normalize s 에서 비교하지 않을 필드를 지우고 conditions 를 돌려준다.
func (k statusRules[S, P]) normalize(s *S) *[]metav1.Condition {
	if k.unrecorded != nil {

		k.unrecorded(s)
	}

	return &P(s).GetReconcileStatus().Conditions
}

// write reconcile 이 계산한 status(next)가 읽었을 때의 status(prev)와 다르면 obj 의 status 를 한 번 기록한다.
// 결과가 바뀌어 기록됐을 때만 announce 로 이벤트를 남긴다. prev, next 는 before, obj 의 status 다.
//
// status.observedGeneration 은 여기서 올리지 않는다. 이번 generation 으로 상태를 계산한 곳(성공, failed)이 올린다.
// 상태를 계산하지 못한 일시적 실패(조용히 다시 시도하는 conflict, API 에러)에서 올리면 아직 처리하지 않은 spec 을
// 처리했다고 알리게 된다.
//
// observedGeneration 만 바뀐 기록(결과가 같은 spec 변경, 업그레이드 뒤 첫 기록)은 새 결과가 아니므로 이벤트를
// 남기지 않는다. 매 poll 마다 남기면 객체 수에 비례해 의미 없는 이벤트가 쌓이고, 기록하지 못한 상태를 이벤트로
// 알리면 상태와 이벤트가 서로 다른 말을 하게 되므로 기록에 실패하면 이벤트를 남기지 않는다.
func (k statusRules[S, P]) write(ctx context.Context, c client.Client, before, obj client.Object, prev, next S,
	announce func(ready *metav1.Condition)) error {
	if k.equal(prev, next) {

		return nil
	}

	if err := patchStatus(ctx, c, before, obj); err != nil {

		return err
	}

	ready := meta.FindStatusCondition(P(&next).GetReconcileStatus().Conditions, CondReady)
	if ready == nil || k.equal(k.result(prev), k.result(next)) {

		return nil
	}

	announce(ready)

	return nil
}
