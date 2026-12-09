package controller

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
)

// recordedFailure 실패를 기록한 status 에서 규칙이 정하는 것만 모은 것. 두 리소스를 같은 값으로 비교한다.
type recordedFailure struct {
	phase              string
	observedGeneration int64
	ready              metav1.ConditionStatus
	readyGeneration    int64
	message            string
}

func recordedFailureOf(phase string, observedGeneration int64, rs octovaultv1alpha1.ReconcileStatus) recordedFailure {

	ready := meta.FindStatusCondition(rs.Conditions, CondReady)
	if ready == nil {

		return recordedFailure{phase: phase, observedGeneration: observedGeneration, message: rs.Message}
	}

	return recordedFailure{phase, observedGeneration, ready.Status, ready.ObservedGeneration, rs.Message}
}

// 두 리소스는 실패를 같은 규칙으로 기록한다. 일시적 실패는 phase 와 observedGeneration 을 그대로 두고 Ready=Unknown,
// 그 밖의 실패는 phase Failed, 이번 generation, Ready=False 다.
func TestStatusRules_BothKindsRecordFailuresTheSameWay(t *testing.T) {

	cases := []struct {
		name string
		f    *syncFailure
		want recordedFailure
	}{
		{"temporary", &syncFailure{reason: "FetchFailed", msg: "timeout", temporary: true},
			recordedFailure{"Synced", 1, metav1.ConditionUnknown, 1, "timeout"}},
		{"permanent", &syncFailure{reason: "InvalidData", msg: "bad"},
			recordedFailure{"Failed", 2, metav1.ConditionFalse, 2, "bad"}},
	}
	for _, tc := range cases {

		ov := ovStatus.failed(octovaultv1alpha1.OctoVaultStatus{ObservedGeneration: 1,
			Phase: octovaultv1alpha1.OVPhaseSynced}, 2, tc.f)
		assert.Equal(t, tc.want, recordedFailureOf(string(ov.Phase), ov.ObservedGeneration, ov.ReconcileStatus),
			"OctoVault: %s", tc.name)

		repo := orepoStatus.failed(octovaultv1alpha1.OctoRepositoryStatus{ObservedGeneration: 1,
			Phase: octovaultv1alpha1.OctoRepoPhaseSynced}, 2, tc.f)
		assert.Equal(t, tc.want, recordedFailureOf(string(repo.Phase), repo.ObservedGeneration, repo.ReconcileStatus),
			"OctoRepository: %s", tc.name)
	}
}

// 결과만 남긴 사본은 두 리소스 모두 observedGeneration, 처리한 수동 요청 값, condition 의 generation 을 뺀다.
// 그것만 다른 두 status 는 결과가 같다(이벤트를 남기지 않는다).
func TestStatusRules_ResultIgnoresTheSameFieldsForBothKinds(t *testing.T) {

	common := func(gen int64, requested string) octovaultv1alpha1.ReconcileStatus {
		return octovaultv1alpha1.ReconcileStatus{
			Conditions: []metav1.Condition{{Type: CondReady, Status: metav1.ConditionTrue, Reason: "Synced",
				ObservedGeneration: gen}},
			LastHandledReconcileAt: requested,
		}
	}

	ov1 := octovaultv1alpha1.OctoVaultStatus{ObservedGeneration: 1, ReconcileStatus: common(1, "")}
	ov2 := octovaultv1alpha1.OctoVaultStatus{ObservedGeneration: 2, ReconcileStatus: common(2, "now")}
	require.False(t, ovStatus.equal(ov1, ov2), "the record itself changed")
	assert.True(t, ovStatus.equal(ovStatus.result(ov1), ovStatus.result(ov2)))

	repo1 := octovaultv1alpha1.OctoRepositoryStatus{ObservedGeneration: 1, ReconcileStatus: common(1, "")}
	repo2 := octovaultv1alpha1.OctoRepositoryStatus{ObservedGeneration: 2, ReconcileStatus: common(2, "now")}
	require.False(t, orepoStatus.equal(repo1, repo2), "the record itself changed")
	assert.True(t, orepoStatus.equal(orepoStatus.result(repo1), orepoStatus.result(repo2)))

	assert.Equal(t, int64(1), ov1.ObservedGeneration, "the inputs are not modified")
	assert.Equal(t, int64(1), repo1.Conditions[0].ObservedGeneration, "the inputs are not modified")
}
