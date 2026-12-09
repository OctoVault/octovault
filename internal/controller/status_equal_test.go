package controller

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
)

func TestStatusEqualOV_ExternalRefsNilAndEmptyStagesAreEqual(t *testing.T) {

	ref := func(stages []string) octovaultv1alpha1.OctoVaultStatus {
		return octovaultv1alpha1.OctoVaultStatus{
			ExternalRefs: []octovaultv1alpha1.ExternalRefStatus{{Provider: "AwsSecretsManager", Name: "s",
				VersionID: "1", VersionStages: stages}},
		}
	}

	assert.True(t, ovStatus.equal(ref(nil), ref([]string{})))
	assert.False(t, ovStatus.equal(ref([]string{"AWSCURRENT"}), ref([]string{"AWSPREVIOUS"})))
}

func TestSortedCopy(t *testing.T) {

	in := []string{"AWSPREVIOUS", "AWSCURRENT"}
	assert.Equal(t, []string{"AWSCURRENT", "AWSPREVIOUS"}, sortedCopy(in))
	assert.Equal(t, []string{"AWSPREVIOUS", "AWSCURRENT"}, in, "the input is not modified")
	assert.Nil(t, sortedCopy(nil))
}

// 시각(LastSyncedTime, LastTransitionTime)만 다르면 같은 상태다. 그 밖의 필드가 다르면 다르다.
func TestStatusEqual_IgnoresOnlyTimestamps(t *testing.T) {

	now, later := metav1.Now(), metav1.NewTime(time.Now().Add(time.Hour))
	ready := func(at metav1.Time) []metav1.Condition {
		return []metav1.Condition{{Type: CondReady, Status: metav1.ConditionTrue, Reason: "Synced", Message: "ok",
			LastTransitionTime: at}}
	}

	ov := octovaultv1alpha1.OctoVaultStatus{Phase: "Synced", ObservedRevision: "r1", LastSyncedTime: &now,
		ReconcileStatus: octovaultv1alpha1.ReconcileStatus{Conditions: ready(now)}}
	ovLater := ov
	ovLater.LastSyncedTime = &later
	ovLater.Conditions = ready(later)
	assert.True(t, ovStatus.equal(ov, ovLater))

	changed := ov
	changed.ResolvedType = string(octovaultv1alpha1.OutputSecret)
	assert.False(t, ovStatus.equal(ov, changed))

	repo := octovaultv1alpha1.OctoRepositoryStatus{Phase: "Synced", SyncedSecretName: "s",
		ReconcileStatus: octovaultv1alpha1.ReconcileStatus{Conditions: ready(now)}}
	repoLater := repo
	repoLater.Conditions = ready(later)
	assert.True(t, orepoStatus.equal(repo, repoLater))

	repoChanged := repo
	repoChanged.SyncedSecretName = "other"
	assert.False(t, orepoStatus.equal(repo, repoChanged))

	assert.Equal(t, &now, ov.LastSyncedTime, "the inputs are not modified")
}
