package controller

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
)

// 커밋 조회가 실패하면 지난번에 쓴 대상의 기록(data-hash 어노테이션, revision 라벨)으로 판단한다. status 에는
// 값의 해시를 두지 않는다.
func TestRevisionFor(t *testing.T) {

	r := &OctoVaultReconciler{DefaultRef: "main"}
	ov := &octovaultv1alpha1.OctoVault{Status: octovaultv1alpha1.OctoVaultStatus{ObservedRef: "main"}}
	failed := gitRevision{lookupErr: errors.New("commits API unavailable")}
	target := func(hash, rev string) metav1.Object {
		return &metav1.ObjectMeta{Annotations: map[string]string{AnnoDataHash: hash},
			Labels: map[string]string{LabelRevision: rev}}
	}

	assert.Equal(t, "sha", r.revisionFor(ov, gitRevision{value: "sha"}, nil, "h"), "a resolved revision is used as is")
	assert.Equal(t, "old-sha", r.revisionFor(ov, failed, target("h", "old-sha"), "h"), "same content keeps the revision")
	assert.Equal(t, RevisionUnresolved, r.revisionFor(ov, failed, target("h", "old-sha"), "other"), "changed content")
	assert.Equal(t, RevisionUnresolved, r.revisionFor(ov, failed, nil, "h"),
		"no target of ours to compare with (new or adopted)")
	assert.Equal(t, RevisionUnresolved, r.revisionFor(ov, failed, target("h", ""), "h"), "no revision recorded")

	moved := ov.DeepCopy()
	moved.Status.ObservedRef = "release"
	assert.Equal(t, RevisionUnresolved, r.revisionFor(moved, failed, target("h", "old-sha"), "h"), "the ref changed")
}
