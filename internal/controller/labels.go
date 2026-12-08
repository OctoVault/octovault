package controller

import (
	"crypto/sha1"
	"encoding/hex"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
)

const (
	CondReady = "Ready"

	LabelManagedBy   = "app.kubernetes.io/managed-by"
	LabelOVOwnerNS   = "octovault.it/owner-ns"   // <namespace>
	LabelOVOwnerName = "octovault.it/owner-name" // <name>
	AnnoOVOwnerFull  = "octovault.it/owner"      // "<ns>/<name>"
	AnnoOVRetainedBy = "octovault.it/retained-from"
	// AnnoOVRetainedFromUID 대상을 놓아준 OctoVault 의 UID. 그 OctoVault 만 adopt 없이 다시 가져올 수 있다(releasedBy).
	AnnoOVRetainedFromUID = "octovault.it/retained-from-uid"
	// AnnoOVAdopt 이 값이 AdoptTrue 인 기존 대상만 OctoVault 가 이어받는다(claimTarget).
	AnnoOVAdopt = "octovault.it/adopt"
	AdoptTrue   = "true"
	// AnnoOVOwnerUID 대상을 관리하는 OctoVault 의 UID. 소유 판단에 ownerReference 대신 쓴다(target_ownership.go).
	AnnoOVOwnerUID = "octovault.it/owner-uid"
	FinalizerOV    = "octovault.it/finalizer"

	// LabelRevision 대상에 쓴 values.yaml 의 revision(revisionFor).
	LabelRevision = "reconcile.octovault.it/revision"

	// AnnoDataHash 대상에 쓴 data 의 해시. OctoVault 만 쓴다(upgradeManagedFields 가 이전 버전을 찾는 데에도 쓴다).
	AnnoDataHash = "reconcile.octovault.it/data-hash"
)

func labelSafe(v string) string {
	if len(v) <= 63 {

		return v
	}

	sum := sha1.Sum([]byte(v))
	return v[:31] + "-" + hex.EncodeToString(sum[:4])
}

func buildSysLabels(ov *octovaultv1alpha1.OctoVault, rev string) map[string]string {

	return map[string]string{
		"reconcile.octovault.it/managed-by": "octovault",
		"reconcile.octovault.it/owner":      labelSafe(ov.Name),
		LabelRevision:                       rev,
		LabelManagedBy:                      "octovault",
		LabelOVOwnerNS:                      ov.Namespace,
		LabelOVOwnerName:                    labelSafe(ov.Name),
	}
}

func buildSysAnnotations(ov *octovaultv1alpha1.OctoVault, dataHash string) map[string]string {

	return map[string]string{
		AnnoDataHash:    dataHash,
		AnnoOVOwnerFull: ov.Namespace + "/" + labelSafe(ov.Name),
		AnnoOVOwnerUID:  string(ov.UID),
	}
}
