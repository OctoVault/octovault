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
	// AnnoOVAdopt 이 값이 "true" 인 기존 대상만 OctoVault 가 이어받는다(claimTarget).
	AnnoOVAdopt = "octovault.it/adopt"
	// AnnoOVOwnerUID 대상을 관리하는 OctoVault 의 UID. 소유 판단에 ownerReference 대신 쓴다(target_ownership.go).
	AnnoOVOwnerUID = "octovault.it/owner-uid"
	FinalizerOV    = "octovault.it/finalizer"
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
		"reconcile.octovault.it/revision":   rev,
		LabelManagedBy:                      "octovault",
		LabelOVOwnerNS:                      ov.Namespace,
		LabelOVOwnerName:                    labelSafe(ov.Name),
	}
}

func buildSysAnnotations(ov *octovaultv1alpha1.OctoVault, dataHash string) map[string]string {

	return map[string]string{
		"reconcile.octovault.it/data-hash": dataHash,
		AnnoOVOwnerFull:                    ov.Namespace + "/" + labelSafe(ov.Name),
		AnnoOVOwnerUID:                     string(ov.UID),
	}
}
