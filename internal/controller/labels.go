package controller

import (
	"crypto/sha1"
	"encoding/hex"
	"maps"
	"slices"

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

	// ManagedByValue OctoVault 가 만든 대상의 LabelManagedBy 값. 대상 메타데이터 캐시도 이 값으로 범위를 좁힌다.
	ManagedByValue = "octovault"

	// labelLegacyManagedBy / labelLegacyOwner 이전 버전부터 붙여 온 라벨. 이 라벨로 대상을 고르는 사용자가 있을
	// 수 있어 계속 붙인다. labelLegacyOwner 는 대상을 놓아줄 때 지운다(releasedOwnerLabels).
	labelLegacyManagedBy = "reconcile.octovault.it/managed-by"
	labelLegacyOwner     = "reconcile.octovault.it/owner"
)

// systemLabelKeys / systemAnnotationKeys 컨트롤러가 대상에 붙이는 키. 붙이는 함수(buildSysLabels,
// buildSysAnnotations)에서 뽑아, 키를 더하면 watch 필터(targetChanged)도 함께 그 키를 본다.
var (
	systemLabelKeys      = slices.Sorted(maps.Keys(buildSysLabels(&octovaultv1alpha1.OctoVault{}, "")))
	systemAnnotationKeys = slices.Sorted(maps.Keys(buildSysAnnotations(&octovaultv1alpha1.OctoVault{}, "")))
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
		labelLegacyManagedBy: ManagedByValue,
		labelLegacyOwner:     labelSafe(ov.Name),
		LabelRevision:        rev,
		LabelManagedBy:       ManagedByValue,
		LabelOVOwnerNS:       ov.Namespace,
		LabelOVOwnerName:     labelSafe(ov.Name),
	}
}

func buildSysAnnotations(ov *octovaultv1alpha1.OctoVault, dataHash string) map[string]string {

	return map[string]string{
		AnnoDataHash:    dataHash,
		AnnoOVOwnerFull: ov.Namespace + "/" + labelSafe(ov.Name),
		AnnoOVOwnerUID:  string(ov.UID),
	}
}
