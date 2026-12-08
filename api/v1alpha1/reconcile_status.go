package v1alpha1

import metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

// ReconcileStatus OctoVault 와 OctoRepository 의 status 가 함께 갖는 필드. 두 status 에 json:",inline" 으로 넣으므로
// 직렬화 형식과 CRD 스키마는 필드를 status 마다 따로 적었을 때와 같다.
//
// phase 와 observedGeneration 은 넣지 않는다. phase 는 CRD 마다 허용하는 값(enum)이 다르고, observedGeneration 은
// CRD 마다 설명이 다르다(어느 리소스의 generation 인지).
type ReconcileStatus struct {
	// +optional
	Message string `json:"message,omitempty"`

	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// LastHandledReconcileAt 마지막으로 처리한 reconcile.octovault.it/requestedAt annotation 의 값.
	// +optional
	LastHandledReconcileAt string `json:"lastHandledReconcileAt,omitempty"`
}

// 아래 메서드는 컨트롤러가 두 status 의 규칙(실패 기록, 결과 비교, 기록)을 한 번만 쓰도록, 규칙이 다루는 공통 필드와
// phase 를 다루게 한다. phase 는 CRD 마다 타입이 다르므로 Failed 로 두는 것만 연다.

// GetReconcileStatus 공통 필드.
func (in *OctoVaultStatus) GetReconcileStatus() *ReconcileStatus {
	return &in.ReconcileStatus
}

// GetObservedGeneration status 를 계산한 metadata.generation.
func (in *OctoVaultStatus) GetObservedGeneration() int64 {
	return in.ObservedGeneration
}

// SetObservedGeneration status 를 계산한 metadata.generation 을 기록한다.
func (in *OctoVaultStatus) SetObservedGeneration(generation int64) {

	in.ObservedGeneration = generation
}

// SetFailedPhase phase 를 Failed 로 둔다.
func (in *OctoVaultStatus) SetFailedPhase() {

	in.Phase = OVPhaseFailed
}

// GetReconcileStatus 공통 필드.
func (in *OctoRepositoryStatus) GetReconcileStatus() *ReconcileStatus {
	return &in.ReconcileStatus
}

// GetObservedGeneration status 를 계산한 metadata.generation.
func (in *OctoRepositoryStatus) GetObservedGeneration() int64 {
	return in.ObservedGeneration
}

// SetObservedGeneration status 를 계산한 metadata.generation 을 기록한다.
func (in *OctoRepositoryStatus) SetObservedGeneration(generation int64) {

	in.ObservedGeneration = generation
}

// SetFailedPhase phase 를 Failed 로 둔다.
func (in *OctoRepositoryStatus) SetFailedPhase() {

	in.Phase = OctoRepoPhaseFailed
}
