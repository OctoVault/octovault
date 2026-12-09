/*
Copyright 2025 octovault.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// EDIT THIS FILE!  THIS IS SCAFFOLDING FOR YOU TO OWN!
// NOTE: json tags are required.  Any new fields you add must have json tags for the fields to be serialized.

// OctoVaultPhase OctoVault 동기화의 요약. 자세한 상태는 Ready condition 에 있다.
// +kubebuilder:validation:Enum=Pending;Synced;Failed
type OctoVaultPhase string

const (
	// OVPhasePending 아직 동기화 결과가 없다.
	OVPhasePending OctoVaultPhase = "Pending"
	// OVPhaseSynced 마지막 결과가 성공이다. 이후의 일시적 실패(Ready=Unknown)에도 유지된다.
	OVPhaseSynced OctoVaultPhase = "Synced"
	// OVPhaseFailed 고쳐야 하는 실패(Ready=False).
	OVPhaseFailed OctoVaultPhase = "Failed"
)

type OutputType string

const (
	OutputConfigMap OutputType = "ConfigMap"
	OutputSecret    OutputType = "Secret"
)

// ExternalRefStatus 외부 소스(AWS SM 등)의 버전/스테이지 정보를 표시
type ExternalRefStatus struct {
	// Provider 예: "AwsSecretsManager"
	// +optional
	Provider string `json:"provider,omitempty"`

	// Name 외부 시크릿 식별자
	// +optional
	Name string `json:"name,omitempty"`

	// VersionID 현재 사용된 버전
	// +optional
	VersionID string `json:"versionID,omitempty"`

	// VersionStages 예) ["AWSCURRENT"]
	// +optional
	VersionStages []string `json:"versionStages,omitempty"`

	// Key OctoVault values.yaml의 data.key (어떤 키가 이 외부 ref를 사용했는지)
	// +optional
	Key string `json:"key,omitempty"`
}

// OctoVaultSpec defines the desired state of OctoVault
type OctoVaultSpec struct {
	// More info: https://book.kubebuilder.io/reference/markers/crd-validation.html

	// GitHub 자격 증명 소스 (OctoRepository)
	// +kubebuilder:validation:Required
	OctoRepositoryRef LocalObjectRef `json:"octoRepositoryRef"`

	// 저장소 이름: "repo" 또는 "owner/repo". owner 는 "." 로 시작할 수 없고 39자 이하이며, 저장소 이름은 "." 나 ".." 일 수 없다
	// (internal/github 의 OwnerNamePattern, RepositoryNamePattern 과 같은 규칙).
	// +kubebuilder:validation:Pattern=`^([A-Za-z0-9_-][A-Za-z0-9_.-]{0,38}\/)?([A-Za-z0-9_-][A-Za-z0-9_.-]*|\.[A-Za-z0-9_-][A-Za-z0-9_.-]*|\.\.[A-Za-z0-9_.-]+)$`
	Repository string `json:"repository"`

	// values.yaml 위치 ("path/to/values.yaml"). 빈 세그먼트("a//b")와 "." 나 ".." 세그먼트는 쓸 수 없다.
	// GitHub 은 요청 경로의 ".." 를 정규화하므로, 허용하면 다른 저장소의 파일을 가리킬 수 있다.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:Pattern=`^\/?(([^\/.][^\/]*|\.[^\/.][^\/]*|\.\.[^\/]+)\/)*[^\/]*\.ya?ml$`
	// +kubebuilder:validation:Required
	Path string `json:"path"`

	// +optional
	// +kubebuilder:validation:Pattern=^[A-Za-z0-9._\/\-]+$
	GitRef string `json:"gitRef,omitempty"`

	// 적용 대상 리소스 이름/네임스페이스. ConfigMap/Secret 이름이므로 DNS-1123 subdomain 이어야 한다(253자 이하,
	// 소문자, 숫자, '-', '.'). 다른 이름은 API 서버가 대상을 만들 때 거부해, 받아 두어도 동기화되지 않는다.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	TargetName string `json:"targetName"`

	// TargetNamespace Deprecated: 대상은 언제나 OctoVault 의 네임스페이스에 만든다. 호환을 위해 비었거나 그
	// 네임스페이스와 같은 값만 받고, 다른 값이면 InvalidTargetNamespace 로 실패한다. 지우는 것을 권한다.
	// +optional
	TargetNamespace string `json:"targetNamespace,omitempty"`

	// 폴링 간격. s/m/h 단위의 Go duration (예: 90s, 5m, 1h30m). Default: 5m(0s, 0m 처럼 0 인 값도 기본값), 최소 30s.
	//
	// 폴링 1회당 GitHub API 요청 1개를 소모한다. 내용이 바뀌지 않았다면 조건부 요청이
	// 304 로 처리되어 rate limit 에 카운트되지 않지만, 값을 과도하게 낮추면
	// PAT 한도(5000/h)를 빠르게 소모한다. 0 보다 크고 30s 보다 짧으면 30s 로 올려 쓴다.
	// +optional
	// +kubebuilder:default="5m"
	// +kubebuilder:validation:Pattern=^([0-9]+(s|m|h))+$
	// +kubebuilder:validation:XValidation:rule="duration(self) >= duration('0s')",message="pollInterval is out of range"
	PollInterval string `json:"pollInterval,omitempty"`
}

// OctoVaultStatus defines the observed state of OctoVault.
type OctoVaultStatus struct {
	// ObservedGeneration 이 status 를 계산한 OctoVault 의 metadata.generation.
	// metadata.generation 과 다르면 status 가 아직 최신 spec 을 반영하지 않은 것이다.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// +optional
	Phase OctoVaultPhase `json:"phase,omitempty"`

	ReconcileStatus `json:",inline"`

	// LastSyncedTime 지금의 동기화 결과(리비전, 대상, 외부 참조, Ready)를 처음 기록한 시각. 같은 결과를
	// 다시 확인한 poll 에서는 바뀌지 않는다. 실패해도 지우지 않는다(마지막으로 성공한 결과의 시각).
	// +optional
	LastSyncedTime *metav1.Time `json:"lastSyncedTime,omitempty"`

	// +optional
	ObservedRevision string `json:"observedRevision,omitempty"`

	// +optional
	ResolvedType string `json:"resolvedType,omitempty"` // ConfigMap | Secret

	// TargetUID 마지막으로 만들거나 갱신한 대상(ConfigMap/Secret)의 UID. 대상의 octovault.it/owner-uid
	// 어노테이션이 지워져도(예: 옛 manifest 를 다시 apply) 이 값으로 소유를 확인하고 어노테이션을 되살린다.
	// 컨트롤러만 쓴다.
	// +optional
	TargetUID string `json:"targetUID,omitempty"`

	// ObservedRef 마지막 동기화에 쓴 git ref (spec.gitRef, 비었으면 GIT_REF).
	// 둘 다 비어 있으면 저장소 기본 브랜치를 썼다는 뜻으로 비워 둔다.
	// +optional
	ObservedRef string `json:"observedRef,omitempty"`

	// 외부 참조들의 현재 버전/스테이지 정보
	// +optional
	ExternalRefs []ExternalRefStatus `json:"externalRefs,omitempty"`

	// ExternalRefsSummary 외부 참조를 한 줄로 요약한 것(key=name@버전[stage]; ...). kubectl get -o wide 의
	// External 열에 보인다. 자세한 값은 externalRefs 에 있다.
	// +optional
	ExternalRefsSummary string `json:"externalRefsSummary,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:resource:scope=Namespaced,shortName=ov;ovl
// +kubebuilder:metadata:annotations="octovault.it/schema-revision=5"
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="OctoRepositoryRef",type=string,JSONPath=`.spec.octoRepositoryRef.name`
// +kubebuilder:printcolumn:name="Repo",type=string,JSONPath=`.spec.repository`
// +kubebuilder:printcolumn:name="Ref",type=string,JSONPath=`.status.observedRef`
// +kubebuilder:printcolumn:name="Type",type=string,JSONPath=`.status.resolvedType`
// +kubebuilder:printcolumn:name="Target",type=string,JSONPath=`.spec.targetName`
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Rev",type=string,JSONPath=`.status.observedRevision`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Reason",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].reason`
// +kubebuilder:printcolumn:name="External",type=string,JSONPath=`.status.externalRefsSummary`,priority=1
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
// OctoVault is the Schema for the octovaults API
type OctoVault struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is a standard object metadata
	// +optional
	metav1.ObjectMeta `json:"metadata,omitempty,omitzero"`

	// spec defines the desired state of OctoVault
	// +required
	Spec OctoVaultSpec `json:"spec"`

	// status defines the observed state of OctoVault
	// +optional
	Status OctoVaultStatus `json:"status,omitempty,omitzero"`
}

// +kubebuilder:object:root=true
// OctoVaultList contains a list of OctoVault
type OctoVaultList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []OctoVault `json:"items"`
}
