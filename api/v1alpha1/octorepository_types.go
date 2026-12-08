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

// AllNamespaces spec.allowedNamespaces 에 넣으면 모든 네임스페이스를 명시적으로 허용한다.
// 컨트롤러가 --require-allowed-namespaces 로 빈 목록을 거부할 때도 유효하다.
const AllNamespaces = "*"

// OctoRepositoryPhase OctoRepository 검증의 요약. 자세한 상태는 Ready condition 에 있다.
// +kubebuilder:validation:Enum=Pending;Synced;Failed
type OctoRepositoryPhase string

const (
	// OctoRepoPhasePending 아직 검증 결과가 없다.
	OctoRepoPhasePending OctoRepositoryPhase = "Pending"
	// OctoRepoPhaseSynced 마지막 검증이 성공했다. 이후의 일시적 실패(Ready=Unknown)에도 유지된다.
	OctoRepoPhaseSynced OctoRepositoryPhase = "Synced"
	// OctoRepoPhaseFailed 고쳐야 하는 실패(Ready=False).
	OctoRepoPhaseFailed OctoRepositoryPhase = "Failed"
)

// OctoRepositorySpec defines the desired state of OctoRepository
type OctoRepositorySpec struct {
	// INSERT ADDITIONAL SPEC FIELDS - desired state of cluster
	// Important: Run "make" to regenerate code after modifying this file
	// The following markers will use OpenAPI v3 schema to validate the value
	// More info: https://book.kubebuilder.io/reference/markers/crd-validation.html

	// Organization is the GitHub organization or user that owns the repository.
	// owner 는 "." 로 시작할 수 없고 39자 이하다(internal/github 의 OwnerNamePattern 과 같은 규칙).
	// +kubebuilder:validation:Pattern=`^github\.com\/[A-Za-z0-9_-][A-Za-z0-9_.-]{0,38}$`
	Organization string `json:"organization"`

	// CredentialsRef is a reference to the Secret Object which stores credentials to GitHub repository.
	// +kubebuilder:validation:Required
	CredentialsRef NamespacedObjectRef `json:"credentialsRef"`

	// AllowedNamespaces lists the namespaces whose OctoVaults may use this OctoRepository.
	// The credentials can read every repository the token can, so restrict this in
	// multi-tenant clusters. Entries are exact namespace names; "*" allows every namespace.
	// When empty, OctoVaults in any namespace may use it, unless the controller runs with
	// --require-allowed-namespaces, in which case an empty list allows no namespace.
	// At most 1024 entries; use "*" for more.
	// +optional
	// +listType=set
	// +kubebuilder:validation:MaxItems=1024
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=63
	// +kubebuilder:validation:items:Pattern=`^(\*|[a-z0-9]([-a-z0-9]*[a-z0-9])?)$`
	AllowedNamespaces []string `json:"allowedNamespaces,omitempty"`

	// ExternalSecrets limits which external secrets the values.yaml files fetched with this
	// OctoRepository may reference, per provider and per namespace. Without it, anyone who can
	// edit such a values.yaml can read any secret the controller's cloud identity can read.
	// An absent or empty list allows every name for that provider, unless the controller runs
	// with --require-external-secret-allowlist, in which case it allows none.
	// Every entry names the namespaces it applies to, so tenants that share one OctoRepository
	// can be given different secrets. The lists do not tell apart the repositories an
	// OctoVault in the same namespace fetches from.
	// +optional
	ExternalSecrets *ExternalSecretsAllowlist `json:"externalSecrets,omitempty"`
}

// ExternalSecretsAllowlist entries allowed per external secret provider.
//
// An item is allowed if at least one entry of its provider's list applies to the OctoVault's
// namespace (namespaces holds that namespace or "*") and its pattern matches the item's name.
// When a list is not empty, a namespace that no entry applies to is allowed nothing from it.
//
// Each pattern is matched against the item's `name` exactly as written in values.yaml
// (leading and trailing spaces removed), case-sensitively:
//   - a pattern ending in "**" matches every name that starts with the text before it,
//     which is compared literally ("prod/**" matches "prod/db" and "prod/a/b"; "**" matches everything);
//   - any other pattern is matched segment by segment, split at "/": pattern and name must have
//     the same number of segments, and each segment is a path.Match glob ("*" any run of
//     characters, "?" one character, "[...]" a character class). So nothing in it matches "/"
//     ("prod/*" matches "prod/db" but not "prod/a/b"; "prod[^x]db" does not match "prod/db").
//
// A malformed glob matches nothing.
//
// An AwsParameterStore item whose name is a Secrets Manager reference
// (/aws/reference/secretsmanager/<secret-id>, also as a parameter ARN) reads a Secrets Manager
// secret, so it is checked against AwsSecretsManager with <secret-id> as the name.
// An NcpSecretManager item that references a secret by ID is allowed only by an entry equal to
// that ID (or by "**" alone, which allows everything): name globs never match an ID.
type ExternalSecretsAllowlist struct {
	// AwsSecretsManager entries for AwsSecretManager items (a secret name or ARN, as written).
	// At most 256 entries.
	// +optional
	// +listType=map
	// +listMapKey=pattern
	// +kubebuilder:validation:MaxItems=256
	AwsSecretsManager []ExternalSecretRule `json:"awsSecretsManager,omitempty"`

	// AwsParameterStore entries for AwsParameterStore items (a parameter name or ARN, as written).
	// At most 256 entries.
	// +optional
	// +listType=map
	// +listMapKey=pattern
	// +kubebuilder:validation:MaxItems=256
	AwsParameterStore []ExternalSecretRule `json:"awsParameterStore,omitempty"`

	// NcpSecretManager entries for NcpSecretManager items. Patterns match the value written in
	// `name`, which is either a secret name or a secret ID: an item that references a secret by
	// ID is allowed only by an entry equal to that ID. At most 256 entries.
	// +optional
	// +listType=map
	// +listMapKey=pattern
	// +kubebuilder:validation:MaxItems=256
	NcpSecretManager []ExternalSecretRule `json:"ncpSecretManager,omitempty"`
}

// ExternalSecretRule allows the external secrets whose name matches Pattern to the OctoVaults
// in Namespaces.
type ExternalSecretRule struct {
	// Pattern the item's `name` must match, as written in values.yaml and case-sensitively.
	// A trailing "**" matches every name that starts with the text before it (compared literally;
	// "**" is allowed nowhere else, and no glob character may come before it). Any other pattern
	// is matched segment by segment, split at "/", with path.Match globs, so nothing in it
	// matches "/". A malformed glob matches nothing.
	// An AWS name given as an ARN (which can point at another account) is matched only by a
	// pattern that starts with "arn:" (or by "**" alone): the five fields before the resource are
	// matched one by one, and the resource like a name.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=2048
	// +kubebuilder:validation:Pattern=`^([^*?\[\\]*\*\*|(\*?[^*])*\*?)$`
	Pattern string `json:"pattern"`

	// Namespaces the entry applies to: exact namespace names, or "*" for every namespace the
	// OctoRepository's allowedNamespaces lets in. Required, so that an entry written for one
	// tenant is not opened to the other namespaces sharing the OctoRepository by accident.
	// At most 1024 entries, like allowedNamespaces.
	// +listType=set
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=1024
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=63
	// +kubebuilder:validation:items:Pattern=`^(\*|[a-z0-9]([-a-z0-9]*[a-z0-9])?)$`
	Namespaces []string `json:"namespaces"`
}

// OctoRepositoryStatus defines the observed state of OctoRepository.
type OctoRepositoryStatus struct {

	// INSERT ADDITIONAL STATUS FIELD - define observed state of cluster
	// Important: Run "make" to regenerate code after modifying this file

	// ObservedGeneration 이 status 를 계산한 OctoRepository 의 metadata.generation.
	// metadata.generation 과 다르면 status 가 아직 최신 spec 을 반영하지 않은 것이다.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	Phase OctoRepositoryPhase `json:"phase,omitempty"`

	ReconcileStatus `json:",inline"`

	// SyncedSecretName 마지막으로 접근 검증에 성공했을 때 쓴 자격증명 Secret 의 이름(spec.credentialsRef.name)만
	// 담는다. 네임스페이스(spec.credentialsRef.namespace)는 담지 않으므로 이 값만으로는 어느 Secret 을 검증했는지 알 수
	// 없다. spec.credentialsRef.namespace 를 바꾼 뒤에는 마지막 성공이 옛 네임스페이스의 Secret 으로 검증한 것이든 새
	// 네임스페이스의 Secret 으로 검증한 것이든 값이 같다. 마지막으로 성공한 결과의 기록이므로 실패(InvalidOrganization, CredentialsNotFound,
	// AccessDenied 등)해도 바꾸지 않는다. 지금의 결과는 Ready condition 이 보여 준다.
	SyncedSecretName string `json:"syncedSecretName,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:resource:scope=Cluster,shortName=orepo;or
// +kubebuilder:metadata:annotations="octovault.it/schema-revision=5"
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Owner",type=string,JSONPath=`.spec.organization`
// +kubebuilder:printcolumn:name="Secret",type=string,JSONPath=`.spec.credentialsRef.name`
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Reason",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].reason`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
// OctoRepository is the connection for the GItHub repository.
type OctoRepository struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is a standard object metadata
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// spec defines the desired state of OctoRepository
	// +required
	Spec OctoRepositorySpec `json:"spec"`

	// status defines the observed state of OctoRepository
	// +optional
	Status OctoRepositoryStatus `json:"status,omitempty,omitzero"`
}

// +kubebuilder:object:root=true

// OctoRepositoryList contains a list of OctoRepository
type OctoRepositoryList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []OctoRepository `json:"items"`
}
