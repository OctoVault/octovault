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

const (
	OctoRepoPhasePending string = "Pending"
	OctoRepoPhaseSynced  string = "Synced"
	OctoRepoPhaseFailed  string = "Failed"
)

// OctoRepositorySpec defines the desired state of OctoRepository
type OctoRepositorySpec struct {
	// INSERT ADDITIONAL SPEC FIELDS - desired state of cluster
	// Important: Run "make" to regenerate code after modifying this file
	// The following markers will use OpenAPI v3 schema to validate the value
	// More info: https://book.kubebuilder.io/reference/markers/crd-validation.html

	// Organization is the GitHub organization or user that owns the repository.
	// +kubebuilder:validation:Pattern=^github\.com\/[A-Za-z0-9_.-]+$
	Organization string `json:"organization"`

	// CredentialsRef is a reference to the Secret Object which stores credentials to GitHub repository.
	// +kubebuilder:validation:Required
	CredentialsRef NamespacedObjectRef `json:"credentialsRef"`

	// AllowedNamespaces lists the namespaces whose OctoVaults may use this OctoRepository.
	// The credentials can read every repository the token can, so restrict this in
	// multi-tenant clusters. Entries are exact namespace names; "*" allows every namespace.
	// When empty, OctoVaults in any namespace may use it, unless the controller runs with
	// --require-allowed-namespaces, in which case an empty list allows no namespace.
	// +optional
	// +listType=set
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=63
	// +kubebuilder:validation:items:Pattern=`^(\*|[a-z0-9]([-a-z0-9]*[a-z0-9])?)$`
	AllowedNamespaces []string `json:"allowedNamespaces,omitempty"`

	// ExternalSecrets limits which external secrets the values.yaml files fetched with this
	// OctoRepository may reference, per provider. Without it, anyone who can edit such a
	// values.yaml can read any secret the controller's cloud identity can read.
	// An absent or empty list allows every name for that provider, unless the controller runs
	// with --require-external-secret-allowlist, in which case it allows none.
	// The lists apply to every namespace in allowedNamespaces and every repository fetched with
	// this OctoRepository alike: they do not separate tenants that share one OctoRepository.
	// +optional
	ExternalSecrets *ExternalSecretsAllowlist `json:"externalSecrets,omitempty"`
}

// ExternalSecretsAllowlist name patterns allowed per external secret provider.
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
// that ID: name globs never match an ID.
type ExternalSecretsAllowlist struct {
	// AwsSecretsManager patterns for AwsSecretManager items (a secret name or ARN, as written).
	// +optional
	// +listType=set
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=2048
	// +kubebuilder:validation:items:Pattern=`^([^*?\[\\]*\*\*|(\*?[^*])*\*?)$`
	AwsSecretsManager []string `json:"awsSecretsManager,omitempty"`

	// AwsParameterStore patterns for AwsParameterStore items (a parameter name or ARN, as written).
	// +optional
	// +listType=set
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=2048
	// +kubebuilder:validation:items:Pattern=`^([^*?\[\\]*\*\*|(\*?[^*])*\*?)$`
	AwsParameterStore []string `json:"awsParameterStore,omitempty"`

	// NcpSecretManager patterns for NcpSecretManager items. They match the value written in
	// `name`, which is either a secret name or a secret ID: an item that references a secret by
	// ID is allowed only by an entry equal to that ID.
	// +optional
	// +listType=set
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=2048
	// +kubebuilder:validation:items:Pattern=`^([^*?\[\\]*\*\*|(\*?[^*])*\*?)$`
	NcpSecretManager []string `json:"ncpSecretManager,omitempty"`
}

// OctoRepositoryStatus defines the observed state of OctoRepository.
type OctoRepositoryStatus struct {

	// INSERT ADDITIONAL STATUS FIELD - define observed state of cluster
	// Important: Run "make" to regenerate code after modifying this file

	// ObservedGeneration 이 status 를 계산한 OctoRepository 의 metadata.generation.
	// metadata.generation 과 다르면 status 가 아직 최신 spec 을 반영하지 않은 것이다.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	Phase            string             `json:"phase,omitempty"` // Pending | Synced | Failed
	Message          string             `json:"message,omitempty"`
	Conditions       []metav1.Condition `json:"conditions,omitempty"`
	SyncedSecretName string             `json:"syncedSecretName,omitempty"`
	LastCheckedTime  *metav1.Time       `json:"lastCheckedTime,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:resource:scope=Cluster,shortName=orepo;or
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Owner",type=string,JSONPath=`.spec.organization`
// +kubebuilder:printcolumn:name="Secret",type=string,JSONPath=`.spec.credentialsRef.name`
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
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

func init() {

	SchemeBuilder.Register(&OctoRepository{}, &OctoRepositoryList{})
}
