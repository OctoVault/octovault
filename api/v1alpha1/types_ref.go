package v1alpha1

// NamespacedObjectRef references a namespaced object (e.g. Secret).
type NamespacedObjectRef struct {
	// Namespace 가리키는 객체의 네임스페이스. 네임스페이스 이름이므로 DNS-1123 label 이다(63자 이하, 소문자, 숫자, '-').
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	Namespace string `json:"namespace"`
	// Name 가리키는 객체(Secret)의 이름. DNS-1123 subdomain 이다(253자 이하, 소문자, 숫자, '-', '.').
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	Name string `json:"name"`
}

// LocalObjectRef is a reference to a local object, such as a Secret or ConfigMap.
type LocalObjectRef struct {
	// Name 가리키는 객체(OctoRepository)의 이름. DNS-1123 subdomain 이다(253자 이하, 소문자, 숫자, '-', '.').
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	Name string `json:"name"`
}
