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

// Package v1alpha1 contains API Schema definitions for the octovault v1alpha1 API group.
// +kubebuilder:object:generate=true
// +groupName=octovault.it
package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

var (
	// GroupVersion is group version used to register these objects.
	GroupVersion = schema.GroupVersion{Group: "octovault.it", Version: "v1alpha1"}

	// SchemeBuilder is used to add go types to the GroupVersionKind scheme. API 패키지는 apimachinery 만 쓴다
	// (controller-runtime 의 scheme.Builder 는 이 패키지를 가져다 쓰는 쪽에 controller-runtime 을 끌어들인다).
	SchemeBuilder = runtime.NewSchemeBuilder(addKnownTypes)

	// AddToScheme adds the types in this group-version to the given scheme.
	AddToScheme = SchemeBuilder.AddToScheme
)

// addKnownTypes 이 그룹 버전의 타입을 scheme 에 등록한다.
func addKnownTypes(s *runtime.Scheme) error {

	s.AddKnownTypes(GroupVersion, &OctoVault{}, &OctoVaultList{}, &OctoRepository{}, &OctoRepositoryList{})
	metav1.AddToGroupVersion(s, GroupVersion)

	return nil
}

// SchemaRevisionAnnotation CRD 에 붙는 스키마 리비전 annotation. 값은 정수 문자열이다.
const SchemaRevisionAnnotation = "octovault.it/schema-revision"

// SchemaRevision 이 컨트롤러가 기대하는 CRD 스키마 리비전. 설치된 두 CRD 의 SchemaRevisionAnnotation 이 이보다
// 작거나 없으면 컨트롤러는 시작하지 않는다(helm upgrade 는 crds/ 를 갱신하지 않고, 옛 스키마는 모르는 필드를
// 조용히 지우거나 새 검증 규칙 없이 값을 받는다).
//
// CRD 스키마를 바꾸면 이 값을 1 올리고, 두 타입의 +kubebuilder:metadata:annotations 마커도 같은 값으로 고친다.
// api/v1alpha1 의 테스트가 스키마 지문으로 이를 강제한다.
const SchemaRevision = 5
