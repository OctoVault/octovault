package controller

import (
	"context"
	"strings"

	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
)

// 필드 인덱스. 인덱스를 쓰는 컨트롤러가 SetupWithManager 에서 등록한다. 등록과 조회가 같은 이름과 같은 키
// 함수를 쓰게, 이름과 키 함수는 여기에만 둔다.
const (
	// IndexCredentialsRef OctoRepository 의 "<spec.credentialsRef.namespace>/<spec.credentialsRef.name>".
	// 자격증명 Secret 이 바뀌면 그것을 쓰는 OctoRepository 를 찾는다.
	IndexCredentialsRef = "spec.credentialsRef.index"

	// IndexOctoRepositoryRef OctoVault 의 spec.octoRepositoryRef.name. OctoRepository 가 바뀌면 그것을 쓰는
	// OctoVault 를 찾는다.
	IndexOctoRepositoryRef = "spec.octoRepositoryRef.name"
)

// credentialsRefKey IndexCredentialsRef 의 키. 비어 있는 참조는 색인하지 않는다.
func credentialsRefKey(obj client.Object) []string {

	o := obj.(*octovaultv1alpha1.OctoRepository)
	ns := strings.TrimSpace(o.Spec.CredentialsRef.Namespace)
	name := strings.TrimSpace(o.Spec.CredentialsRef.Name)
	if ns == "" || name == "" {

		return nil
	}

	return []string{ns + "/" + name}
}

// octoRepositoryRefKey IndexOctoRepositoryRef 의 키.
func octoRepositoryRefKey(obj client.Object) []string {
	if name := obj.(*octovaultv1alpha1.OctoVault).Spec.OctoRepositoryRef.Name; name != "" {

		return []string{name}
	}

	return nil
}

// indexField mgr 의 캐시에 obj 종류의 필드 인덱스를 등록한다. manager 가 시작하기 전에 불러야 한다.
func indexField(mgr ctrl.Manager, obj client.Object, field string, key client.IndexerFunc) error {
	return mgr.GetFieldIndexer().IndexField(context.Background(), obj, field, key)
}
