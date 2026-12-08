package controller

import (
	"context"
	"fmt"
	"sync"

	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
)

// 필드 인덱스. 등록(ensureIndexes)과 조회(octoRepositoriesUsing, octoVaultsUsing)가 같은 이름과 같은 키 함수를
// 쓰게, 이름과 키 함수는 여기에만 둔다.
const (
	// IndexCredentialsRef OctoRepository 의 "<spec.credentialsRef.namespace>/<spec.credentialsRef.name>".
	// 자격증명 Secret 이 바뀌면 그것을 쓰는 OctoRepository 를 찾는다.
	IndexCredentialsRef = "spec.credentialsRef.index"

	// IndexOctoRepositoryRef OctoVault 의 spec.octoRepositoryRef.name. OctoRepository 가 바뀌면 그것을 쓰는
	// OctoVault 를 찾는다.
	IndexOctoRepositoryRef = "spec.octoRepositoryRef.name"
)

// credentialsKey orepo 의 자격증명 Secret. 인덱스(credentialsRefKey)와 토큰을 읽는 곳(repositoryToken)이 이것
// 하나를 써서, Secret 이벤트로 찾은 OctoRepository 가 같은 Secret 을 읽는다. 값을 고치지 않는다(공백을 떼지
// 않는다). CRD 가 형식을 검사하고, 검사 전에 만들어진 객체는 두 곳에서 똑같이 없는 Secret 이 된다.
func credentialsKey(orepo *octovaultv1alpha1.OctoRepository) types.NamespacedName {

	return types.NamespacedName{Namespace: orepo.Spec.CredentialsRef.Namespace, Name: orepo.Spec.CredentialsRef.Name}
}

// credentialsRefKey IndexCredentialsRef 의 키("<namespace>/<name>"). 비어 있는 참조는 색인하지 않는다.
func credentialsRefKey(obj client.Object) []string {

	key := credentialsKey(obj.(*octovaultv1alpha1.OctoRepository))
	if key.Namespace == "" || key.Name == "" {

		return nil
	}

	return []string{key.String()}
}

// octoRepositoryRefKey IndexOctoRepositoryRef 의 키.
func octoRepositoryRefKey(obj client.Object) []string {
	if name := obj.(*octovaultv1alpha1.OctoVault).Spec.OctoRepositoryRef.Name; name != "" {

		return []string{name}
	}

	return nil
}

// fieldIndexes 이 패키지의 필드 인덱스 전부.
var fieldIndexes = []struct {
	newObj func() client.Object
	field  string
	key    client.IndexerFunc
}{
	{func() client.Object { return &octovaultv1alpha1.OctoRepository{} }, IndexCredentialsRef, credentialsRefKey},
	{func() client.Object { return &octovaultv1alpha1.OctoVault{} }, IndexOctoRepositoryRef, octoRepositoryRefKey},
}

var (
	indexedMu sync.Mutex
	indexed   = map[ctrl.Manager]bool{}
)

// ensureIndexes mgr 의 캐시에 fieldIndexes 를 모두 등록한다. 두 컨트롤러의 watch 가 인덱스를 함께 쓰므로(자격증명
// Secret → OctoRepository → OctoVault), 각자 필요한 것만 등록하면 컨트롤러 하나만 붙인 구성에서 매핑이 실패한다.
// 같은 인덱스를 두 번 등록하면 controller-runtime 이 에러를 내므로 manager 마다 한 번만 등록한다. manager 가
// 시작하기 전에 불러야 한다(SetupWithManager).
func ensureIndexes(mgr ctrl.Manager) error {

	indexedMu.Lock()
	defer indexedMu.Unlock()
	if indexed[mgr] {

		return nil
	}

	for _, ix := range fieldIndexes {
		if err := mgr.GetFieldIndexer().IndexField(context.Background(), ix.newObj(), ix.field, ix.key); err != nil {

			return fmt.Errorf("index %s: %w", ix.field, err)
		}
	}
	indexed[mgr] = true

	return nil
}

// octoRepositoriesUsing secret 을 자격증명으로 쓰는 OctoRepository 의 이름들.
func octoRepositoriesUsing(ctx context.Context, c client.Reader, secret types.NamespacedName) ([]string, error) {

	var list octovaultv1alpha1.OctoRepositoryList
	if err := c.List(ctx, &list, client.MatchingFields{IndexCredentialsRef: secret.String()}); err != nil {

		return nil, err
	}

	names := make([]string, 0, len(list.Items))
	for i := range list.Items {

		names = append(names, list.Items[i].Name)
	}

	return names, nil
}

// octoVaultsUsing orepo 라는 OctoRepository 를 쓰는 OctoVault 들의 reconcile 요청.
func octoVaultsUsing(ctx context.Context, c client.Reader, orepo string) ([]reconcile.Request, error) {

	var list octovaultv1alpha1.OctoVaultList
	if err := c.List(ctx, &list, client.MatchingFields{IndexOctoRepositoryRef: orepo}); err != nil {

		return nil, err
	}

	reqs := make([]reconcile.Request, 0, len(list.Items))
	for i := range list.Items {

		reqs = append(reqs, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&list.Items[i])})
	}

	return reqs, nil
}
