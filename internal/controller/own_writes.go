package controller

import (
	"slices"
	"sync"

	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// ownWrites 컨트롤러가 대상에 마지막으로 쓴 결과의 resourceVersion(대상 namespace/이름별).
//
// 대상 watch 는 컨트롤러가 책임지는 부분이 바뀐 변경에 반응한다(targetChanged). 컨트롤러 자신이 쓴 것도 그런
// 변경이라(revision 라벨, 해시 어노테이션 등) 쓰고 나면 그 이벤트로 OctoVault 를 한 번 더 reconcile 했다. 그
// reconcile 은 GitHub 에 다시 묻고(ETag 로 304) 바뀐 것이 없어 끝나므로 낭비다. 쓰기의 응답에 담긴 resourceVersion 을
// 남겨 두고, 이벤트의 새 객체가 바로 그 버전이면 무시한다.
//
// 다른 주체가 그 뒤에 쓰면 resourceVersion 이 달라지므로 놓치지 않는다. 응답을 남기기 전에 이벤트가 먼저 오면 예전처럼
// 한 번 더 reconcile 할 뿐이다. watch 가 끊겨 여러 변경이 한 이벤트로 합쳐져도, 마지막이 컨트롤러의 쓰기면 그 쓰기가
// 컨트롤러가 책임지는 필드를 모두 원하는 값으로 둔 상태라 다시 볼 것이 없다.
//
// 한 reconcile 이 대상을 두 번 쓸 수 있다(upgradeManagedFields 의 patch 다음 apply). 이벤트는 쓰기마다 오므로
// 마지막 몇 번의 resourceVersion 을 남긴다(ownWritesKept).
//
// 남기는 것은 쓴 뒤에도 그 OctoVault 가 대상을 가지고 있는 쓰기뿐이다(만들기, 적용, 정리). 그 변경에 반응할
// OctoVault 는 쓴 OctoVault 자신뿐이기 때문이다. 대상을 놓아주는 쓰기는 남기지 않는다. 그 이벤트로 대상을 넘겨받으려고
// 기다리는 다른 OctoVault(octovault.it/adopt)가 깨어나야 한다(patchTarget).
//
// 대상이 지워지거나 watch 범위(managed-by 라벨)를 벗어나면(Delete 이벤트) 항목을 지운다.
//
// 종류(ConfigMap, Secret)는 키에 넣지 않는다. resourceVersion 은 쓰기마다 클러스터에서 하나뿐이라 다른 종류의 같은
// 이름 객체가 같은 값을 가질 수 없다. 두 종류가 한 항목을 덮어쓰면 한 번 더 reconcile 할 뿐, 남의 변경을 놓치지 않는다.
type ownWrites struct {
	mu sync.Mutex
	rv map[types.NamespacedName][]string
}

// ownWritesKept 대상마다 남기는 resourceVersion 수. 한 reconcile 의 쓰기 수보다 넉넉하면 된다.
const ownWritesKept = 4

// record 컨트롤러가 obj 를 썼다. obj 는 쓰기의 응답을 담고 있어야 한다(Create, Patch, Apply 가 채운다).
func (w *ownWrites) record(obj client.Object) {
	if obj.GetResourceVersion() == "" {

		return
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	if w.rv == nil {

		w.rv = map[types.NamespacedName][]string{}
	}
	key := client.ObjectKeyFromObject(obj)
	kept := append(w.rv[key], obj.GetResourceVersion())
	if len(kept) > ownWritesKept {

		kept = kept[len(kept)-ownWritesKept:]
	}
	w.rv[key] = kept
}

// ours obj 가 컨트롤러가 최근에 쓴 바로 그 버전인지.
func (w *ownWrites) ours(obj client.Object) bool {

	w.mu.Lock()
	defer w.mu.Unlock()

	return slices.Contains(w.rv[client.ObjectKeyFromObject(obj)], obj.GetResourceVersion())
}

// forget obj 의 항목을 지운다.
func (w *ownWrites) forget(obj client.Object) {

	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.rv, client.ObjectKeyFromObject(obj))
}
