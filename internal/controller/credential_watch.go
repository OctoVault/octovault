package controller

import (
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
)

// credentialsSecretEvents 자격증명 Secret watch 가 반응할 이벤트. 두 컨트롤러(OctoRepository 재검증, OctoVault
// 재동기화)가 같은 규칙을 쓴다.
//
//   - octovault.it/repository=true 라벨이 붙은 Secret 만 본다(repositoryToken 도 그것만 읽는다). 라벨을 떼거나
//     붙인 변경은 토큰을 읽을 수 있는지를 바꾸므로 반응한다.
//   - 그 밖의 수정은 토큰이 담긴 data 나 type 이 바뀐 경우만 본다. 메타데이터만 고친 쓰기(다른 도구의 어노테이션 등)나
//     informer 의 주기적 resync 마다 그 Secret 을 쓰는 모든 OctoRepository 와 OctoVault 가 GitHub 요청을 보내지 않게
//     한다.
func credentialsSecretEvents() predicate.Funcs {

	labelled := func(obj client.Object) bool { return obj.GetLabels()[LabelRepo] == LabelRepoTrue }

	return predicate.Funcs{
		CreateFunc:  func(e event.CreateEvent) bool { return labelled(e.Object) },
		DeleteFunc:  func(e event.DeleteEvent) bool { return labelled(e.Object) },
		GenericFunc: func(e event.GenericEvent) bool { return labelled(e.Object) },
		UpdateFunc: func(e event.UpdateEvent) bool {

			was, is := labelled(e.ObjectOld), labelled(e.ObjectNew)
			if was != is {

				return true
			}

			if !is {

				return false
			}

			before, ok1 := e.ObjectOld.(*corev1.Secret)
			after, ok2 := e.ObjectNew.(*corev1.Secret)
			if !ok1 || !ok2 {

				return true
			}

			return before.Type != after.Type || !equality.Semantic.DeepEqual(before.Data, after.Data)
		},
	}
}
