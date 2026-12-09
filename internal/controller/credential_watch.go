package controller

import (
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
)

// credentialsSecretEvents 자격증명 Secret watch 가 반응할 이벤트. 두 컨트롤러(OctoRepository 재검증, OctoVault
// 재동기화)가 같은 규칙을 쓴다.
//
//   - octovault.it/repository=true 라벨이 붙은 Secret 만 본다(repositoryToken 도 그것만 읽는다).
//   - 수정은 토큰을 읽은 결과(readCredentialsSecret: 라벨, 토큰, 실패 이유와 안내)가 바뀐 경우만 본다. 필드 목록을
//     따로 두지 않고 읽는 함수의 결과를 견주므로, 읽는 규칙이 바뀌어도 watch 가 함께 따라간다. 결과를 바꾸지 않는
//     쓰기(다른 도구의 어노테이션, 읽지 않는 type)나 informer 의 주기적 resync 마다 그 Secret 을 쓰는 모든
//     OctoRepository 와 OctoVault 가 GitHub 요청을 보내지 않게 한다.
func credentialsSecretEvents() predicate.Funcs {

	labelled := func(obj client.Object) bool { return obj.GetLabels()[LabelRepo] == LabelRepoTrue }

	return predicate.Funcs{
		CreateFunc:  func(e event.CreateEvent) bool { return labelled(e.Object) },
		DeleteFunc:  func(e event.DeleteEvent) bool { return labelled(e.Object) },
		GenericFunc: func(e event.GenericEvent) bool { return labelled(e.Object) },
		UpdateFunc: func(e event.UpdateEvent) bool {

			before, ok1 := e.ObjectOld.(*corev1.Secret)
			after, ok2 := e.ObjectNew.(*corev1.Secret)
			if !ok1 || !ok2 {

				return labelled(e.ObjectOld) || labelled(e.ObjectNew)
			}

			return readCredentialsSecret(before) != readCredentialsSecret(after)
		},
	}
}
