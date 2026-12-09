package controller

import (
	"context"
	"errors"
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
)

// 대상(ConfigMap/Secret) 소유는 ownerReference 가 아니라 어노테이션과 라벨로 표시한다.
//
// ownerReference 를 붙이면 쿠버네티스 GC 가 OctoVault 삭제 때 대상을 함께 지울 수 있다.
// 파이널라이저가 먼저 ownerReference 를 떼면 되지만, foreground 삭제(kubectl --cascade=foreground,
// Argo CD 앱 삭제)에서는 GC 가 dependent 를 바로 지우기 시작해 파이널라이저와 경쟁하게 되고,
// blockOwnerDeletion 으로도 막을 수 없다. "OctoVault 를 지워도 대상은 남는다"를 모든 삭제 방식에서
// 지키기 위해 GC 가 볼 수 있는 소유 관계를 아예 만들지 않는다.
//
//   - octovault.it/owner-uid: 관리하는 OctoVault 의 UID. 소유 판단의 기준이다.
//   - status.targetUID: 이 OctoVault 가 마지막으로 쓴 대상의 UID. owner-uid 가 지워진 대상(옛 manifest 를
//     다시 apply 하거나 어노테이션을 통째로 다시 쓰는 도구)을 되찾는 데 쓴다. 대상의 메타데이터와 달리
//     status 는 컨트롤러만 쓰므로, 대상을 고칠 수 있는 사용자가 이것으로 소유를 바꿀 수는 없다.
//   - octovault.it/owner-ns, octovault.it/owner-name(라벨), octovault.it/owner(어노테이션):
//     어느 OctoVault 인지 이름으로 찾는 데 쓴다(watch 이벤트 연결, 삭제 시 대상 찾기). 이름만으로 대상을
//     이어받지는 않는다(claimTarget, octovault.it/adopt). 대상을 놓아주면 owner-uid 와 함께 지운다(releaseTarget).
//
// 이전 버전이 붙인 ownerReference(controller=이 OctoVault)도 소유로 인정하고, 다음 갱신 때 뗀다.

// ownedBy obj 가 이 OctoVault 의 대상인지 본다.
//
// owner-uid 가 있으면 그것만 본다(다른 OctoVault 가 adopt 로 가져간 대상은 status.targetUID 가 맞아도
// 남의 것이다). 없으면 이 OctoVault 가 마지막으로 쓴 바로 그 객체(UID)이고 owner 라벨도 이 OctoVault 를
// 가리키는지 본다. 라벨까지 보는 것은, 다른 OctoVault 가 adopt 로 가져간 뒤 owner-uid 가 지워진 대상을
// 이전 소유자가 status.targetUID 만으로 되가져가지 않게 하기 위해서다(가져간 쪽이 라벨을 자기 것으로 다시
// 쓴다). 소유로 판단되면 호출자가 갱신하면서 owner-uid 를 다시 써 넣는다.
func ownedBy(obj metav1.Object, ov *octovaultv1alpha1.OctoVault) bool {
	if uid := obj.GetAnnotations()[AnnoOVOwnerUID]; uid != "" {

		return uid == string(ov.UID)
	}

	if ov.Status.TargetUID != "" && string(obj.GetUID()) == ov.Status.TargetUID &&
		obj.GetLabels()[LabelOVOwnerNS] == ov.Namespace && obj.GetLabels()[LabelOVOwnerName] == labelSafe(ov.Name) {

		return true
	}

	// 이전 버전이 만든 대상.
	return metav1.IsControlledBy(obj, ov)
}

// claimTarget 기존 대상을 이 OctoVault 가 관리해도 되는지 판단한다.
//
// 이미 소유한 대상이면 그대로 쓴다. 그렇지 않으면, ownerReference 로 다른 주체가 관리하지 않고
// octovault.it/adopt: "true" 가 붙은 대상만 이어받는다(호출자가 owner-uid 를 새로 써 넣는다). 삭제 후
// 재설치(Helm/Argo)처럼 남겨진 대상을 다시 관리하려면 이 어노테이션을 한 번 붙이면 된다. 이어받은 뒤
// cleanupTarget 이 adopt 를 지우므로 adopt 는 한 번만 쓰인다.
//
// retained-from, owner 어노테이션, 옛 owner-uid 같은 흔적만으로는 이어받지 않는다. 그 흔적은 컨트롤러가
// 직접 남기므로, 그것만 믿으면 OctoVault 생성 권한만 있는 사용자가 지워진 OctoVault 와 같은 이름으로
// 만들어, 수정 권한이 없는 Secret 을 덮어쓸 수 있다. adopt 는 그 대상을 수정할 수 있는 주체만 붙일 수
// 있고, values.yaml 로는 넣을 수 없다(isReservedKey).
//
// owner-uid 가 지금 살아 있는 다른 OctoVault 를 가리키면 adopt 가 있어도 가져오지 않는다. 예전에는
// controller ownerReference 가 이를 막았다. 막지 않으면 같은 targetName 을 쓰는 두 OctoVault 사이에서
// (GitOps 가 adopt 를 계속 다시 붙이면) 소유권과 데이터가 번갈아 바뀐다. 그 OctoVault 를 확인할 수 없으면
// (목록 조회 실패) 안전하게 가져오지 않고 그 에러를 돌려준다. "가져올 수 없다"는 판정이 아니라 일시적인 API
// 실패이므로, 호출자는 이를 TargetNotOwned 가 아니라 Kubernetes API 실패로 다룬다(applyError).
func (r *OctoVaultReconciler) claimTarget(ctx context.Context, obj metav1.Object,
	ov *octovaultv1alpha1.OctoVault) (bool, error) {
	if ownedBy(obj, ov) || releasedBy(obj, ov) {

		return true, nil
	}

	if metav1.GetControllerOf(obj) != nil || !adoptRequested(obj) {

		return false, nil
	}

	if uid := obj.GetAnnotations()[AnnoOVOwnerUID]; uid != "" {

		alive, err := r.octoVaultExists(ctx, obj.GetNamespace(), types.UID(uid))
		if err != nil {

			return false, fmt.Errorf("check whether OctoVault %s still exists: %w", uid, err)
		}

		if alive {

			return false, nil
		}
	}

	return true, nil
}

// releasedBy 이 OctoVault 가 놓아준 뒤 아무도 가져가지 않은 대상인지 본다. targetName 을 바꿨다가 되돌리면
// 이전 대상을 adopt 없이 다시 관리해야 한다.
//
// 이름이 아니라 UID 로 판단하므로 같은 이름으로 다시 만든 OctoVault 는 해당하지 않는다. UID 는 API 서버가
// 정하고, 이 어노테이션은 values.yaml 로 넣을 수 없다(isReservedKey). 대상을 수정할 수 있는 주체는 이 값을 쓸
// 수 있지만, 그 주체는 adopt 도 붙일 수 있으므로 새 권한이 생기지 않는다. 다른 OctoVault 가 가져갔으면
// owner-uid 가 있고, 이어받을 때 cleanupTarget 이 이 어노테이션을 지운다.
func releasedBy(obj metav1.Object, ov *octovaultv1alpha1.OctoVault) bool {

	ann := obj.GetAnnotations()

	return ann[AnnoOVRetainedFromUID] == string(ov.UID) && ann[AnnoOVOwnerUID] == "" && metav1.GetControllerOf(obj) == nil
}

// adoptRequested obj 를 고칠 수 있는 주체가 이어받기를 요청했는지(octovault.it/adopt: "true"). 컨트롤러가 쓰는
// 키(systemAnnotationKeys)가 아니라 읽는 입력이다. claimTarget 이 판단에 쓰고, watch 필터(targetChanged)와 이벤트
// 연결(mayClaim)도 같은 판단으로 adopt 를 기다리는 OctoVault(TargetNotOwned)를 바로 깨운다. 그러지 않으면 그
// OctoVault 는 poll 주기까지 모른다.
//
// 소유를 바꾸는 다른 입력인 retained-from-uid(releasedBy)는 watch 하지 않는다. 컨트롤러만 놓아줄 때 쓰고, 그때
// 놓아준 OctoVault 의 targetName 은 이미 다른 이름이다. 되가져오기는 그 OctoVault 의 spec 변경이 일으킨다.
func adoptRequested(obj metav1.Object) bool {

	return obj.GetAnnotations()[AnnoOVAdopt] == AdoptTrue
}

// mayClaim ov 가 obj 를 대상으로 삼고(spec.targetName) obj 에 이어받기가 요청되었는지(adoptRequested). 이벤트를
// 전할 곳을 고르는 데만 쓴다. 가져가도 되는지는 reconcile 에서 claimTarget 이 판단한다.
func mayClaim(obj metav1.Object, ov *octovaultv1alpha1.OctoVault) bool {

	return ov.Namespace == obj.GetNamespace() && ov.Spec.TargetName == obj.GetName() && adoptRequested(obj)
}

// octoVaultExists 네임스페이스에 이 UID 의 OctoVault 가 있는지. 대상은 OctoVault 와 같은 네임스페이스에 있다.
func (r *OctoVaultReconciler) octoVaultExists(ctx context.Context, ns string, uid types.UID) (bool, error) {

	var list octovaultv1alpha1.OctoVaultList
	if err := r.List(ctx, &list, client.InNamespace(ns)); err != nil {

		return false, err
	}

	for i := range list.Items {
		if list.Items[i].UID == uid {

			return true, nil
		}
	}

	return false, nil
}

// dropLegacyOwnerRef 이전 버전이 붙인, uid 를 가리키는 ownerReference 를 뗀다. 뗐으면 true.
func dropLegacyOwnerRef(obj metav1.Object, uid types.UID) bool {

	owners := obj.GetOwnerReferences()
	kept := make([]metav1.OwnerReference, 0, len(owners))
	for _, o := range owners {
		if o.UID != uid {

			kept = append(kept, o)
		}
	}

	if len(kept) == len(owners) {

		return false
	}

	obj.SetOwnerReferences(kept)

	return true
}

// releasedOwnerLabels / releasedOwnerAnnotations 대상을 놓아줄 때 지우는 표시. 소유(owner-uid)와 어느 OctoVault 의
// 것인지 가리키는 표시(owner-ns, owner-name, owner)다. 이 표시가 남으면 놓아준 대상의 변경이 이전 OctoVault 로
// 이어지고(mapTargetToOctoVault), 이름을 바꾸기 전 대상을 찾는 목록(updateOwnedTargets)에도 계속 잡힌다.
// reconcile.octovault.it/owner(labelLegacyOwner)도 owner-name 과 같은 뜻(이 대상을 관리하는 OctoVault 의 이름)이라
// 함께 지운다. 컨트롤러는 그 라벨을 읽지 않고, 사용자가 이 라벨로 고르는 것은 그 OctoVault 가 지금 관리하는 대상이다.
//
// managed-by 라벨은 남긴다. 대상 메타데이터 캐시가 이 라벨로 범위를 좁히므로, 지우면 되가져오기(releasedBy)와
// adopt 가 볼 대상의 변경을 받지 못하고, 사용자가 이 라벨로 OctoVault 가 만든 대상을 찾지 못한다. 놓아준
// 기록은 retained-from 과 retained-from-uid 가 남긴다.
var (
	releasedOwnerLabels      = []string{LabelOVOwnerNS, LabelOVOwnerName, labelLegacyOwner}
	releasedOwnerAnnotations = []string{AnnoOVOwnerUID, AnnoOVOwnerFull}
)

// releaseTarget 이 OctoVault 의 대상이면(ownedBy) 소유 표시(이전 버전의 ownerReference, releasedOwnerLabels,
// releasedOwnerAnnotations)를 지우고 retained-from 과 retained-from-uid 를 남긴다. owner-uid 가 이미 지워졌지만
// status.targetUID 로 소유가 확인되는 대상에도 남긴다. retained-from-uid 로 이 OctoVault 만 adopt 없이 다시 가져올 수
// 있다(releasedBy). 다시 가져오면 apply 가 지운 표시를 다시 쓴다. 바뀐 것이 있으면 true.
//
// 이미 이 OctoVault 가 놓아준 대상(releasedBy)도 같은 모양으로 맞춘다. 이전 빌드는 놓아줄 때 owner-uid 만 지우고
// 나머지 표시를 남겼다(migrateLegacyTargets, orphanTargets).
func releaseTarget(obj metav1.Object, ov *octovaultv1alpha1.OctoVault) bool {
	if !ownedBy(obj, ov) && !releasedBy(obj, ov) {

		return false
	}

	changed := dropLegacyOwnerRef(obj, ov.UID)

	// ownedBy 를 통과했으므로 owner-uid 는 이 OctoVault 의 것이거나 없다.
	changed = dropOwnerMarks(obj) || changed

	retained := map[string]string{AnnoOVRetainedBy: ov.Namespace + "/" + ov.Name, AnnoOVRetainedFromUID: string(ov.UID)}

	return setAnnotations(obj, retained) || changed
}

// dropOwnerMarks 소유와 어느 OctoVault 의 것인지 가리키는 표시(releasedOwnerLabels, releasedOwnerAnnotations)를
// 지운다. 놓아준 기록(retained-from, retained-from-uid)과 managed-by 는 건드리지 않는다. 바뀐 것이 있으면 true.
func dropOwnerMarks(obj metav1.Object) bool {

	labels := obj.GetLabels()
	changed := deleteKeys(labels, releasedOwnerLabels...)
	obj.SetLabels(labels)

	ann := obj.GetAnnotations()
	changed = deleteKeys(ann, releasedOwnerAnnotations...) || changed
	obj.SetAnnotations(ann)

	return changed
}

// leftByDeleted 지금은 없는 OctoVault 가 놓아준 뒤 아무도 가져가지 않은 대상인지 본다. live 는 obj 의 네임스페이스에
// 지금 있는 OctoVault 들이다.
//
// 놓아준 OctoVault 는 retained-from-uid 로 알아본다. 그 값이 없고 retained-from 만 있으면 이전 릴리스가 OctoVault 를
// 지우면서 ownerReference 를 뗀 대상이다(그 릴리스는 삭제 때만 retained-from 을 썼다). 소유 표시(owner-uid, controller
// ownerReference)가 있는 대상은 누군가의 것이므로 해당하지 않는다. 이 판단은 표시를 지울지만 정하고 소유는 바꾸지
// 않는다. 다시 관리하려면 여전히 adopt 가 필요하다(claimTarget).
func leftByDeleted(obj metav1.Object, live []octovaultv1alpha1.OctoVault) bool {

	ann := obj.GetAnnotations()
	if ann[AnnoOVOwnerUID] != "" || metav1.GetControllerOf(obj) != nil {

		return false
	}

	from := ann[AnnoOVRetainedFromUID]
	if from == "" {

		return ann[AnnoOVRetainedBy] != ""
	}

	for i := range live {
		if string(live[i].UID) == from {

			return false
		}
	}

	return true
}

// setAnnotations obj 의 어노테이션에 kv 를 쓴다(어노테이션이 없으면 만든다). 바뀐 것이 있으면 true.
func setAnnotations(obj metav1.Object, kv map[string]string) bool {

	ann := obj.GetAnnotations()
	if ann == nil {

		ann = make(map[string]string, len(kv))
	}

	changed := false
	for k, v := range kv {
		if cur, ok := ann[k]; !ok || cur != v {

			ann[k] = v
			changed = true
		}
	}

	obj.SetAnnotations(ann)

	return changed
}

// mapTargetToOctoVault 대상의 변경을 그것을 관리하는 OctoVault 와, 이어받기를 기다리는 OctoVault(mayClaim)의
// reconcile 요청으로 바꾼다.
//
// owner-name 라벨은 63자를 넘는 이름을 해시로 줄여 담으므로 이름을 그대로 되돌릴 수 없다.
// 같은 네임스페이스의 OctoVault 를 캐시에서 찾아 labelSafe(name) 으로 맞춘다. 라벨이 사라진 경우를
// 위해 owner 어노테이션("<ns>/<labelSafe(name)>")도 본다.
//
// 이름이 맞아도 그 OctoVault 의 대상(ownedBy)일 때만 깨운다. 이름 표시는 소유가 아니다. 이전 빌드가 놓아준 대상은
// owner-uid 없이 이름 표시만 남았으므로, 이름만 보면 같은 이름으로 다시 만든 OctoVault(Helm/Argo 재설치)가 그 대상의
// 모든 변경에 깨어나 GitHub 요청을 쓰지만, reconcile 은 그 대상을 가져가지 않는다(claimTarget). ownedBy 는 owner-uid 가
// 지워진 자기 대상(status.targetUID)과 이전 버전의 ownerReference 도 소유로 보므로, 그 대상의 변경은 계속 전한다.
func (r *OctoVaultReconciler) mapTargetToOctoVault(ctx context.Context, obj client.Object) []reconcile.Request {

	ns, nameKey := obj.GetLabels()[LabelOVOwnerNS], obj.GetLabels()[LabelOVOwnerName]
	if ns == "" || nameKey == "" {

		ns, nameKey = splitOwner(obj.GetAnnotations()[AnnoOVOwnerFull])
	}

	// 대상은 언제나 OctoVault 와 같은 네임스페이스에 있다. 라벨/어노테이션은 그 객체를 수정할 수 있는
	// 누구나 붙일 수 있으므로, 다른 네임스페이스를 가리키면 따르지 않는다. 따르면 다른 네임스페이스의
	// 사용자가 남의 OctoVault reconcile 을 계속 일으켜 그 PAT 의 GitHub 한도를 소모시킬 수 있다.
	if ns != obj.GetNamespace() {

		nameKey = ""
	}

	if nameKey == "" && !adoptRequested(obj) {

		return nil
	}

	var list octovaultv1alpha1.OctoVaultList
	if err := r.List(ctx, &list, client.InNamespace(obj.GetNamespace())); err != nil {

		logf.FromContext(ctx).Error(err,
			"failed to list OctoVaults for a target event; the target will be checked at the next poll",
			"namespace", obj.GetNamespace(), "target", obj.GetName())
		return nil
	}

	reqs := make([]reconcile.Request, 0, 1)
	for i := range list.Items {

		ov := &list.Items[i]
		owner := nameKey != "" && labelSafe(ov.Name) == nameKey && ownedBy(obj, ov)
		if !owner && !mayClaim(obj, ov) {

			continue
		}

		reqs = append(reqs, reconcile.Request{NamespacedName: types.NamespacedName{Namespace: ov.Namespace, Name: ov.Name}})
	}

	return reqs
}

// splitOwner "<ns>/<name>" 을 나눈다. 형식이 맞지 않으면 빈 문자열.
func splitOwner(v string) (string, string) {

	ns, name, found := strings.Cut(v, "/")
	if !found {

		return "", ""
	}

	return ns, name
}

// migrateLegacyTargets 이전 버전이 남긴 모양의 대상을 owner 라벨로 한 번에 찾아 지금 모양으로 바꾼다. 두 종류 모두,
// 동기화가 실패하는 동안이나 targetName 을 바꾸기 전 이름으로 남은 대상도 빠지지 않는다.
//
//   - 이전 버전의 ownerReference 가 남은 대상: ownerReference 를 떼고 owner-uid 를 쓴다.
//   - 이 OctoVault 가 놓아준 뒤에도 어느 OctoVault 의 것인지 가리키는 표시가 남은 대상(releasedBy): 이전 빌드는
//     놓아줄 때 owner-uid 만 지웠다. 그 대상은 이 OctoVault 의 것이 아니므로 releaseRenamedTargets(ownedBy)가
//     고르지 않는다. 남은 표시만 지운다(releaseTarget). 지금 targetName 의 대상은 이번 동기화가 다시 가져가며
//     표시를 다시 쓰므로 건너뛴다.
//   - 같은 이름의, 지금은 없는 OctoVault 가 놓아준 뒤 표시가 남은 대상(leftByDeleted): 이전 빌드와 이전 릴리스는
//     OctoVault 를 지울 때도 이름 표시를 남겼다. 놓아준 OctoVault 가 없으니 그 표시를 지울 주체는 표시가 가리키는
//     이름의 OctoVault, 곧 같은 이름으로 다시 만든 이 OctoVault 뿐이다. 소유는 바꾸지 않고 표시만 지운다
//     (dropOwnerMarks). 놓아준 기록(retained-from, retained-from-uid)은 원래 OctoVault 의 것으로 남기고, 다시
//     관리하려면 adopt 가 필요하다. 지금 targetName 의 대상도 지운다. adopt 없이는 이번 동기화가 가져가지 않는다.
//
// 실패해도 동기화는 계속한다(다음 reconcile 에서 다시 시도한다). 한 번 모두 바꾸면 프로세스가 살아 있는 동안 다시
// 찾지 않는다. 새로 만드는 대상에는 ownerReference 가 붙지 않고, 새로 놓아주는 대상에서는 표시를 함께 지운다.
func (r *OctoVaultReconciler) migrateLegacyTargets(ctx context.Context, ov *octovaultv1alpha1.OctoVault) {
	done := false
	r.state(ov, func(s *objectState) { done = s.migrated })
	if done {

		return
	}

	var live octovaultv1alpha1.OctoVaultList
	if err := r.List(ctx, &live, client.InNamespace(ov.Namespace)); err != nil {

		logf.FromContext(ctx).Error(err,
			"failed to list OctoVaults to migrate targets left by an earlier version; retrying at the next reconcile")
		return
	}

	err := r.updateOwnedTargets(ctx, ov, fromCache,
		func(_ targetKind, m metav1.Object) bool {
			return hasOwnerRef(m, ov.UID) || (m.GetName() != ov.Spec.TargetName && releasedBy(m, ov)) ||
				leftByDeleted(m, live.Items)
		},
		func(obj client.Object) bool {
			if releasedBy(obj, ov) {

				return releaseTarget(obj, ov)
			}

			if leftByDeleted(obj, live.Items) {

				return dropOwnerMarks(obj)
			}

			if !dropLegacyOwnerRef(obj, ov.UID) {

				return false
			}

			setAnnotations(obj, map[string]string{AnnoOVOwnerUID: string(ov.UID)})

			return true
		})
	if err != nil {

		logf.FromContext(ctx).Error(err,
			"failed to migrate targets left by an earlier version; retrying at the next reconcile")
		return
	}

	r.state(ov, func(s *objectState) { s.migrated = true })
}

// releaseRenamedTargets spec.targetName 을 바꾸기 전 이름으로 남은, 이 OctoVault 의 대상을 놓아준다(두 종류 모두).
// 대상은 지우지 않고 소유 표시만 지운다(releaseTarget). OctoVault 를 지울 때와 같다.
//
// 놓아주지 않으면 이전 대상은 계속 이 OctoVault 소유로 남아, 다른 OctoVault 가 adopt 로도 가져갈 수 없고
// (claimTarget 은 살아 있는 소유자의 대상을 가져오지 않는다) 이 OctoVault 를 지울 때까지 잠긴다.
//
// 남은 대상을 status 에 따로 기록하지 않고 owner 라벨로 매번 찾는다(Flux 의 inventory 와 같은 방식). 기록은
// 사이에 끼는 다른 실패에 덮어써질 수 있다. 찾기는 캐시에서 하므로 남은 대상이 없으면 API 호출이 없다.
// 이미 놓아준 대상은 owner 라벨이 지워져(releaseTarget) 목록에 잡히지 않는다. 이전 빌드가 표시를 남긴 채 놓아준
// 대상은 migrateLegacyTargets 가 한 번 정리한다.
// status.targetUID 로 소유를 판단하는 경우가 있으므로, 상태를 이번 동기화 결과로 바꾸기 전에 부른다.
func (r *OctoVaultReconciler) releaseRenamedTargets(ctx context.Context, ov *octovaultv1alpha1.OctoVault) error {

	return r.updateOwnedTargets(ctx, ov, fromCache,
		func(_ targetKind, m metav1.Object) bool {
			return m.GetName() != ov.Spec.TargetName && ownedBy(m, ov)
		},
		func(obj client.Object) bool { return releaseTarget(obj, ov) })
}

// targetSource ownedTargets 가 대상을 어디서 찾는지.
type targetSource bool

const (
	// fromCache 대상 메타데이터 캐시가 있으면 그 캐시에서 찾는다. 매 reconcile 마다 불러도 된다.
	fromCache targetSource = false
	// fromAPI 캐시를 거치지 않고 API 서버에서 찾는다(apiReader). 메타데이터 캐시는 managed-by 라벨로 범위가
	// 좁혀져 있어 그 라벨이 지워진 대상이 보이지 않고, 방금 만든 대상을 아직 받지 못했을 수 있다. 한 번뿐인 삭제 처리처럼 빠짐없이 찾아야 할 때 쓴다.
	fromAPI targetSource = true
)

// updateOwnedTargets owner 라벨이 이 OctoVault 를 가리키는 대상(두 종류 모두) 가운데 want 가 고른 것을 전체 객체로
// 읽어 mutate 하고, 바뀌었으면 쓴다(patchTarget). 쓰기는 읽은 resourceVersion 을 함께 보내므로 그사이 바뀐 대상은
// conflict 로 실패한다. 이미 지워진 대상은 실패로 보지 않는다. 하나가 실패해도 나머지는 계속하고, 실패를 모두 모아 돌려준다.
func (r *OctoVaultReconciler) updateOwnedTargets(ctx context.Context, ov *octovaultv1alpha1.OctoVault, src targetSource,
	want func(targetKind, metav1.Object) bool, mutate func(client.Object) bool) error {

	owned := client.MatchingLabels{LabelOVOwnerNS: ov.Namespace, LabelOVOwnerName: labelSafe(ov.Name)}

	var errs []error
	for _, kind := range targetKinds {

		candidates, full, err := r.ownedTargets(ctx, kind, ov.Namespace, owned, src)
		if err != nil {

			errs = append(errs, fmt.Errorf("list %s targets: %w", lowerName(kind), err))
			continue
		}

		for _, m := range candidates {
			if !want(kind, m) {

				continue
			}

			// 메타데이터만 읽었으면 쓰기 전에 전체 객체를 읽는다. 목록이 이미 전체 객체면 그대로 쓴다.
			obj := m
			if !full {

				obj = kind.newObject()
				if err := r.Get(ctx, types.NamespacedName{Namespace: ov.Namespace, Name: m.GetName()}, obj); err != nil {
					if !apierrors.IsNotFound(err) {

						errs = append(errs, fmt.Errorf("%s %s: %w", lowerName(kind), m.GetName(), err))
					}

					continue
				}
			}

			if err := r.patchTarget(ctx, obj, ov, mutate); err != nil && !apierrors.IsNotFound(err) {

				errs = append(errs, fmt.Errorf("%s %s: %w", lowerName(kind), obj.GetName(), err))
			}
		}
	}

	return errors.Join(errs...)
}

// ownedTargets ns 에서 owned 라벨이 붙은 kind 대상들. src 가 fromCache 이고 대상 메타데이터 캐시가 있으면 그
// 캐시에서 메타데이터만 읽고(full 은 false), 아니면 전체 객체를 API 서버에서 읽는다(full 은 true; r.Client 도 Secret 과
// ConfigMap 은 캐시를 거치지 않는다). 전체 객체는 이미 복사본이므로 호출자가 다시 읽지 않고 쓴다.
func (r *OctoVaultReconciler) ownedTargets(ctx context.Context, kind targetKind, ns string, owned client.MatchingLabels,
	src targetSource) ([]client.Object, bool, error) {

	if metadata := r.targetMetadata(); metadata != nil && src == fromCache {

		list := &metav1.PartialObjectMetadataList{}
		list.SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind(kind.name() + "List"))
		if err := metadata.List(ctx, list, client.InNamespace(ns), owned); err != nil {

			return nil, false, err
		}

		objs := make([]client.Object, 0, len(list.Items))
		for i := range list.Items {
			objs = append(objs, &list.Items[i])
		}

		return objs, false, nil
	}

	var reader client.Reader = r.Client
	if src == fromAPI {

		reader = r.apiReader()
	}

	list := kind.newList()
	if err := reader.List(ctx, list, client.InNamespace(ns), owned); err != nil {

		return nil, false, err
	}

	items, err := meta.ExtractList(list)
	if err != nil {

		return nil, false, err
	}

	objs := make([]client.Object, 0, len(items))
	for _, item := range items {
		objs = append(objs, item.(client.Object))
	}

	return objs, true, nil
}

func hasOwnerRef(obj metav1.Object, uid types.UID) bool {
	for _, o := range obj.GetOwnerReferences() {
		if o.UID == uid {

			return true
		}
	}

	return false
}
