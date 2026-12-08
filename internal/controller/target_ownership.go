package controller

import (
	"context"
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"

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
//     이어받지는 않는다(claimTarget, octovault.it/adopt).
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
// (목록 조회 실패) 안전하게 가져오지 않는다.
func (r *OctoVaultReconciler) claimTarget(ctx context.Context, obj metav1.Object, ov *octovaultv1alpha1.OctoVault) bool {
	if ownedBy(obj, ov) {

		return true
	}

	if metav1.GetControllerOf(obj) != nil || obj.GetAnnotations()[AnnoOVAdopt] != "true" {

		return false
	}

	if uid := obj.GetAnnotations()[AnnoOVOwnerUID]; uid != "" {
		if alive, err := r.octoVaultExists(ctx, obj.GetNamespace(), types.UID(uid)); err != nil || alive {

			return false
		}
	}

	return true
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

// releaseTarget 이 OctoVault 의 대상이면(ownedBy) 소유 표시(owner-uid, 이전 버전의 ownerReference)를 지우고
// retained-from 을 남긴다. owner-uid 가 이미 지워졌지만 status.targetUID 로 소유가 확인되는 대상에도
// retained-from 을 남긴다. 바뀐 것이 있으면 true.
func releaseTarget(obj metav1.Object, ov *octovaultv1alpha1.OctoVault) bool {
	if !ownedBy(obj, ov) {

		return false
	}

	changed := dropLegacyOwnerRef(obj, ov.UID)

	ann := obj.GetAnnotations()
	if ann == nil {

		ann = map[string]string{}
	}

	// ownedBy 를 통과했으므로 owner-uid 는 이 OctoVault 의 것이거나 없다.
	if _, ok := ann[AnnoOVOwnerUID]; ok {

		delete(ann, AnnoOVOwnerUID)
		changed = true
	}

	retained := ov.Namespace + "/" + ov.Name
	if ann[AnnoOVRetainedBy] != retained {

		ann[AnnoOVRetainedBy] = retained
		changed = true
	}

	obj.SetAnnotations(ann)

	return changed
}

// mapTargetToOctoVault 대상의 변경을 그것을 관리하는 OctoVault 의 reconcile 요청으로 바꾼다.
//
// owner-name 라벨은 63자를 넘는 이름을 해시로 줄여 담으므로 이름을 그대로 되돌릴 수 없다.
// 같은 네임스페이스의 OctoVault 를 캐시에서 찾아 labelSafe(name) 으로 맞춘다. 라벨이 사라진 경우를
// 위해 owner 어노테이션("<ns>/<labelSafe(name)>")도 본다. owner-uid 가 있으면 UID 까지 맞춘다.
func (r *OctoVaultReconciler) mapTargetToOctoVault(ctx context.Context, obj client.Object) []reconcile.Request {

	ns, nameKey := obj.GetLabels()[LabelOVOwnerNS], obj.GetLabels()[LabelOVOwnerName]
	if ns == "" || nameKey == "" {

		ns, nameKey = splitOwner(obj.GetAnnotations()[AnnoOVOwnerFull])
	}

	// 대상은 언제나 OctoVault 와 같은 네임스페이스에 있다. 라벨/어노테이션은 그 객체를 수정할 수 있는
	// 누구나 붙일 수 있으므로, 다른 네임스페이스를 가리키면 따르지 않는다. 따르면 다른 네임스페이스의
	// 사용자가 남의 OctoVault reconcile 을 계속 일으켜 그 PAT 의 GitHub 한도를 소모시킬 수 있다.
	if ns == "" || nameKey == "" || ns != obj.GetNamespace() {

		return nil
	}

	var list octovaultv1alpha1.OctoVaultList
	if err := r.List(ctx, &list, client.InNamespace(ns)); err != nil {

		logf.FromContext(ctx).Error(err, "failed to list OctoVaults for a target event; the target will be checked at the next poll",
			"namespace", ns, "target", obj.GetName())
		return nil
	}

	uid := obj.GetAnnotations()[AnnoOVOwnerUID]
	reqs := make([]reconcile.Request, 0, 1)
	for i := range list.Items {

		ov := &list.Items[i]
		if labelSafe(ov.Name) != nameKey || (uid != "" && uid != string(ov.UID)) {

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

// migrateLegacyOwnerRefs 이 OctoVault 가 만든 대상 중 이전 버전의 ownerReference 가 남은 것을 모두
// owner-uid 방식으로 옮긴다. owner 라벨로 두 종류를 모두 찾으므로, 동기화가 실패하는 동안이나
// targetName 을 바꾸기 전 이름으로 남은 대상도 빠지지 않는다.
//
// 실패해도 동기화는 계속한다(다음 reconcile 에서 다시 시도한다). 한 번 모두 옮기면 프로세스가
// 살아 있는 동안 다시 찾지 않는다. 새로 만드는 대상에는 ownerReference 가 붙지 않기 때문이다.
func (r *OctoVaultReconciler) migrateLegacyOwnerRefs(ctx context.Context, ov *octovaultv1alpha1.OctoVault) {
	done := false
	r.state(ov, func(s *objectState) { done = s.migrated })
	if done {

		return
	}

	logger := logf.FromContext(ctx)
	owned := client.MatchingLabels{LabelOVOwnerNS: ov.Namespace, LabelOVOwnerName: labelSafe(ov.Name)}
	failed := false
	migrate := func(obj client.Object) {

		if !dropLegacyOwnerRef(obj, ov.UID) {

			return
		}

		ann := obj.GetAnnotations()
		if ann == nil {

			ann = map[string]string{}
		}

		ann[AnnoOVOwnerUID] = string(ov.UID)
		obj.SetAnnotations(ann)

		if err := r.Update(ctx, obj, client.FieldOwner(FieldOwner)); client.IgnoreNotFound(err) != nil {

			logger.Error(err, "failed to migrate target ownerReference", "kind", fmt.Sprintf("%T", obj), "name", obj.GetName())
			failed = true
		}
	}

	// 후보는 메타데이터로 고르고(Secret 은 가능하면 메타데이터 캐시로), 옮길 것만 전체 객체로 읽는다.
	// 목록이 이미 전체 객체면(ConfigMap 의 기본 캐시) 다시 읽지 않고 그대로 옮긴다.
	for _, kind := range targetKinds {

		candidates, full, err := r.ownedTargets(ctx, kind, ov.Namespace, owned)
		if err != nil {

			logger.Error(err, "failed to list targets for ownerReference migration", "kind", kind.name())
			failed = true
			continue
		}

		for _, m := range candidates {
			if !hasOwnerRef(m, ov.UID) {

				continue
			}

			if full {

				migrate(m)
				continue
			}

			obj := kind.newObject()
			if err := r.Get(ctx, types.NamespacedName{Namespace: ov.Namespace, Name: m.GetName()}, obj); err != nil {
				if client.IgnoreNotFound(err) != nil {

					failed = true
				}

				continue
			}

			migrate(obj)
		}
	}

	if !failed {

		r.state(ov, func(s *objectState) { s.migrated = true })
	}
}

// ownedTargets ns 에서 owned 라벨이 붙은 kind 대상들. 메타데이터 캐시가 있는 종류는 그 캐시에서 메타데이터만
// 읽고(full 은 false), 없으면 r.Client(ConfigMap 은 기본 캐시)에서 전체 객체를 읽는다(full 은 true). 전체 객체는
// 이미 복사본이므로 호출자가 다시 읽지 않고 쓴다.
func (r *OctoVaultReconciler) ownedTargets(ctx context.Context, kind targetKind, ns string, owned client.MatchingLabels) ([]client.Object, bool, error) {

	if metadata := kind.metadataCache(r); metadata != nil {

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

	list := kind.newList()
	if err := r.List(ctx, list, client.InNamespace(ns), owned); err != nil {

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
