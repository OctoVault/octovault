package controller

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

// errTargetNotOwned 같은 이름의 ConfigMap/Secret 이 이미 있지만 이 OctoVault 가 소유하지 않은 경우.
// 덮어쓰면 OctoVault 생성 권한만으로 컨트롤러 권한을 빌려 남의 리소스를 바꿀 수 있게 된다.
var errTargetNotOwned = errors.New("target exists and is not controlled by this OctoVault")

// appliedOutput 대상에 적용한 결과. 상태에는 setSyncedStatus 가 한 번에 기록한다.
type appliedOutput struct {
	resolvedType string
	targetUID    types.UID
	rev          string
	hash         string
	extRefs      []octovaultv1alpha1.ExternalRefStatus
}

func (r *OctoVaultReconciler) applyOutput(ctx context.Context, ov *octovaultv1alpha1.OctoVault, doc valuesDoc, poll time.Duration, resolvedType, rev, targetNS string) (appliedOutput, ctrl.Result, error) {

	var appliedHash string
	var targetUID types.UID
	var extRefs []octovaultv1alpha1.ExternalRefStatus
	switch resolvedType {
	case string(octovaultv1alpha1.OutputConfigMap):
		data := make(map[string]string, len(doc.Spec.Data))
		for _, it := range doc.Spec.Data {

			k := strings.TrimSpace(it.Key)

			v, f := resolveConfigMapItem(k, it)
			if f != nil {

				r.updateStatusIfChanged(ctx, ov, fail(ov.Status, f.reason, f.message))
				return appliedOutput{}, ctrl.Result{RequeueAfter: poll}, nil
			}
			data[k] = v
		}
		appliedHash = sha256OfStringMap(data)

		uid, err := r.applyConfigMap(ctx, ov, targetNS, ov.Spec.TargetName, rev, appliedHash, data, doc.Metadata.Labels, doc.Metadata.Annotations)
		if err != nil {

			res, err := r.handleApplyError(ctx, ov, "configmap", err, poll)
			return appliedOutput{}, res, err
		}

		targetUID = uid

	case string(octovaultv1alpha1.OutputSecret):
		secretData := make(map[string][]byte, len(doc.Spec.Data))

		for _, it := range doc.Spec.Data {

			k := strings.TrimSpace(it.Key)

			val, ref, f := r.resolveSecretItem(ctx, k, it)
			if f != nil {

				// 외부 소스 조회 실패는 poll 주기로 물러난다. err 를 반환하면 5ms 백오프로
				// 재시도하면서 외부 서비스의 throttling 을 유발한다.
				r.updateStatusIfChanged(ctx, ov, fail(ov.Status, f.reason, f.message))
				return appliedOutput{}, ctrl.Result{RequeueAfter: poll}, nil
			}

			secretData[k] = val
			if ref != nil {

				extRefs = append(extRefs, *ref)
			}
		}

		appliedHash = sha256OfBytesMap(secretData)
		uid, err := r.applySecret(ctx, ov, targetNS, ov.Spec.TargetName, rev, appliedHash, secretData, doc.Metadata.Labels, doc.Metadata.Annotations)
		if err != nil {

			res, err := r.handleApplyError(ctx, ov, "secret", err, poll)
			return appliedOutput{}, res, err
		}

		targetUID = uid
	}

	return appliedOutput{resolvedType: resolvedType, targetUID: targetUID, rev: rev, hash: appliedHash, extRefs: extRefs}, ctrl.Result{}, nil
}

// handleApplyError 대상 적용 실패를 상태에 남기고 다음 시도 시점을 정한다.
// 재시도해도 결과가 같은 실패는 err 없이 poll 주기로 물러난다. err 를 반환하면 RequeueAfter 가 무시되고
// 5ms 부터 시작하는 백오프로 재시도하면서, 매번 GitHub 과 외부 소스를 다시 조회한다.
func (r *OctoVaultReconciler) handleApplyError(ctx context.Context, ov *octovaultv1alpha1.OctoVault, kind string, err error, poll time.Duration) (ctrl.Result, error) {
	if apierrors.IsConflict(err) {
		if r.tolerateTargetConflict(ov) {

			return ctrl.Result{RequeueAfter: StatusRetryInterval}, nil
		}
	} else {

		// tolerateTargetConflict 는 "연속" conflict 를 센다. conflict 가 아닌 결과는 성공이든 실패든 연속을 끊는다.
		r.targetConflicts.Delete(string(ov.UID))
	}

	// 소유하지 않은 리소스는 재시도해도 결과가 같다. 사용자가 이름을 바꾸거나
	// 기존 리소스를 정리할 때까지 poll 주기로 물러난다.
	if errors.Is(err, errTargetNotOwned) {

		r.updateStatusIfChanged(ctx, ov, targetNotOwned(ov.Status, err))
		return ctrl.Result{RequeueAfter: poll}, nil
	}

	r.updateStatusIfChanged(ctx, ov, fail(ov.Status, "ApplyFailed", fmt.Sprintf("failed to apply %s: %v", kind, err)))
	if isPermanentAPIError(err) {

		// err 를 반환하지 않으므로 reconcile 도 controller-runtime 도 로그를 남기지 않는다. 여기서 남긴다.
		logf.FromContext(ctx).Error(err, "failed to apply target; retrying after the poll interval", "kind", kind, "pollInterval", poll)
		return ctrl.Result{RequeueAfter: poll}, nil
	}

	return ctrl.Result{}, err
}

// isPermanentAPIError 같은 요청을 다시 보내도 API 서버가 같은 이유로 거부하는 에러인지. 거부 이유가
// 요청한 객체 자체에 있어(Invalid, BadRequest, 크기 초과) values.yaml 을 고쳐야만 풀리는 경우다.
//
// Forbidden 은 넣지 않는다. 403 은 객체가 아니라 클러스터 상태에 달려 있다: RBAC 거부뿐 아니라
// ResourceQuota 초과/상태 미확정, 네임스페이스가 아직 요청을 받을 준비가 안 된 경우도 403 이고, 이들은
// 이벤트 없이 저절로 풀린다. RBAC 을 고쳐도 이 OctoVault 에 이벤트가 오지 않는다. poll 주기로 물러나면
// 원인이 사라진 뒤에도 최대 한 주기 동안 대상이 없거나 낡은 채로 남으므로, 일시적 에러처럼 백오프로 다시 시도한다.
func isPermanentAPIError(err error) bool {

	return apierrors.IsInvalid(err) ||
		apierrors.IsBadRequest(err) ||
		apierrors.IsRequestEntityTooLargeError(err)
}

// staleSecretExpected 이전 출력이 Secret 이었거나 지난 정리가 실패해, 남은 Secret 이 있을 수 있다.
func staleSecretExpected(ov *octovaultv1alpha1.OctoVault) bool {
	if ov.Status.ResolvedType == string(octovaultv1alpha1.OutputSecret) {

		return true
	}

	for _, c := range ov.Status.Conditions {
		if c.Type == CondReady && c.Reason == ReasonStaleTargetCleanupFailed {

			return true
		}
	}

	return false
}

func otherOutputKind(kind string) string {
	if kind == string(octovaultv1alpha1.OutputConfigMap) {

		return string(octovaultv1alpha1.OutputSecret)
	}

	return string(octovaultv1alpha1.OutputConfigMap)
}

// maxSilentTargetConflicts 대상 Update conflict 를 실패로 기록하지 않고 다시 시도하는 연속 횟수.
const maxSilentTargetConflicts = 3

// tolerateTargetConflict 대상 Update 의 conflict 를 조용히 다시 시도해도 되면 true.
//
// conflict 는 대상이 그사이 바뀌었다는 뜻이다. 대부분 곧 풀린다(ConfigMap 은 캐시가 방금 쓴 내용을 아직
// 받지 못한 경우, 예: 마이그레이션 직후). 하지만 다른 컨트롤러가 같은 대상을 계속 고치면 영원히
// 이어지므로, 연속 maxSilentTargetConflicts 번을 넘으면 ApplyFailed 로 드러낸다. 성공하면 초기화한다.
func (r *OctoVaultReconciler) tolerateTargetConflict(ov *octovaultv1alpha1.OctoVault) bool {

	n := 1
	if v, ok := r.targetConflicts.Load(string(ov.UID)); ok {

		n = v.(int) + 1
	}

	r.targetConflicts.Store(string(ov.UID), n)

	return n <= maxSilentTargetConflicts
}

func (r *OctoVaultReconciler) applyConfigMap(ctx context.Context, ov *octovaultv1alpha1.OctoVault, ns, name, rev, dataHash string, data map[string]string, userLabels, userAnnotations map[string]string) (types.UID, error) {

	sysLabels := buildSysLabels(ov, rev)
	sysAnnotations := buildSysAnnotations(ov, dataHash)

	var cm corev1.ConfigMap
	err := r.Get(ctx, types.NamespacedName{Namespace: ns, Name: name}, &cm)

	if apierrors.IsNotFound(err) {

		cm = corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Labels:      mergeLabels(sysLabels, userLabels),
				Annotations: mergeAnnotations(sysAnnotations, userAnnotations),
				Name:        name,
				Namespace:   ns,
			},
			Data: data,
		}

		err = r.Create(ctx, &cm)

		return cm.UID, err
	} else if err != nil {

		return "", err
	}

	adopted, owned := r.claimTarget(ctx, &cm.ObjectMeta, ov)
	if !owned {

		return "", fmt.Errorf("configmap %s/%s: %w", ns, name, errTargetNotOwned)
	}

	// 이전 버전이 붙인 ownerReference 를 뗀다. 남겨 두면 foreground 삭제에서 GC 가 대상을 지운다.
	migrated := dropLegacyOwnerRef(&cm.ObjectMeta, ov.UID)

	desiredLabels := mergeLabels(sysLabels, userLabels)
	desiredAnnotations := mergeAnnotations(sysAnnotations, userAnnotations)

	if !adopted && !migrated &&
		// Semantic 은 nil 맵과 빈 맵을 같게 본다. API 서버는 빈 data 를 nil 로 돌려주므로 reflect.DeepEqual 로
		// 비교하면 data 가 비어 있을 때 poll 마다 Update 를 보낸다.
		equality.Semantic.DeepEqual(cm.Labels, desiredLabels) &&
		equality.Semantic.DeepEqual(cm.Annotations, desiredAnnotations) &&
		equality.Semantic.DeepEqual(cm.Data, data) &&
		len(cm.BinaryData) == 0 {
		return cm.UID, nil
	}

	// OctoVault owns the resource it creates; labels/annotations are fully replaced
	// by the desired state (system + user-specified keys). Third-party keys not
	// declared in values.yaml are intentionally pruned on each reconcile.
	// values.yaml 은 binaryData 를 만들지 않으므로, 손으로 넣은 binaryData 도 지운다(watch 가 반응하는 변경을
	// 실제로 되돌리지 않으면 이벤트마다 reconcile 만 돈다).
	cm.Labels = desiredLabels
	cm.Annotations = desiredAnnotations
	cm.Data = data
	cm.BinaryData = nil

	err = r.Update(ctx, &cm)

	return cm.UID, err
}

func (r *OctoVaultReconciler) applySecret(ctx context.Context, ov *octovaultv1alpha1.OctoVault, ns, name, rev, dataHash string, data map[string][]byte, userLabels, userAnnotations map[string]string) (types.UID, error) {

	sysLabels := buildSysLabels(ov, rev)
	sysAnnotations := buildSysAnnotations(ov, dataHash)

	var sec corev1.Secret
	err := r.Get(ctx, types.NamespacedName{Namespace: ns, Name: name}, &sec)

	if apierrors.IsNotFound(err) {

		sec = corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Labels:      mergeLabels(sysLabels, userLabels),
				Annotations: mergeAnnotations(sysAnnotations, userAnnotations),
				Name:        name,
				Namespace:   ns,
			},
			Data: data,
			Type: corev1.SecretTypeOpaque,
		}

		err = r.Create(ctx, &sec)

		return sec.UID, err
	} else if err != nil {

		return "", err
	}

	adopted, owned := r.claimTarget(ctx, &sec.ObjectMeta, ov)
	if !owned {

		return "", fmt.Errorf("secret %s/%s: %w", ns, name, errTargetNotOwned)
	}

	// 이전 버전이 붙인 ownerReference 를 뗀다. 남겨 두면 foreground 삭제에서 GC 가 대상을 지운다.
	migrated := dropLegacyOwnerRef(&sec.ObjectMeta, ov.UID)

	desiredLabels := mergeLabels(sysLabels, userLabels)
	desiredAnnotations := mergeAnnotations(sysAnnotations, userAnnotations)

	if !adopted && !migrated &&
		// nil 맵과 빈 맵을 같게 본다(applyConfigMap 참고).
		equality.Semantic.DeepEqual(sec.Labels, desiredLabels) &&
		equality.Semantic.DeepEqual(sec.Annotations, desiredAnnotations) &&
		equality.Semantic.DeepEqual(sec.Data, data) {
		return sec.UID, nil
	}

	// OctoVault owns the resource it creates; labels/annotations are fully replaced
	// by the desired state (system + user-specified keys). Third-party keys not
	// declared in values.yaml are intentionally pruned on each reconcile.
	sec.Labels = desiredLabels
	sec.Annotations = desiredAnnotations
	sec.Data = data

	err = r.Update(ctx, &sec)

	return sec.UID, err
}

// deleteStaleTarget 이전 종류(kind)의 대상을 지운다. 이 OctoVault 가 소유한 것만 지운다.
func (r *OctoVaultReconciler) deleteStaleTarget(ctx context.Context, ov *octovaultv1alpha1.OctoVault, kind string) error {

	key := types.NamespacedName{Namespace: ov.Namespace, Name: ov.Spec.TargetName}

	var obj client.Object
	switch kind {
	case string(octovaultv1alpha1.OutputConfigMap):
		obj = &corev1.ConfigMap{}
	case string(octovaultv1alpha1.OutputSecret):
		// Secret 조회는 캐시를 거치지 않으므로, 평소에는 매 poll 마다 API 를 부르지 않도록 메타데이터
		// 캐시로 먼저 존재와 소유를 확인한다. 지우는 데에는 이름과 UID 만 있으면 된다.
		// 다만 이 캐시는 managed-by 라벨로 범위가 좁혀져 있어, 라벨이 바뀐 Secret 은 보이지 않는다.
		// 남은 Secret 이 있을 법한 때(방금 Secret 에서 바뀌었거나 지난 정리가 실패했을 때)는 API 를 본다.
		if r.TargetSecrets != nil && !staleSecretExpected(ov) {

			secretMeta := &metav1.PartialObjectMetadata{}
			secretMeta.SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind("Secret"))
			if err := r.TargetSecrets.Get(ctx, key, secretMeta); err != nil {

				return client.IgnoreNotFound(err)
			}

			if !ownedBy(secretMeta, ov) {

				return nil
			}

			return r.deleteWithUID(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: key.Name, Namespace: key.Namespace}}, secretMeta.UID)
		}

		obj = &corev1.Secret{}
	default:
		return nil
	}

	if err := r.Get(ctx, key, obj); err != nil {

		return client.IgnoreNotFound(err)
	}

	if !ownedBy(obj, ov) {

		return nil
	}

	return r.deleteWithUID(ctx, obj, obj.GetUID())
}

// deleteWithUID 조회와 삭제 사이에 같은 이름으로 다시 만들어진 객체를 지우지 않도록 UID 를 고정해 지운다.
func (r *OctoVaultReconciler) deleteWithUID(ctx context.Context, obj client.Object, uid types.UID) error {

	err := r.Delete(ctx, obj, client.Preconditions{UID: &uid})

	return client.IgnoreNotFound(err)
}

func (r *OctoVaultReconciler) orphanTargets(ctx context.Context, ov *octovaultv1alpha1.OctoVault) error {

	// 대상은 언제나 OctoVault 와 같은 네임스페이스에 만든다(다른 네임스페이스는 InvalidTargetNamespace 로
	// 거부한다). spec.targetNamespace 를 나중에 다른 값으로 바꿔도 실제 대상은 원래 네임스페이스에 있다.
	targetNS := ov.Namespace

	// releaseTarget 이 실제로 뭔가 바꿨는지(놓아줄 소유 표시가 있었는지) 반환한다.
	removeOwner := func(obj metav1.Object) bool {
		return releaseTarget(obj, ov)
	}

	var firstErr error
	// 이미 지워진 대상(NotFound)은 놓아줄 것이 없으므로 실패로 보지 않는다.
	recordErr := func(err error) {
		if err != nil && !apierrors.IsNotFound(err) && firstErr == nil {

			firstErr = err
		}
	}

	release := func(obj client.Object) {
		if removeOwner(obj) {

			recordErr(r.Update(ctx, obj))
		}
	}

	// 현재 spec.targetName 만 보면 안 된다. targetName 을 바꾸면 이전 이름의 대상도 여전히 이
	// OctoVault 소유로 남아 있다(이전 버전이 붙인 ownerReference 가 있으면 GC 가 함께 지운다).
	// 그래서 생성 시 붙인 owner 라벨로 이 OctoVault 가 만든 대상을 모두 찾는다. 라벨이 없는 오래된
	// 대상을 위해 현재 이름도 직접 확인한다. ResolvedType 과 무관하게 두 종류를 모두 본다.
	// releaseTarget 은 이 OctoVault 의 소유 표시만 지우므로 남의 리소스에는 영향이 없다.
	owned := client.MatchingLabels{LabelOVOwnerNS: ov.Namespace, LabelOVOwnerName: labelSafe(ov.Name)}
	current := types.NamespacedName{Namespace: targetNS, Name: ov.Spec.TargetName}

	var cms corev1.ConfigMapList
	recordErr(r.List(ctx, &cms, client.InNamespace(targetNS), owned))
	seenCM := map[string]bool{}
	for i := range cms.Items {

		seenCM[cms.Items[i].Name] = true
		release(&cms.Items[i])
	}

	if !seenCM[current.Name] {

		var cm corev1.ConfigMap
		err := r.Get(ctx, current, &cm)
		recordErr(err)
		if err == nil {

			release(&cm)
		}
	}

	var secs corev1.SecretList
	recordErr(r.List(ctx, &secs, client.InNamespace(targetNS), owned))
	seenSec := map[string]bool{}
	for i := range secs.Items {

		seenSec[secs.Items[i].Name] = true
		release(&secs.Items[i])
	}

	if !seenSec[current.Name] {

		var sec corev1.Secret
		err := r.Get(ctx, current, &sec)
		recordErr(err)
		if err == nil {

			release(&sec)
		}
	}

	return firstErr
}
