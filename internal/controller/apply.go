package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	corev1ac "k8s.io/client-go/applyconfigurations/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/structured-merge-diff/v4/fieldpath"
	"sigs.k8s.io/structured-merge-diff/v4/value"
)

// errTargetNotOwned 같은 이름의 ConfigMap/Secret 이 이미 있지만 이 OctoVault 가 소유하지 않은 경우.
// 덮어쓰면 OctoVault 생성 권한만으로 컨트롤러 권한을 빌려 남의 리소스를 바꿀 수 있게 된다.
var errTargetNotOwned = errors.New("target exists and is not controlled by this OctoVault")

// appliedOutput 대상에 적용한 결과. 상태에는 syncedStatus 가 한 번에 반영한다.
type appliedOutput struct {
	resolvedType string
	targetUID    types.UID
	rev          string
	hash         string
	extRefs      []octovaultv1alpha1.ExternalRefStatus
}

// applyOutput values.yaml 의 값을 풀어 대상에 적용한다. 값을 풀지 못한 것(키 오류, 외부 소스 조회 실패)은
// poll 주기에 다시 본다. 백오프로 재시도하면 외부 서비스의 throttling 을 유발한다.
func (r *OctoVaultReconciler) applyOutput(ctx context.Context, ov *octovaultv1alpha1.OctoVault, doc valuesDoc, resolvedType, rev, targetNS string) (appliedOutput, error) {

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

				return appliedOutput{}, permanentFailure(f.reason, f.message)
			}
			data[k] = v
		}
		appliedHash = sha256OfStringMap(data)

		uid, err := r.applyConfigMap(ctx, ov, targetNS, ov.Spec.TargetName, rev, appliedHash, data, doc.Metadata.Labels, doc.Metadata.Annotations)
		if err != nil {

			return appliedOutput{}, r.applyError(ov, "configmap", err)
		}

		targetUID = uid

	case string(octovaultv1alpha1.OutputSecret):
		secretData := make(map[string][]byte, len(doc.Spec.Data))

		for _, it := range doc.Spec.Data {

			k := strings.TrimSpace(it.Key)

			val, ref, f := r.resolveSecretItem(ctx, k, it)
			if f != nil {

				return appliedOutput{}, permanentFailure(f.reason, f.message)
			}

			secretData[k] = val
			if ref != nil {

				extRefs = append(extRefs, *ref)
			}
		}

		appliedHash = sha256OfBytesMap(secretData)
		uid, err := r.applySecret(ctx, ov, targetNS, ov.Spec.TargetName, rev, appliedHash, secretData, doc.Metadata.Labels, doc.Metadata.Annotations)
		if err != nil {

			return appliedOutput{}, r.applyError(ov, "secret", err)
		}

		targetUID = uid
	}

	return appliedOutput{resolvedType: resolvedType, targetUID: targetUID, rev: rev, hash: appliedHash, extRefs: extRefs}, nil
}

// applyError 대상 적용 실패를 상태에 남길 실패로 바꾼다. 재시도해도 결과가 같은 실패는 poll 주기에 다시 보고,
// 일시적 실패는 rate limiter 간격으로 다시 시도한다.
func (r *OctoVaultReconciler) applyError(ov *octovaultv1alpha1.OctoVault, kind string, err error) error {
	if apierrors.IsConflict(err) {
		// 상태를 바꾸지 않고 다시 시도한다(tolerateTargetConflict).
		if r.tolerateTargetConflict(ov) {

			return err
		}
	} else {

		// tolerateTargetConflict 는 "연속" conflict 를 센다. conflict 가 아닌 결과는 성공이든 실패든 연속을 끊는다.
		r.targetConflicts.Delete(string(ov.UID))
	}

	// 소유하지 않은 리소스는 재시도해도 결과가 같다. 사용자가 이름을 바꾸거나
	// 기존 리소스를 정리할 때까지 poll 주기로 물러난다.
	//
	// 대상이 더는 이 OctoVault 의 것이 아니므로(예: 다른 OctoVault 가 adopt 로 가져감) status.targetUID 도
	// 비운다. 남겨 두면 나중에 owner-uid 가 지워졌을 때 그 대상을 다시 자기 것으로 볼 수 있다.
	if errors.Is(err, errTargetNotOwned) {

		ov.Status.TargetUID = ""
		return permanentFailure("TargetNotOwned", err.Error())
	}

	f := &syncFailure{reason: "ApplyFailed", msg: fmt.Sprintf("failed to apply %s: %v", kind, err)}
	if isPermanentAPIError(err) {

		return reconcile.TerminalError(f)
	}

	f.err = err

	return f
}

// maxSilentTargetConflicts 대상 쓰기 conflict 를 실패로 기록하지 않고 다시 시도하는 연속 횟수.
const maxSilentTargetConflicts = 3

// tolerateTargetConflict 대상 쓰기의 conflict 를 조용히 다시 시도해도 되면 true.
//
// 대상 쓰기(apply, 이관/정리 patch)는 소유를 판단한 객체의 resourceVersion 을 함께 보내므로, conflict 는 대상이
// 그사이 바뀌었다는 뜻이다. 대부분 곧 풀린다(캐시가 방금 쓴 내용을 아직 받지 못한 경우). 하지만 다른 주체가
// 같은 대상을 계속 고치면 영원히 이어지므로, 연속 maxSilentTargetConflicts 번을 넘으면 ApplyFailed 로
// 드러낸다. conflict 가 아닌 결과(성공이나 다른 실패)가 나오면 초기화한다.
func (r *OctoVaultReconciler) tolerateTargetConflict(ov *octovaultv1alpha1.OctoVault) bool {

	n := 1
	if v, ok := r.targetConflicts.Load(string(ov.UID)); ok {

		n = v.(int) + 1
	}

	r.targetConflicts.Store(string(ov.UID), n)

	return n <= maxSilentTargetConflicts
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

func (r *OctoVaultReconciler) applyConfigMap(ctx context.Context, ov *octovaultv1alpha1.OctoVault, ns, name, rev, dataHash string, data map[string]string, userLabels, userAnnotations map[string]string) (types.UID, error) {

	labels := mergeLabels(buildSysLabels(ov, rev), userLabels)
	annotations := mergeAnnotations(buildSysAnnotations(ov, dataHash), userAnnotations)

	var cm corev1.ConfigMap
	err := r.Get(ctx, types.NamespacedName{Namespace: ns, Name: name}, &cm)
	if apierrors.IsNotFound(err) {

		cm = corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Labels: labels, Annotations: annotations, Name: name, Namespace: ns},
			Data:       data,
		}

		err = r.Create(ctx, &cm, client.FieldOwner(FieldOwner))

		return cm.UID, err
	} else if err != nil {

		return "", err
	}

	if !r.claimTarget(ctx, &cm.ObjectMeta, ov) {

		return "", fmt.Errorf("configmap %s/%s: %w", ns, name, errTargetNotOwned)
	}

	ac := corev1ac.ConfigMap(name, ns).WithLabels(labels).WithAnnotations(annotations)
	if len(data) > 0 {

		ac.WithData(data)
	}

	var applied corev1.ConfigMap
	if err := r.applyTarget(ctx, &cm, ac, &applied); err != nil {

		return "", err
	}

	// values.yaml 은 binaryData 를 만들지 않으므로, 손으로 넣은 binaryData 도 지운다(watch 가 반응하는 변경을
	// 실제로 되돌리지 않으면 이벤트마다 reconcile 만 돈다).
	return applied.UID, r.cleanupTarget(ctx, &applied, ov, func() bool {

		changed := dropUndeclaredKeys(applied.Data, data) || len(applied.BinaryData) > 0
		applied.BinaryData = nil

		return changed
	})
}

func (r *OctoVaultReconciler) applySecret(ctx context.Context, ov *octovaultv1alpha1.OctoVault, ns, name, rev, dataHash string, data map[string][]byte, userLabels, userAnnotations map[string]string) (types.UID, error) {

	labels := mergeLabels(buildSysLabels(ov, rev), userLabels)
	annotations := mergeAnnotations(buildSysAnnotations(ov, dataHash), userAnnotations)

	var sec corev1.Secret
	err := r.Get(ctx, types.NamespacedName{Namespace: ns, Name: name}, &sec)
	if apierrors.IsNotFound(err) {

		sec = corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Labels: labels, Annotations: annotations, Name: name, Namespace: ns},
			Data:       data,
			Type:       corev1.SecretTypeOpaque,
		}

		err = r.Create(ctx, &sec, client.FieldOwner(FieldOwner))

		return sec.UID, err
	} else if err != nil {

		return "", err
	}

	if !r.claimTarget(ctx, &sec.ObjectMeta, ov) {

		return "", fmt.Errorf("secret %s/%s: %w", ns, name, errTargetNotOwned)
	}

	// type 은 바꿀 수 없는 필드다. 이어받은 Secret 의 type 을 그대로 선언해, 소유는 하되 바꾸지 않는다.
	secretType := sec.Type
	if secretType == "" {

		secretType = corev1.SecretTypeOpaque
	}

	ac := corev1ac.Secret(name, ns).WithLabels(labels).WithAnnotations(annotations).WithType(secretType)
	if len(data) > 0 {

		ac.WithData(data)
	}

	var applied corev1.Secret
	if err := r.applyTarget(ctx, &sec, ac, &applied); err != nil {

		return "", err
	}

	return applied.UID, r.cleanupTarget(ctx, &applied, ov, func() bool {

		return dropUndeclaredKeys(applied.Data, data)
	})
}

// FieldOwner 대상(ConfigMap/Secret)을 쓰는 field manager.
//
// 대상은 Server-Side Apply 로 쓴다. 이 field manager 는 OctoVault 가 선언한 라벨/어노테이션/data 키를
// 소유하고, 선언하지 않게 된 키(values.yaml 에서 지운 라벨 등)는 API 서버가 지운다. 다만 다른 field manager 도
// 같은 키를 같은 값으로 소유하면(예: Argo CD/Helm 이 같은 공통 라벨을 apply) 소유가 공유되어, OctoVault 가
// 선언을 그만둬도 그 키는 남는다. 다른 주체(mutating webhook, kubectl label 등)가 붙인 라벨/어노테이션은
// 건드리지 않는다.
const FieldOwner = "octovault"

// dataHashField 이전 버전의 field manager 를 찾는 표식. data-hash 어노테이션은 OctoVault 만 쓴다.
var dataHashField = fieldpath.MakePathOrDie("metadata", "annotations", AnnoDataHash)

// legacyFieldManager 대상을 Update 로 쓰던 이전 버전의 field manager. field manager 를 주지 않아 API 서버가
// User-Agent 의 바이너리 이름(이미지의 /manager)으로 정했다.
const legacyFieldManager = "manager"

// ownUpdateManager 대상에 Update 소유로 남은 이 manager 가 OctoVault 자신의 것인지. Create(FieldOwner)와 이전
// 버전(legacyFieldManager)이 그렇다. 이들이 가진 필드는 모두 OctoVault 가 쓴 것이다(이전 버전은 선언하지 않은
// 라벨/어노테이션을 매번 지웠다).
func ownUpdateManager(name string) bool {

	return name == FieldOwner || name == legacyFieldManager
}

// applyTarget desired(apply configuration)를 Server-Side Apply 로 쓰고, 결과를 out 에 담는다. existing 은 방금
// 읽은 대상이고, 호출자가 그 객체로 소유를 판단했다(claimTarget).
//
//   - 쓸 것이 없으면(targetUpToDate) 쓰지 않는다. 바뀌지 않은 apply 도 API 서버가 no-op 으로 처리하지만, 요청마다
//     admission webhook 과 감사 로그(Secret 은 write 감사 이벤트)를 거친다.
//   - existing 의 resourceVersion 을 함께 보낸다(optimistic lock). 그사이 대상이 바뀌었으면(다른 주체가 지우고
//     다시 만들었거나 다른 OctoVault 가 adopt 로 가져감) conflict 로 실패해, 낡은 소유 판단으로 남의 대상을
//     덮지 않는다. conflict 는 applyError 가 다시 시도한다.
//   - 다른 field manager 와 겹치는 필드는 강제로 가져온다(ForceOwnership).
func (r *OctoVaultReconciler) applyTarget(ctx context.Context, existing client.Object, desired any, out client.Object) error {

	u, err := runtime.DefaultUnstructuredConverter.ToUnstructured(desired)
	if err != nil {

		return err
	}

	obj := &unstructured.Unstructured{Object: u}
	declared := fieldpath.SetFromValue(value.NewValueInterface(obj.Object))

	upToDate, err := targetUpToDate(existing, obj.Object, declared)
	if err != nil {

		return err
	}

	if upToDate {

		live, err := runtime.DefaultUnstructuredConverter.ToUnstructured(existing)
		if err != nil {

			return err
		}

		return runtime.DefaultUnstructuredConverter.FromUnstructured(live, out)
	}

	if err := r.upgradeManagedFields(ctx, existing, declared); err != nil {

		return err
	}

	// upgradeManagedFields 가 썼으면 existing 의 resourceVersion 도 그 결과로 바뀌어 있다.
	obj.SetResourceVersion(existing.GetResourceVersion())
	if err := r.Patch(ctx, obj, client.Apply, client.FieldOwner(FieldOwner), client.ForceOwnership); err != nil {

		return err
	}

	return runtime.DefaultUnstructuredConverter.FromUnstructured(obj.Object, out)
}

// targetUpToDate apply 해도 대상이 바뀌지 않는지 본다. 다음을 모두 만족해야 한다.
//   - 선언한 필드(declared)가 모두 같은 값으로 대상에 있다.
//   - 이 field manager 의 Apply 소유가 있고, 선언한 필드 밖의 것을 소유하지 않는다(apply 가 지울 것이 없다).
//   - Apply 소유로 옮길 이전 Update 소유가 없다(upgradeManagedFields 가 할 일이 없다).
func targetUpToDate(existing client.Object, desired map[string]any, declared *fieldpath.Set) (bool, error) {

	owned, ok, err := appliedFields(existing.GetManagedFields())
	if err != nil || !ok || !owned.Difference(declared).Empty() {

		return false, err
	}

	for _, e := range existing.GetManagedFields() {
		if e.Operation != metav1.ManagedFieldsOperationUpdate {

			continue
		}

		s, err := fieldsOf(e)
		if err != nil {

			return false, err
		}

		if s.Has(dataHashField) && (ownUpdateManager(e.Manager) || !s.Intersection(declared).Empty()) {

			return false, nil
		}
	}

	live, err := runtime.DefaultUnstructuredConverter.ToUnstructured(existing)
	if err != nil {

		return false, err
	}

	same := true
	declared.Leaves().Iterate(func(p fieldpath.Path) {

		// 타입 정보(apiVersion, kind)는 캐시에서 읽은 객체에 비어 있을 수 있고 쓰는 값도 아니다.
		if len(p) == 1 && p[0].FieldName != nil && (*p[0].FieldName == "apiVersion" || *p[0].FieldName == "kind") {

			return
		}

		want, _ := lookupPath(desired, p)
		have, found := lookupPath(live, p)
		if !found || !reflect.DeepEqual(want, have) {

			same = false
		}
	})

	return same, nil
}

// lookupPath 필드 이름으로만 이루어진 경로의 값. 다른 경로 요소(리스트 등)는 찾지 못한 것으로 본다.
func lookupPath(obj map[string]any, p fieldpath.Path) (any, bool) {

	var cur any = obj
	for _, pe := range p {

		m, ok := cur.(map[string]any)
		if !ok || pe.FieldName == nil {

			return nil, false
		}

		if cur, ok = m[*pe.FieldName]; !ok {

			return nil, false
		}
	}

	return cur, true
}

// appliedFields 이 field manager 의 Apply 소유. 없으면 ok 가 false.
func appliedFields(entries []metav1.ManagedFieldsEntry) (*fieldpath.Set, bool, error) {
	for _, e := range entries {
		if e.Manager == FieldOwner && e.Operation == metav1.ManagedFieldsOperationApply && e.Subresource == "" {

			s, err := fieldsOf(e)
			return s, err == nil, err
		}
	}

	return nil, false, nil
}

func fieldsOf(e metav1.ManagedFieldsEntry) (*fieldpath.Set, error) {

	s := fieldpath.NewSet()
	if e.FieldsV1 == nil {

		return s, nil
	}

	if err := s.FromJSON(bytes.NewReader(e.FieldsV1.Raw)); err != nil {

		return nil, fmt.Errorf("managedFields of %s/%s: %w", e.Manager, e.Operation, err)
	}

	return s, nil
}

func fieldsV1Of(s *fieldpath.Set) (*metav1.FieldsV1, error) {

	raw, err := s.ToJSON()
	if err != nil {

		return nil, err
	}

	return &metav1.FieldsV1{Raw: raw}, nil
}

// upgradeManagedFields Update 로 대상을 쓴 field manager 의 소유를 이 field manager 의 Apply 소유로 옮긴다
// (client-side apply 에서 Server-Side Apply 로 옮길 때의 방법).
//
// 이전 버전은 대상을 Get 한 뒤 통째로 Update 했다(legacyFieldManager). 새 대상을 Create 할 때도 Update 소유가
// 생긴다. 그대로 두면 values.yaml 에서 지운 키를 Update 쪽이 계속 소유해 apply 가 지우지 못한다. 대상을
// Update 로 쓴 OctoVault 는 언제나 data-hash 어노테이션을 썼으므로, 그 어노테이션을 소유한 Update 항목에서 옮긴다.
//
//   - OctoVault 자신의 항목(ownUpdateManager): 모두 옮긴다.
//   - 그 밖의 항목: OctoVault 가 지금 선언한 필드(declared)만 옮긴다. 대상을 통째로 다시 쓴 다른 주체(Velero
//     복원, 덤프한 대상의 kubectl replace)도 data-hash 를 가진다. 그 항목의 라벨/어노테이션까지 옮기면
//     values.yaml 이 선언하지 않았다는 이유로 apply 가 지운다.
//
// 옮길 것이 없으면 아무것도 쓰지 않는다.
func (r *OctoVaultReconciler) upgradeManagedFields(ctx context.Context, obj client.Object, declared *fieldpath.Set) error {

	entries := obj.GetManagedFields()
	next := make([]metav1.ManagedFieldsEntry, 0, len(entries)+1)
	moved := fieldpath.NewSet()
	for _, e := range entries {
		if e.Operation == metav1.ManagedFieldsOperationUpdate {

			s, err := fieldsOf(e)
			if err != nil {

				return err
			}

			take := s.Intersection(declared)
			if ownUpdateManager(e.Manager) {

				take = s
			}

			if s.Has(dataHashField) && !take.Empty() {

				moved = moved.Union(take)
				rest := s.Difference(take)
				if rest.Empty() {

					continue
				}

				if e.FieldsV1, err = fieldsV1Of(rest); err != nil {

					return err
				}
			}
		}

		next = append(next, e)
	}

	if moved.Empty() {

		return nil
	}

	applyIdx := slices.IndexFunc(next, func(e metav1.ManagedFieldsEntry) bool {
		return e.Manager == FieldOwner && e.Operation == metav1.ManagedFieldsOperationApply && e.Subresource == ""
	})
	if applyIdx < 0 {

		now := metav1.Now()
		next = append(next, metav1.ManagedFieldsEntry{
			Manager:    FieldOwner,
			Operation:  metav1.ManagedFieldsOperationApply,
			APIVersion: "v1",
			Time:       &now,
			FieldsType: "FieldsV1",
		})
		applyIdx = len(next) - 1
	}

	owned, err := fieldsOf(next[applyIdx])
	if err != nil {

		return err
	}

	if next[applyIdx].FieldsV1, err = fieldsV1Of(owned.Union(moved)); err != nil {

		return err
	}

	// resourceVersion 을 함께 보내 그사이 객체가 바뀌었으면 conflict 로 실패한다(csaupgrade 와 같은 방법).
	// "test" 연산은 실패하면 conflict 가 아니라 잘못된 요청(400)으로 돌아와 영구 실패로 분류된다.
	patch, err := json.Marshal([]map[string]any{
		{"op": "replace", "path": "/metadata/resourceVersion", "value": obj.GetResourceVersion()},
		{"op": "replace", "path": "/metadata/managedFields", "value": next},
	})
	if err != nil {

		return err
	}

	return r.Patch(ctx, obj, client.RawPatch(types.JSONPatchType, patch))
}

// cleanupTarget apply 로는 지울 수 없는(다른 field manager 가 가진) 것 중 대상에 남으면 안 되는 것을 지운다.
//   - octovault.it/adopt, octovault.it/retained-from: 이어받은 뒤에도 남으면 adopt 가 한 번으로 끝나지 않아,
//     이 OctoVault 가 지워진 뒤 다른 OctoVault 가 동의 없이 가져갈 수 있다.
//   - 이 OctoVault 를 가리키는 이전 버전의 ownerReference: 남으면 foreground 삭제에서 GC 가 대상을 지운다.
//   - dropExtra 가 지우는 것. data 는 values.yaml 과 정확히 같아야 하므로 선언하지 않은 키를 지운다.
//
// 지울 것이 없으면 쓰지 않는다. resourceVersion 을 함께 보내 그사이 바뀐 객체를 덮지 않는다.
func (r *OctoVaultReconciler) cleanupTarget(ctx context.Context, obj client.Object, ov *octovaultv1alpha1.OctoVault, dropExtra func() bool) error {

	before := obj.DeepCopyObject().(client.Object)
	changed := dropLegacyOwnerRef(obj, ov.UID)

	ann := obj.GetAnnotations()
	for _, k := range []string{AnnoOVAdopt, AnnoOVRetainedBy} {
		if _, ok := ann[k]; ok {

			delete(ann, k)
			changed = true
		}
	}

	if dropExtra() {

		changed = true
	}

	if !changed {

		return nil
	}

	return r.Patch(ctx, obj, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{}), client.FieldOwner(FieldOwner))
}

// dropUndeclaredKeys have 에서 want 에 없는 키를 지운다. 지웠으면 true.
func dropUndeclaredKeys[V any](have, want map[string]V) bool {

	changed := false
	for k := range have {
		if _, ok := want[k]; !ok {

			delete(have, k)
			changed = true
		}
	}

	return changed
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

			recordErr(r.Update(ctx, obj, client.FieldOwner(FieldOwner)))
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
