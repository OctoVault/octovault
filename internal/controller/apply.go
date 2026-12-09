package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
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
	extRefs      []octovaultv1alpha1.ExternalRefStatus

	// revLookupErr 커밋 조회가 실패해 rev 를 확정하지 못했다(revisionFor).
	revLookupErr error
}

// applyOutput values.yaml 의 값을 풀어 대상에 적용한다. 값을 풀지 못한 것(키 오류, 외부 소스 조회 실패)은
// poll 주기에 다시 본다. 백오프로 재시도하면 외부 서비스의 throttling 을 유발한다.
func (r *OctoVaultReconciler) applyOutput(ctx context.Context, ov *octovaultv1alpha1.OctoVault, doc valuesDoc,
	kind targetKind, gitRev gitRevision, targetNS string) (appliedOutput, error) {

	data := make(map[string][]byte, len(doc.Spec.Data))
	var extRefs []octovaultv1alpha1.ExternalRefStatus
	for _, it := range doc.Spec.Data {

		k := strings.TrimSpace(it.Key)

		// 외부 소스 조회 실패는 poll 주기로 물러난다.
		val, ref, f := kind.resolve(ctx, r, k, it)
		if f != nil {

			return appliedOutput{}, reconcile.TerminalError(f)
		}

		data[k] = val
		if ref != nil {

			extRefs = append(extRefs, *ref)
		}
	}

	targetUID, rev, err := r.applyTarget(ctx, ov, targetWrite{
		kind: kind, ns: targetNS, name: ov.Spec.TargetName,
		gitRev: gitRev, dataHash: sha256OfMap(data), data: data,
		userLabels: doc.Metadata.Labels, userAnnotations: doc.Metadata.Annotations,
	})
	if err != nil {

		return appliedOutput{}, r.applyError(ov, lowerName(kind), err)
	}

	return appliedOutput{resolvedType: kind.name(), targetUID: targetUID, rev: rev, extRefs: extRefs,
		revLookupErr: gitRev.lookupErr}, nil
}

// applyError 대상 적용 실패를 상태에 남길 실패로 바꾼다. 재시도해도 결과가 같은 실패는 poll 주기에 다시 보고,
// 일시적 실패는 rate limiter 간격으로 다시 시도한다.
func (r *OctoVaultReconciler) applyError(ov *octovaultv1alpha1.OctoVault, kind string, err error) error {
	// 소유하지 않은 리소스는 재시도해도 결과가 같다. 사용자가 이름을 바꾸거나
	// 기존 리소스를 정리할 때까지 poll 주기로 물러난다.
	//
	// 대상이 더는 이 OctoVault 의 것이 아니므로(예: 다른 OctoVault 가 adopt 로 가져감) status.targetUID 도
	// 비운다. 남겨 두면 나중에 owner-uid 가 지워졌을 때 그 대상을 다시 자기 것으로 볼 수 있다.
	if errors.Is(err, errTargetNotOwned) {

		ov.Status.TargetUID = ""
		return permanentFailure(octovaultv1alpha1.ReasonTargetNotOwned, err.Error())
	}

	cause := kubeCause(err)

	return r.targetWriteFailure(ov, octovaultv1alpha1.ReasonApplyFailed,
		fmt.Sprintf("failed to apply %s: %v", kind, cause), cause)
}

// targetWriteFailure 대상 쓰기의 실패를 분류한다. 대상 쓰기는 대상 적용(apply, 이관/정리 patch), 이전 종류의 대상
// 삭제(deleteStaleTarget), 이전 이름의 대상 놓아주기(releaseRenamedTargets)다. 셋 모두 소유를 판단할 때 읽은
// 대상의 resourceVersion 이나 UID 를 전제 조건으로 보내므로, conflict(409)의 뜻이 같다: 대상이 그사이 바뀌었다.
// 그래서 같은 규칙을 쓴다. 모든 원인이 conflict 이면 연속 maxSilentTargetConflicts 번까지는 상태를 바꾸지 않고
// 다시 시도하고(tolerateTargetConflict), 그 밖은 kubeFailure 로 분류한다. 연속 횟수는 Reconcile 이 초기화한다.
func (r *OctoVaultReconciler) targetWriteFailure(ov *octovaultv1alpha1.OctoVault, reason, msg string, err error) error {
	if onlyConflicts(err) && r.tolerateTargetConflict(ov) {

		return silentRetry{err: err}
	}

	return kubeFailure(reason, msg, err)
}

// onlyConflicts err 의 원인이 모두 conflict 인지. 감싼 에러(%w, syncFailure, silentRetry)를 따라 내려가고, 여러
// 쓰기의 실패를 묶은 에러(errors.Join)는 하나라도 다른 실패가 있으면 false 다. 그 실패까지 조용히 다시 시도하면 상태에
// 드러나지 않는다. apierrors.IsConflict 는 에러 트리에서 처음 찾은 API 에러만 보므로 묶은 순서에 따라 답이 달라진다.
func onlyConflicts(err error) bool {

	for err != nil {
		if joined, ok := err.(interface{ Unwrap() []error }); ok {

			errs := joined.Unwrap()
			for _, e := range errs {
				if !onlyConflicts(e) {

					return false
				}
			}

			return len(errs) > 0
		}

		if _, ok := err.(apierrors.APIStatus); ok {

			return apierrors.IsConflict(err)
		}

		err = errors.Unwrap(err)
	}

	return false
}

// maxSilentTargetConflicts 대상 쓰기 conflict 를 실패로 기록하지 않고 다시 시도하는 연속 횟수.
const maxSilentTargetConflicts = 3

// tolerateTargetConflict 대상 쓰기의 conflict 를 조용히 다시 시도해도 되면 true.
//
// 대상 쓰기(targetWriteFailure)는 소유를 판단한 객체의 resourceVersion 이나 UID 를 함께 보내므로, conflict 는
// 대상이 그사이 바뀌었다는 뜻이다. 대부분 곧 풀린다(캐시가 방금 쓴 내용을 아직 받지 못한 경우). 하지만 다른 주체가
// 같은 대상을 계속 고치면 영원히 이어지므로, 연속 maxSilentTargetConflicts 번을 넘으면 그 쓰기의 실패
// (ApplyFailed, StaleTargetCleanupFailed)로 드러낸다. conflict 가 아닌 결과(성공이나 다른 실패)가 나오면 초기화한다.
func (r *OctoVaultReconciler) tolerateTargetConflict(ov *octovaultv1alpha1.OctoVault) bool {

	n := 0
	r.state(ov, func(s *objectState) {

		s.targetConflicts++
		n = s.targetConflicts
	})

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

// targetWrite applyTarget 이 쓸 대상 하나.
type targetWrite struct {
	kind     targetKind
	ns, name string
	gitRev   gitRevision
	// dataHash data 의 해시. 대상의 AnnoDataHash 어노테이션에 쓰고, 커밋 조회가 실패했을 때 내용이 지난번과
	// 같은지 보는 데 쓴다(revisionFor).
	dataHash        string
	data            map[string][]byte
	userLabels      map[string]string
	userAnnotations map[string]string
}

// applyTarget 대상을 values.yaml 대로 만든다. 없으면 만들고, 있으면 이 OctoVault 가 관리해도 되는지
// 확인한 뒤(claimTarget) Server-Side Apply 로 쓰고, apply 로는 지울 수 없는 것을 정리한다(cleanupTarget).
// 쓴 대상의 UID 와 revision 라벨에 쓴 값을 돌려준다.
//
// 새 대상은 Create 로 만든다. 조회(NotFound)와 쓰기 사이에 다른 주체가 같은 이름으로 만들면, apply 는 그 객체를
// 소유 확인 없이 덮어쓴다. Create 는 그런 객체가 있으면 AlreadyExists 로 실패한다.
func (r *OctoVaultReconciler) applyTarget(ctx context.Context, ov *octovaultv1alpha1.OctoVault,
	w targetWrite) (types.UID, string, error) {

	// 이 종류로 쓰면, 나중에 다른 종류로 바뀌었을 때 이 대상이 남을 수 있다. 쓰기가 실패해도(Create 는 됐는데
	// 정리가 실패한 경우 등) 남았을 수 있으므로 쓰기 전에 확인 기록을 지운다(deleteStaleTarget).
	r.state(ov, func(s *objectState) { s.setStaleCleared(staleTarget{kind: w.kind.name(), name: w.name}, false) })

	existing := w.kind.newObject()
	err := r.Get(ctx, types.NamespacedName{Namespace: w.ns, Name: w.name}, existing)
	if apierrors.IsNotFound(err) {

		rev := r.revisionFor(ov, w.gitRev, nil, w.dataHash)
		obj := w.kind.build(metav1.ObjectMeta{Labels: w.labels(ov, rev), Annotations: w.annotations(ov), Name: w.name,
			Namespace: w.ns}, w.data)
		if err = r.Create(ctx, obj, client.FieldOwner(FieldOwner)); err == nil {

			r.ownWrites.record(obj)
		}

		return obj.GetUID(), rev, err
	} else if err != nil {

		return "", "", err
	}

	owned := ownedBy(existing, ov)
	if !owned {

		claimable, err := r.claimTarget(ctx, existing, ov)
		if err != nil {

			return "", "", fmt.Errorf("%s %s/%s: %w", lowerName(w.kind), w.ns, w.name, err)
		}

		if !claimable {

			return "", "", fmt.Errorf("%s %s/%s: %w", lowerName(w.kind), w.ns, w.name, errTargetNotOwned)
		}
	}

	// 이어받는 대상의 기록은 이 OctoVault 가 쓴 것이 아니므로 revision 판단에 쓰지 않는다.
	var previous metav1.Object
	if owned {

		previous = existing
	}

	rev := r.revisionFor(ov, w.gitRev, previous, w.dataHash)
	applied := w.kind.newObject()
	apply := w.kind.applyConfiguration(w.name, w.ns, w.labels(ov, rev), w.annotations(ov), w.data, existing)
	if err := r.serverSideApply(ctx, existing, apply, applied); err != nil {

		return "", "", err
	}

	return applied.GetUID(), rev, r.cleanupTarget(ctx, applied, ov, func() bool {

		return w.kind.dropUndeclared(applied, w.data)
	})
}

func (w targetWrite) labels(ov *octovaultv1alpha1.OctoVault, rev string) map[string]string {

	return mergeMetadata(buildSysLabels(ov, rev), w.userLabels)
}

func (w targetWrite) annotations(ov *octovaultv1alpha1.OctoVault) map[string]string {

	return mergeMetadata(buildSysAnnotations(ov, w.dataHash), w.userAnnotations)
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
// User-Agent 의 바이너리 이름(이미지의 /manager)으로 정했다. kubebuilder 로 만든 다른 컨트롤러도 같은 이름을 쓰므로
// 이름만으로는 OctoVault 의 것인지 알 수 없다(ownUpdateEntry).
const legacyFieldManager = "manager"

// isOwnApplyEntry e 가 이 field manager 가 대상 본체(하위 리소스가 아닌)에 Apply 로 쓴 항목인지.
func isOwnApplyEntry(e metav1.ManagedFieldsEntry) bool {

	return e.Manager == FieldOwner && e.Operation == metav1.ManagedFieldsOperationApply && e.Subresource == ""
}

// ownUpdateEntry 대상에 data-hash 와 함께 Update 소유로 남은 항목 e 가 OctoVault 자신의 것인지. applied 는 대상에
// 이 field manager 의 Apply 항목(isOwnApplyEntry)이 있는지다. 자신의 항목이 가진 필드는 모두 OctoVault 가 쓴 것이다
// (이전 버전은 선언하지 않은 라벨/어노테이션을 매번 지웠다).
//
//   - FieldOwner: Create 가 남긴다.
//   - legacyFieldManager: Apply 항목이 아직 없을 때만이다. 이전 버전은 Server-Side Apply 를 쓰지 않았고, 이관
//     (upgradeManagedFields)은 Apply 항목을 만들면서 그 항목을 비운다. 그 뒤의 manager 항목은 같은 이름을 쓰는 다른
//     주체(kubebuilder 로 만든 컨트롤러 등)의 것이다.
func ownUpdateEntry(e metav1.ManagedFieldsEntry, applied bool) bool {

	return e.Manager == FieldOwner || (e.Manager == legacyFieldManager && !applied)
}

// serverSideApply desired(apply configuration)를 Server-Side Apply 로 쓰고, 결과를 out 에 담는다. existing 은 방금
// 읽은 대상이고, 호출자가 그 객체로 소유를 판단했다(claimTarget).
//
//   - 쓸 것이 없으면(targetUpToDate) 쓰지 않는다. 바뀌지 않은 apply 도 API 서버가 no-op 으로 처리하지만, 요청마다
//     admission webhook 과 감사 로그(Secret 은 write 감사 이벤트)를 거친다.
//   - existing 의 resourceVersion 을 함께 보낸다(optimistic lock). 그사이 대상이 바뀌었으면(다른 주체가 지우고
//     다시 만들었거나 다른 OctoVault 가 adopt 로 가져감) conflict 로 실패해, 낡은 소유 판단으로 남의 대상을
//     덮지 않는다. conflict 는 applyError 가 다시 시도한다.
//   - 다른 field manager 와 겹치는 필드는 강제로 가져온다(ForceOwnership).
func (r *OctoVaultReconciler) serverSideApply(ctx context.Context, existing client.Object, desired any,
	out client.Object) error {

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
	if err := r.Apply(ctx, client.ApplyConfigurationFromUnstructured(obj), client.FieldOwner(FieldOwner),
		client.ForceOwnership); err != nil {

		return err
	}
	r.ownWrites.record(obj)

	return runtime.DefaultUnstructuredConverter.FromUnstructured(obj.Object, out)
}

// targetUpToDate apply 해도 대상이 바뀌지 않는지 본다. 다음을 모두 만족해야 한다.
//   - 선언한 필드(declared)가 모두 같은 값으로 대상에 있다.
//   - OctoVault 의 소유(이 field manager 의 Apply 소유와, upgradeManagedFields 가 통째로 옮길 OctoVault 자신의
//     Update 소유)가 있고, 선언한 필드 밖의 것을 소유하지 않는다(apply 가 지울 것이 없다).
//   - 다른 주체의 Update 항목이 선언한 필드를 갖고 있지 않다. 그 필드는 선언하고 있는 지금 옮겨야 한다
//     (upgradeManagedFields 는 선언한 필드만 옮기므로, 선언을 그만둔 뒤에는 apply 가 지우지 못한다).
//
// OctoVault 자신의 Update 소유는 지금 옮기지 않는다. Create 로 만든 대상이 그렇다. 옮기는 것은 apply 가 지울
// 것이 생겼을 때(선언이 바뀌었을 때)만 필요하고, 그때 upgradeManagedFields 가 모두 옮긴다. 지금 옮기면 대상을
// 만든 바로 다음 reconcile 이 바뀐 것 없이 patch 와 apply 를 보낸다.
func targetUpToDate(existing client.Object, desired map[string]any, declared *fieldpath.Set) (bool, error) {

	owned := fieldpath.NewSet()
	ours := false
	applied := slices.ContainsFunc(existing.GetManagedFields(), isOwnApplyEntry)
	for _, e := range existing.GetManagedFields() {

		apply := isOwnApplyEntry(e)
		if !apply && e.Operation != metav1.ManagedFieldsOperationUpdate {

			continue
		}

		s, err := fieldsOf(e)
		if err != nil {

			return false, err
		}

		switch {
		case apply, s.Has(dataHashField) && ownUpdateEntry(e, applied):
			owned = owned.Union(s)
			ours = true
		case s.Has(dataHashField) && !s.Intersection(declared).Empty():
			return false, nil
		}
	}

	// Update 항목은 만든 map 자체(".")도 소유로 남긴다. 값이 있는 필드(leaf)만 견준다.
	if !ours || !owned.Leaves().Difference(declared).Empty() {

		return false, nil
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

func fieldsOf(e metav1.ManagedFieldsEntry) (*fieldpath.Set, error) {

	s := fieldpath.NewSet()
	if e.FieldsV1 == nil {

		return s, nil
	}

	if err := s.FromJSON(e.FieldsV1.GetRawReader()); err != nil {

		return nil, fmt.Errorf("managedFields of %s/%s: %w", e.Manager, e.Operation, err)
	}

	return s, nil
}

func fieldsV1Of(s *fieldpath.Set) (*metav1.FieldsV1, error) {

	raw, err := s.ToJSON()
	if err != nil {

		return nil, err
	}

	return metav1.NewFieldsV1(string(raw)), nil
}

// upgradeManagedFields Update 로 대상을 쓴 field manager 의 소유를 이 field manager 의 Apply 소유로 옮긴다
// (client-side apply 에서 Server-Side Apply 로 옮길 때의 방법).
//
// 이전 버전은 대상을 Get 한 뒤 통째로 Update 했다(legacyFieldManager). 새 대상을 Create 할 때도 Update 소유가
// 생긴다. 그대로 두면 values.yaml 에서 지운 키를 Update 쪽이 계속 소유해 apply 가 지우지 못한다. 대상을
// Update 로 쓴 OctoVault 는 언제나 data-hash 어노테이션을 썼으므로, 그 어노테이션을 소유한 Update 항목에서 옮긴다.
//
//   - OctoVault 자신의 항목(ownUpdateEntry): 모두 옮긴다.
//   - 그 밖의 항목: OctoVault 가 지금 선언한 필드(declared)만 옮긴다. 대상을 통째로 다시 쓴 다른 주체(Velero
//     복원, 덤프한 대상의 kubectl replace)도 data-hash 를 가진다. 그 항목의 라벨/어노테이션까지 옮기면
//     values.yaml 이 선언하지 않았다는 이유로 apply 가 지운다.
//
// 옮길 것이 없으면 아무것도 쓰지 않는다.
func (r *OctoVaultReconciler) upgradeManagedFields(ctx context.Context, obj client.Object,
	declared *fieldpath.Set) error {

	entries := obj.GetManagedFields()
	applied := slices.ContainsFunc(entries, isOwnApplyEntry)
	next := make([]metav1.ManagedFieldsEntry, 0, len(entries)+1)
	moved := fieldpath.NewSet()
	for _, e := range entries {
		if e.Operation == metav1.ManagedFieldsOperationUpdate {

			s, err := fieldsOf(e)
			if err != nil {

				return err
			}

			take := s.Intersection(declared)
			if ownUpdateEntry(e, applied) {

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

	applyIdx := slices.IndexFunc(next, isOwnApplyEntry)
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

	if err := r.Patch(ctx, obj, client.RawPatch(types.JSONPatchType, patch)); err != nil {

		return err
	}
	r.ownWrites.record(obj)

	return nil
}

// cleanupTarget apply 로는 지울 수 없는(다른 field manager 가 가진) 것 중 대상에 남으면 안 되는 것을 지운다.
//   - octovault.it/adopt, octovault.it/retained-from(-uid): 이어받은 뒤에도 남으면 adopt 가 한 번으로 끝나지 않아,
//     이 OctoVault 가 지워진 뒤 다른 OctoVault 가 동의 없이 가져갈 수 있다. retained-from-uid 가 남으면 이전에
//     놓아준 OctoVault 가 adopt 없이 다시 가져갈 수 있다(releasedBy).
//   - 이 OctoVault 를 가리키는 이전 버전의 ownerReference: 남으면 foreground 삭제에서 GC 가 대상을 지운다.
//   - dropExtra 가 지우는 것. data 는 values.yaml 과 정확히 같아야 하므로 선언하지 않은 키를 지운다.
//
// 지울 것이 없으면 쓰지 않는다. resourceVersion 을 함께 보내 그사이 바뀐 객체를 덮지 않는다.
func (r *OctoVaultReconciler) cleanupTarget(ctx context.Context, obj client.Object, ov *octovaultv1alpha1.OctoVault,
	dropExtra func() bool) error {

	return r.patchTarget(ctx, obj, ov, func(obj client.Object) bool {

		changed := dropLegacyOwnerRef(obj, ov.UID)
		changed = deleteKeys(obj.GetAnnotations(), AnnoOVAdopt, AnnoOVRetainedBy, AnnoOVRetainedFromUID) || changed

		return dropExtra() || changed
	})
}

// patchTarget mutate 가 obj 를 바꾸면 바뀐 것만 merge patch 로 쓴다. 대상 메타데이터를 고치는 쓰기(정리, 이관,
// 놓아주기)는 모두 이것을 거친다.
//
//   - Update 와 달리 객체 전체를 보내지 않는다. Secret 이면 고치지 않은 data 까지 요청과 감사 로그에 실린다.
//   - obj 의 resourceVersion 을 함께 보낸다(optimistic lock). 소유 판단에 쓴 객체가 그사이 바뀌었으면 conflict 로
//     실패해, 낡은 판단으로 남의 객체를 고치지 않는다.
//   - 바뀐 것이 없으면 쓰지 않는다.
//
// 쓴 뒤에도 ov 가 대상을 가지고 있으면(ownedBy) 그 쓰기를 컨트롤러 자신의 쓰기로 남긴다(ownWrites). 그 변경에 반응할
// OctoVault 는 ov 자신뿐이다. 놓아주는 쓰기(releaseTarget)는 남기지 않는다. 그 변경은 대상을 넘겨받으려고 기다리는
// 다른 OctoVault(octovault.it/adopt, mayClaim)를 깨워야 한다.
func (r *OctoVaultReconciler) patchTarget(ctx context.Context, obj client.Object, ov *octovaultv1alpha1.OctoVault,
	mutate func(client.Object) bool) error {

	before := obj.DeepCopyObject().(client.Object)
	if !mutate(obj) {

		return nil
	}

	if err := r.Patch(ctx, obj, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{}),
		client.FieldOwner(FieldOwner)); err != nil {

		return err
	}
	if ownedBy(obj, ov) {

		r.ownWrites.record(obj)
	}

	return nil
}

// deleteStaleTarget 이전 종류(kind)의 대상을 지운다. 이 OctoVault 가 소유한 것만 지운다.
//
// 평소에는 매 poll 마다 API 를 부르지 않도록 대상 메타데이터 캐시로 존재와 소유를 확인한다. 지우는 데에는 이름과
// UID 만 있으면 된다. 다만 이 캐시는 managed-by 라벨로 범위가 좁혀져 있어, 그 라벨이 지워지거나 바뀐 대상은
// 보이지 않는다. 캐시에 없다는 것만으로는 남은 대상이 없다고 할 수 없다.
//
// 그래서 이 프로세스가 API 서버에서 읽어 남은 것이 없음을 확인한 (종류, 이름)만 캐시로 본다(objectState.staleCleared).
// 확인은 정리가 성공했을 때(없거나, 남의 것이거나, 지웠을 때) 남기고, 정리가 실패하거나 이 OctoVault 가 그 종류로
// 쓰면(applyTarget) 지운다. 이 OctoVault 소유의 대상이 새로 생기는 것은 그 종류로 쓸 때이므로, 확인한 뒤의 캐시
// 조회는 놓치는 것이 없다. 기록은 메모리에만 두므로 프로세스가 새로 뜨면(재시작, 리더 교체) 한 번은 API 서버에서 읽는다.
// 컨트롤러가 캐시를 믿어도 되는 때를 메모리에 두는 것은 ReplicaSet 컨트롤러의 expectations 와 같은 방식이다.
//
// status 의 기록(Ready reason, ResolvedType)으로 판단하지 않는다. Ready reason 은 사이에 끼는 다른 실패(FetchFailed
// 등)에 덮어써져, 라벨이 바뀐 대상이 이 OctoVault 소유로 남은 채(다른 OctoVault 가 adopt 로도 가져갈 수 없다) 다시
// 찾지 못하게 된다.
func (r *OctoVaultReconciler) deleteStaleTarget(ctx context.Context, ov *octovaultv1alpha1.OctoVault,
	kind targetKind) error {

	key := types.NamespacedName{Namespace: ov.Namespace, Name: ov.Spec.TargetName}
	stale := staleTarget{kind: kind.name(), name: key.Name}

	cleared := false
	r.state(ov, func(s *objectState) { cleared = s.staleCleared[stale] })

	var reader client.Reader = r.Client
	found := kind.newObject()
	if metadata := r.targetMetadata(); metadata != nil && cleared {

		reader, found = metadata, newMetadata(kind)
	}

	err := r.deleteOwnedTarget(ctx, ov, kind, reader, key, found)
	r.state(ov, func(s *objectState) { s.setStaleCleared(stale, err == nil) })

	return err
}

// deleteOwnedTarget reader 로 key 의 kind 대상을 found 에 읽고, 이 OctoVault 소유면 지운다. 없거나 남의 것이면 nil.
func (r *OctoVaultReconciler) deleteOwnedTarget(ctx context.Context, ov *octovaultv1alpha1.OctoVault, kind targetKind,
	reader client.Reader, key types.NamespacedName, found client.Object) error {

	if err := reader.Get(ctx, key, found); err != nil {

		return client.IgnoreNotFound(err)
	}

	if !ownedBy(found, ov) {

		return nil
	}

	obj := kind.newObject()
	obj.SetName(key.Name)
	obj.SetNamespace(key.Namespace)

	return r.deleteWithUID(ctx, obj, found.GetUID())
}

// deleteWithUID 조회와 삭제 사이에 같은 이름으로 다시 만들어진 객체를 지우지 않도록 UID 를 고정해 지운다.
func (r *OctoVaultReconciler) deleteWithUID(ctx context.Context, obj client.Object, uid types.UID) error {

	err := r.Delete(ctx, obj, client.Preconditions{UID: &uid})

	return client.IgnoreNotFound(err)
}

// orphanTargets OctoVault 를 지울 때 대상을 지우지 않고 놓아준다(releaseTarget).
//
// 현재 spec.targetName 만 보면 안 된다. 놓아주기 전에 이름을 바꾼 대상(releaseRenamedTargets 가 실패했거나
// 아직 돌지 않은 경우)도 이 OctoVault 소유로 남아 있다. 그래서 owner 라벨로 두 종류를 모두 찾는다. 한 번뿐인
// 처리이므로 캐시에 기대지 않고 API 서버에서 찾는다(fromAPI). 라벨이 없는 오래된 대상을 위해 현재 이름도
// 직접 확인한다. releaseTarget 은 이 OctoVault 의 소유 표시만 지우므로 남의 리소스에는 영향이 없다.
//
// 대상은 언제나 OctoVault 와 같은 네임스페이스에 만든다(다른 네임스페이스는 InvalidTargetNamespace 로
// 거부한다). spec.targetNamespace 를 나중에 다른 값으로 바꿔도 실제 대상은 원래 네임스페이스에 있다.
func (r *OctoVaultReconciler) orphanTargets(ctx context.Context, ov *octovaultv1alpha1.OctoVault) error {

	release := func(obj client.Object) bool { return releaseTarget(obj, ov) }

	var labeled []string
	errs := []error{r.updateOwnedTargets(ctx, ov, fromAPI,
		func(kind targetKind, m metav1.Object) bool {
			if m.GetName() == ov.Spec.TargetName {

				labeled = append(labeled, kind.name())
			}

			return true
		}, release)}

	current := types.NamespacedName{Namespace: ov.Namespace, Name: ov.Spec.TargetName}
	for _, kind := range targetKinds {
		if slices.Contains(labeled, kind.name()) {

			continue
		}

		obj := kind.newObject()
		if err := r.apiReader().Get(ctx, current, obj); err != nil {
			if !apierrors.IsNotFound(err) {

				errs = append(errs, err)
			}

			continue
		}

		if err := r.patchTarget(ctx, obj, ov, release); err != nil && !apierrors.IsNotFound(err) {

			errs = append(errs, err)
		}
	}

	return errors.Join(errs...)
}
