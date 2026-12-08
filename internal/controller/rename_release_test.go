package controller

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

const renamedTarget = "renamed-target"

// renameTarget spec.targetName 을 바꾼다.
func renameTarget(t *testing.T, cl client.Client, ov *octovaultv1alpha1.OctoVault, name string) {
	t.Helper()

	var current octovaultv1alpha1.OctoVault
	require.NoError(t, cl.Get(context.Background(), client.ObjectKeyFromObject(ov), &current))
	current.Spec.TargetName = name
	require.NoError(t, cl.Update(context.Background(), &current))
}

// targetName 을 바꾸면 이전 이름의 대상은 지우지 않고 놓아준다(OctoVault 를 지울 때와 같다). 놓아주지 않으면
// 이 OctoVault 가 살아 있는 동안 다른 OctoVault 가 adopt 로도 가져갈 수 없다. Secret 은 운영 구성처럼
// 메타데이터 캐시로 찾는다.
func TestOctoVault_TargetRename_ReleasesPreviousTarget(t *testing.T) {

	for _, tc := range []struct {
		kind   string
		values []byte
		obj    func() client.Object
	}{
		{"ConfigMap", sampleConfigMapYAML, func() client.Object { return &corev1.ConfigMap{} }},
		{"Secret", sampleSecretYAML, func() client.Object { return &corev1.Secret{} }},
	} {
		t.Run(tc.kind, func(t *testing.T) {

			rec, cl, ov := newOwnershipReconciler(t, tc.values, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "unrelated", Namespace: ownershipNS}})
			lists := 0
			rec.TargetMetadata = listCountingCache{src: cl, lists: &lists}
			ctx := context.Background()

			reconcileOwnership(t, rec, cl, ov)
			before := tc.obj()
			getTarget(t, cl, before)

			renameTarget(t, cl, ov, renamedTarget)
			_, updated := reconcileOwnership(t, rec, cl, ov)
			require.Equal(t, octovaultv1alpha1.OVPhaseSynced, updated.Status.Phase, updated.Status.Message)

			previous := tc.obj()
			getTarget(t, cl, previous)
			assert.NotContains(t, previous.GetAnnotations(), AnnoOVOwnerUID, "the previous target is released")
			assert.Equal(t, ownershipNS+"/"+ov.Name, previous.GetAnnotations()[AnnoOVRetainedBy])
			assert.Equal(t, string(ov.UID), previous.GetAnnotations()[AnnoOVRetainedFromUID])
			assert.Equal(t, before.GetUID(), previous.GetUID(), "the previous target is kept, not recreated")

			current := tc.obj()
			require.NoError(t, cl.Get(ctx, client.ObjectKey{Namespace: ownershipNS, Name: renamedTarget}, current))
			assert.Equal(t, string(ov.UID), current.GetAnnotations()[AnnoOVOwnerUID])

			// 놓아준 대상은 다음 poll 에서 다시 쓰지 않는다.
			rv := previous.GetResourceVersion()
			reconcileOwnership(t, rec, cl, ov)
			getTarget(t, cl, previous)
			assert.Equal(t, rv, previous.GetResourceVersion())
		})
	}
}

// 놓아준 이전 대상은 다른 OctoVault 가 adopt 로 이어받을 수 있다. 예전에는 owner-uid 가 살아 있는 이 OctoVault 를
// 가리켜 claimTarget 이 거부했다.
func TestOctoVault_TargetRename_PreviousTargetCanBeAdopted(t *testing.T) {

	rec, cl, ov := newOwnershipReconciler(t, sampleConfigMapYAML, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "unrelated", Namespace: ownershipNS}})
	ctx := context.Background()

	reconcileOwnership(t, rec, cl, ov)
	renameTarget(t, cl, ov, renamedTarget)
	reconcileOwnership(t, rec, cl, ov)

	var previous corev1.ConfigMap
	getTarget(t, cl, &previous)
	previous.Annotations[AnnoOVAdopt] = AdoptTrue
	require.NoError(t, cl.Update(ctx, &previous))

	other := ov.DeepCopy()
	other.ObjectMeta = metav1.ObjectMeta{Name: "ov-other", Namespace: ownershipNS, UID: types.UID("other-uid")}
	other.Spec.TargetName = ownershipTarget
	other.Status = octovaultv1alpha1.OctoVaultStatus{}
	require.NoError(t, cl.Create(ctx, other))

	_, adopted := reconcileOwnership(t, rec, cl, other)
	require.Equal(t, octovaultv1alpha1.OVPhaseSynced, adopted.Status.Phase, adopted.Status.Message)

	getTarget(t, cl, &previous)
	assert.Equal(t, "other-uid", previous.Annotations[AnnoOVOwnerUID])
}

// owner 라벨만 이 OctoVault 를 가리키고 다른 OctoVault 가 소유한 대상(adopt 로 가져간 대상, 라벨을 복사한 객체)은
// 건드리지 않는다.
func TestOctoVault_TargetRename_LeavesTargetsOwnedByOthers(t *testing.T) {

	foreign := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{
		Name: "taken-over", Namespace: ownershipNS,
		Labels:      map[string]string{LabelOVOwnerNS: ownershipNS, LabelOVOwnerName: "ov-ownership"},
		Annotations: map[string]string{AnnoOVOwnerUID: "someone-else"},
	}}
	rec, cl, ov := newOwnershipReconciler(t, sampleConfigMapYAML, foreign)

	_, updated := reconcileOwnership(t, rec, cl, ov)
	require.Equal(t, octovaultv1alpha1.OVPhaseSynced, updated.Status.Phase)

	var got corev1.ConfigMap
	require.NoError(t, cl.Get(context.Background(), client.ObjectKeyFromObject(foreign), &got))
	assert.Equal(t, "someone-else", got.Annotations[AnnoOVOwnerUID])
	assert.NotContains(t, got.Annotations, AnnoOVRetainedBy)
}

// 이전 대상을 놓아주지 못하면 그대로 넘어가지 않고 StaleTargetCleanupFailed 로 드러낸다. 다음 reconcile 이 다시 시도한다.
func TestOctoVault_TargetRename_ReleaseFailureIsReported(t *testing.T) {

	rec, cl, ov := newOwnershipReconciler(t, sampleConfigMapYAML, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "unrelated", Namespace: ownershipNS}})

	reconcileOwnership(t, rec, cl, ov)
	renameTarget(t, cl, ov, renamedTarget)

	failing := true
	rec.Client = interceptor.NewClient(cl.(client.WithWatch), interceptor.Funcs{
		Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
			if failing && obj.GetName() == ownershipTarget {

				return errors.New("apiserver unavailable")
			}

			return c.Patch(ctx, obj, patch, opts...)
		},
	})

	// 일시적인 실패이므로 백오프로 다시 시도한다(Reconcile 이 에러를 돌려준다). Ready=Unknown 으로 남긴다.
	_, err := rec.Reconcile(context.Background(), reconcile.Request{NamespacedName: client.ObjectKeyFromObject(ov)})
	requireTemporaryCleanupFailure(t, err)

	var failed octovaultv1alpha1.OctoVault
	require.NoError(t, cl.Get(context.Background(), client.ObjectKeyFromObject(ov), &failed))
	ready := meta.FindStatusCondition(failed.Status.Conditions, CondReady)
	require.NotNil(t, ready)
	assert.Equal(t, octovaultv1alpha1.ReasonStaleTargetCleanupFailed, ready.Reason)
	assert.Equal(t, metav1.ConditionUnknown, ready.Status)
	assert.Contains(t, ready.Message, "apiserver unavailable")

	failing = false
	_, recovered := reconcileOwnership(t, rec, cl, ov)
	assert.Equal(t, octovaultv1alpha1.OVPhaseSynced, recovered.Status.Phase)

	var previous corev1.ConfigMap
	getTarget(t, cl, &previous)
	assert.NotContains(t, previous.Annotations, AnnoOVOwnerUID)
}

// targetName 을 되돌리면(GitOps revert) 이 OctoVault 가 놓아준 이전 대상을 adopt 없이 다시 관리한다.
func TestOctoVault_TargetRename_RenamingBackReclaimsTarget(t *testing.T) {

	rec, cl, ov := newOwnershipReconciler(t, sampleConfigMapYAML, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "unrelated", Namespace: ownershipNS}})

	reconcileOwnership(t, rec, cl, ov)
	var original corev1.ConfigMap
	getTarget(t, cl, &original)

	renameTarget(t, cl, ov, renamedTarget)
	reconcileOwnership(t, rec, cl, ov)
	renameTarget(t, cl, ov, ownershipTarget)
	_, back := reconcileOwnership(t, rec, cl, ov)
	require.Equal(t, octovaultv1alpha1.OVPhaseSynced, back.Status.Phase, back.Status.Message)

	var reclaimed corev1.ConfigMap
	getTarget(t, cl, &reclaimed)
	assert.Equal(t, original.UID, reclaimed.UID)
	assert.Equal(t, string(ov.UID), reclaimed.Annotations[AnnoOVOwnerUID])
	assert.NotContains(t, reclaimed.Annotations, AnnoOVRetainedBy)
	assert.NotContains(t, reclaimed.Annotations, AnnoOVRetainedFromUID)

	var released corev1.ConfigMap
	require.NoError(t, cl.Get(context.Background(), client.ObjectKey{Namespace: ownershipNS, Name: renamedTarget}, &released))
	assert.Equal(t, string(ov.UID), released.Annotations[AnnoOVRetainedFromUID], "the other name is released in turn")
}

// retained-from-uid 는 UID 로만 맞춘다. 같은 이름으로 다시 만든 OctoVault(UID 가 다름)는 adopt 없이 가져갈 수 없다.
func TestOctoVault_ReleasedTarget_IsNotReclaimedByARecreatedOctoVault(t *testing.T) {

	released := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{
		Name: ownershipTarget, Namespace: ownershipNS,
		Labels:      map[string]string{LabelOVOwnerNS: ownershipNS, LabelOVOwnerName: "ov-ownership"},
		Annotations: map[string]string{AnnoOVRetainedBy: ownershipNS + "/ov-ownership", AnnoOVRetainedFromUID: "deleted-ov-uid"},
	}}
	rec, cl, ov := newOwnershipReconciler(t, sampleConfigMapYAML, released)

	_, updated := reconcileOwnership(t, rec, cl, ov)
	assert.Equal(t, "TargetNotOwned", meta.FindStatusCondition(updated.Status.Conditions, CondReady).Reason)
}
