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

			fx := newFixture(t, withNamespace(ownershipNS), withValues(ownershipPath, tc.values),
				withObjects(&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "unrelated", Namespace: ownershipNS}}))
			rec, cl, ov := fx.rec, fx.cl, fx.ov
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

	fx := newFixture(t, withNamespace(ownershipNS), withValues(ownershipPath, sampleConfigMapYAML),
		withObjects(&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "unrelated", Namespace: ownershipNS}}))
	rec, cl, ov := fx.rec, fx.cl, fx.ov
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
		Labels:      map[string]string{LabelOVOwnerNS: ownershipNS, LabelOVOwnerName: fixtureOVName},
		Annotations: map[string]string{AnnoOVOwnerUID: "someone-else"},
	}}
	fx := newFixture(t, withNamespace(ownershipNS), withValues(ownershipPath, sampleConfigMapYAML), withObjects(foreign))
	rec, cl, ov := fx.rec, fx.cl, fx.ov

	_, updated := reconcileOwnership(t, rec, cl, ov)
	require.Equal(t, octovaultv1alpha1.OVPhaseSynced, updated.Status.Phase)

	var got corev1.ConfigMap
	require.NoError(t, cl.Get(context.Background(), client.ObjectKeyFromObject(foreign), &got))
	assert.Equal(t, "someone-else", got.Annotations[AnnoOVOwnerUID])
	assert.NotContains(t, got.Annotations, AnnoOVRetainedBy)
}

// 이전 대상을 놓아주지 못하면 그대로 넘어가지 않고 StaleTargetCleanupFailed 로 드러낸다. 다음 reconcile 이 다시 시도한다.
func TestOctoVault_TargetRename_ReleaseFailureIsReported(t *testing.T) {

	fx := newFixture(t, withNamespace(ownershipNS), withValues(ownershipPath, sampleConfigMapYAML),
		withObjects(&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "unrelated", Namespace: ownershipNS}}))
	rec, cl, ov := fx.rec, fx.cl, fx.ov

	reconcileOwnership(t, rec, cl, ov)
	renameTarget(t, cl, ov, renamedTarget)

	failing := true
	rec.Client = interceptor.NewClient(cl.(client.WithWatch), interceptor.Funcs{
		Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch,
			opts ...client.PatchOption) error {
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

// 놓아준 대상에서는 어느 OctoVault 의 것인지 가리키는 표시(owner-ns/owner-name 라벨, owner 어노테이션)도 지운다.
// 남기면 놓아준 대상의 변경(손으로 고친 값, 삭제)이 이전 OctoVault 의 reconcile 을 계속 일으키고(GitHub 요청),
// 이름을 바꾸기 전 대상을 찾는 목록(releaseRenamedTargets)에도 계속 잡힌다. managed-by 라벨은 남긴다. 대상
// 메타데이터 캐시가 이 라벨로 범위를 좁히므로, 지우면 되가져오기와 adopt 가 그 대상을 보지 못한다.
func TestOctoVault_ReleasedTarget_DropsOwnerRoutingMarks(t *testing.T) {

	fx := newFixture(t, withNamespace(ownershipNS), withValues(ownershipPath, sampleConfigMapYAML),
		withObjects(&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "unrelated", Namespace: ownershipNS}}))
	rec, cl, ov := fx.rec, fx.cl, fx.ov
	ctx := context.Background()

	reconcileOwnership(t, rec, cl, ov)
	renameTarget(t, cl, ov, renamedTarget)
	reconcileOwnership(t, rec, cl, ov)

	var previous corev1.ConfigMap
	getTarget(t, cl, &previous)
	assert.NotContains(t, previous.Labels, LabelOVOwnerNS)
	assert.NotContains(t, previous.Labels, LabelOVOwnerName)
	assert.NotContains(t, previous.Labels, labelLegacyOwner)
	assert.NotContains(t, previous.Annotations, AnnoOVOwnerFull)
	assert.Equal(t, ManagedByValue, previous.Labels[LabelManagedBy],
		"the target metadata cache must still see the released target")
	assert.Equal(t, string(ov.UID), previous.Annotations[AnnoOVRetainedFromUID])

	assert.Empty(t, rec.mapTargetToOctoVault(ctx, &previous),
		"events on a released target must not wake the OctoVault that released it")

	owned := client.MatchingLabels{LabelOVOwnerNS: ov.Namespace, LabelOVOwnerName: labelSafe(ov.Name)}
	var listed corev1.ConfigMapList
	require.NoError(t, cl.List(ctx, &listed, client.InNamespace(ownershipNS), owned))
	require.Len(t, listed.Items, 1, "only the current target is listed as this OctoVault's")
	assert.Equal(t, renamedTarget, listed.Items[0].Name)

	// 되돌리면 표시를 다시 써 넣는다.
	renameTarget(t, cl, ov, ownershipTarget)
	_, back := reconcileOwnership(t, rec, cl, ov)
	require.Equal(t, octovaultv1alpha1.OVPhaseSynced, back.Status.Phase, back.Status.Message)

	var reclaimed corev1.ConfigMap
	getTarget(t, cl, &reclaimed)
	assert.Equal(t, ownershipNS, reclaimed.Labels[LabelOVOwnerNS])
	assert.Equal(t, labelSafe(ov.Name), reclaimed.Labels[LabelOVOwnerName])
	assert.Equal(t, labelSafe(ov.Name), reclaimed.Labels[labelLegacyOwner])
	assert.Equal(t, ownershipNS+"/"+labelSafe(ov.Name), reclaimed.Annotations[AnnoOVOwnerFull])
}

// 이전 빌드는 대상을 놓아줄 때 owner-uid 만 지우고 어느 OctoVault 의 것인지 가리키는 표시(owner-ns/owner-name
// 라벨, reconcile.octovault.it/owner 라벨, owner 어노테이션)를 남겼다. 그 대상은 이 OctoVault 의 것이 아니므로
// releaseRenamedTargets(ownedBy)가 다시 고르지 않는다. 업그레이드 뒤 첫 reconcile 에서 한 번 그 표시만 지운다.
// managed-by 와 놓아준 기록(retained-from, retained-from-uid)은 남긴다.
func TestOctoVault_TargetReleasedByEarlierBuild_DropsOwnerRoutingMarks(t *testing.T) {

	releasedEarlier := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{
		Name: "released-earlier", Namespace: ownershipNS,
		Labels: map[string]string{
			LabelManagedBy: ManagedByValue, labelLegacyManagedBy: ManagedByValue,
			LabelOVOwnerNS: ownershipNS, LabelOVOwnerName: fixtureOVName, labelLegacyOwner: fixtureOVName,
		},
		Annotations: map[string]string{
			AnnoOVOwnerFull:       ownershipNS + "/" + fixtureOVName,
			AnnoOVRetainedBy:      ownershipNS + "/" + fixtureOVName,
			AnnoOVRetainedFromUID: "ov-uid",
		},
	}}
	fx := newFixture(t, withNamespace(ownershipNS), withValues(ownershipPath, sampleConfigMapYAML),
		withObjects(releasedEarlier))
	rec, cl, ov := fx.rec, fx.cl, fx.ov
	lists := 0
	rec.TargetMetadata = listCountingCache{src: cl, lists: &lists}
	ctx := context.Background()

	_, updated := reconcileOwnership(t, rec, cl, ov)
	require.Equal(t, octovaultv1alpha1.OVPhaseSynced, updated.Status.Phase, updated.Status.Message)

	var released corev1.ConfigMap
	require.NoError(t, cl.Get(ctx, client.ObjectKeyFromObject(releasedEarlier), &released))
	for _, k := range []string{LabelOVOwnerNS, LabelOVOwnerName, labelLegacyOwner} {
		assert.NotContains(t, released.Labels, k)
	}
	assert.NotContains(t, released.Annotations, AnnoOVOwnerFull)
	assert.Equal(t, ManagedByValue, released.Labels[LabelManagedBy])
	assert.Equal(t, ManagedByValue, released.Labels[labelLegacyManagedBy])
	assert.Equal(t, ownershipNS+"/"+fixtureOVName, released.Annotations[AnnoOVRetainedBy])
	assert.Equal(t, "ov-uid", released.Annotations[AnnoOVRetainedFromUID], "the OctoVault can still take it back")
	assert.NotContains(t, released.Annotations, AnnoOVOwnerUID, "the target stays released")
	assert.Empty(t, rec.mapTargetToOctoVault(ctx, &released), "events on the released target must not wake the OctoVault")
}

// 이전 빌드와 이전 릴리스는 OctoVault 를 지울 때도 어느 OctoVault 의 것인지 가리키는 표시를 남겼다. 놓아준
// OctoVault 가 없으니 그것이 정리할 수 없다. 같은 이름으로 다시 만든 OctoVault(Helm/Argo 재설치)가 첫 reconcile 에서
// 그 표시만 지운다. 남기면 그 대상의 변경이 새 OctoVault 를 깨우고, owner 라벨로 고르면 새 OctoVault 의 대상처럼 보인다.
// 소유는 바꾸지 않는다. 놓아준 기록은 원래 OctoVault 의 것으로 남고, 다시 관리하려면 adopt 가 필요하다.
func TestOctoVault_TargetLeftByDeletedOctoVault_DropsOwnerRoutingMarks(t *testing.T) {

	routing := func() map[string]string {
		return map[string]string{
			LabelManagedBy: ManagedByValue, labelLegacyManagedBy: ManagedByValue,
			LabelOVOwnerNS: ownershipNS, LabelOVOwnerName: fixtureOVName, labelLegacyOwner: fixtureOVName,
		}
	}
	retainedBy := ownershipNS + "/" + fixtureOVName
	for _, tc := range []struct {
		name   string
		target string
		// retained 놓아준 기록. 남은 표시와 함께 대상에 있고, 실행 뒤에도 그대로여야 한다.
		retained map[string]string
		// dropped 표시를 지워야 하는지. 아니면 그대로 남아야 한다.
		dropped bool
	}{
		{name: "pre-release build, previous targetName", target: "left-behind", dropped: true,
			retained: map[string]string{AnnoOVRetainedBy: retainedBy, AnnoOVRetainedFromUID: "deleted-ov-uid"}},
		{name: "pre-release build, current targetName", target: ownershipTarget, dropped: true,
			retained: map[string]string{AnnoOVRetainedBy: retainedBy, AnnoOVRetainedFromUID: "deleted-ov-uid"}},
		{name: "earlier release, retained-from only", target: ownershipTarget, dropped: true,
			retained: map[string]string{AnnoOVRetainedBy: retainedBy}},
		{name: "no release record (rollback), left for adopt", target: ownershipTarget,
			retained: map[string]string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {

			ann := map[string]string{AnnoOVOwnerFull: retainedBy}
			for k, v := range tc.retained {
				ann[k] = v
			}
			left := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: tc.target, Namespace: ownershipNS,
				Labels: routing(), Annotations: ann}}
			fx := newFixture(t, withNamespace(ownershipNS), withValues(ownershipPath, sampleConfigMapYAML),
				withObjects(left))
			rec, cl, ov := fx.rec, fx.cl, fx.ov
			lists := 0
			rec.TargetMetadata = listCountingCache{src: cl, lists: &lists}
			ctx := context.Background()

			_, updated := reconcileOwnership(t, rec, cl, ov)
			if tc.target == ownershipTarget {

				assert.Equal(t, "TargetNotOwned", meta.FindStatusCondition(updated.Status.Conditions, CondReady).Reason,
					"the marks alone never hand the target over")
			}

			var got corev1.ConfigMap
			require.NoError(t, cl.Get(ctx, client.ObjectKeyFromObject(left), &got))
			assert.NotContains(t, got.Annotations, AnnoOVOwnerUID, "ownership does not change")
			assert.Equal(t, ManagedByValue, got.Labels[LabelManagedBy], "the target metadata cache must still see it")
			for k, v := range tc.retained {
				assert.Equal(t, v, got.Annotations[k], "the release record stays the deleted OctoVault's")
			}
			assert.Empty(t, rec.mapTargetToOctoVault(ctx, &got), "events on the target must not wake the OctoVault")
			if !tc.dropped {

				assert.Equal(t, routing(), got.Labels, "a target without a release record keeps its marks")
				assert.Equal(t, ann, got.Annotations)
				return
			}

			for _, k := range []string{LabelOVOwnerNS, LabelOVOwnerName, labelLegacyOwner} {
				assert.NotContains(t, got.Labels, k)
			}
			assert.NotContains(t, got.Annotations, AnnoOVOwnerFull)
		})
	}
}

// targetName 을 되돌리면(GitOps revert) 이 OctoVault 가 놓아준 이전 대상을 adopt 없이 다시 관리한다.
func TestOctoVault_TargetRename_RenamingBackReclaimsTarget(t *testing.T) {

	fx := newFixture(t, withNamespace(ownershipNS), withValues(ownershipPath, sampleConfigMapYAML),
		withObjects(&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "unrelated", Namespace: ownershipNS}}))
	rec, cl, ov := fx.rec, fx.cl, fx.ov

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
	require.NoError(t,
		cl.Get(context.Background(), client.ObjectKey{Namespace: ownershipNS, Name: renamedTarget}, &released))
	assert.Equal(t, string(ov.UID), released.Annotations[AnnoOVRetainedFromUID], "the other name is released in turn")
}

// retained-from-uid 는 UID 로만 맞춘다. 같은 이름으로 다시 만든 OctoVault(UID 가 다름)는 adopt 없이 가져갈 수 없다.
func TestOctoVault_ReleasedTarget_IsNotReclaimedByARecreatedOctoVault(t *testing.T) {

	released := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{
		Name: ownershipTarget, Namespace: ownershipNS,
		Labels: map[string]string{LabelOVOwnerNS: ownershipNS, LabelOVOwnerName: fixtureOVName},
		Annotations: map[string]string{AnnoOVRetainedBy: ownershipNS + "/" + fixtureOVName,
			AnnoOVRetainedFromUID: "deleted-ov-uid"},
	}}
	fx := newFixture(t, withNamespace(ownershipNS), withValues(ownershipPath, sampleConfigMapYAML), withObjects(released))
	rec, cl, ov := fx.rec, fx.cl, fx.ov

	_, updated := reconcileOwnership(t, rec, cl, ov)
	assert.Equal(t, "TargetNotOwned", meta.FindStatusCondition(updated.Status.Conditions, CondReady).Reason)
}
