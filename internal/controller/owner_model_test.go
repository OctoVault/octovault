package controller

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"

	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// 대상 소유는 ownerReference 가 아니라 owner-uid 어노테이션으로 표시한다(target_ownership.go).
// ownerReference 가 있으면 foreground 삭제에서 GC 가 대상을 지우므로, 새로 만드는 대상에는 절대 붙지 않아야 한다.

// targetObjUID status.targetUID 테스트에서 대상 객체의 UID.
const targetObjUID = "cm-uid"

func getTarget(t *testing.T, cl client.Client, obj client.Object) {
	t.Helper()

	require.NoError(t, cl.Get(context.Background(), client.ObjectKey{Name: ownershipTarget, Namespace: ownershipNS}, obj))
}

func TestOctoVault_NewTarget_HasOwnerUIDAndNoOwnerReference(t *testing.T) {

	fx := newFixture(t, withNamespace(ownershipNS), withValues(ownershipPath, sampleConfigMapYAML),
		withObjects(&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "unrelated", Namespace: ownershipNS}}))
	rec, cl, ov := fx.rec, fx.cl, fx.ov

	_, updated := reconcileOwnership(t, rec, cl, ov)
	require.Equal(t, octovaultv1alpha1.OVPhaseSynced, updated.Status.Phase)

	var cm corev1.ConfigMap
	getTarget(t, cl, &cm)
	assert.Empty(t, cm.OwnerReferences, "GC must have nothing to cascade from")
	assert.Equal(t, "ov-uid", cm.Annotations[AnnoOVOwnerUID])
	assert.Equal(t, ownershipNS, cm.Labels[LabelOVOwnerNS])
	assert.Equal(t, fixtureOVName, cm.Labels[LabelOVOwnerName])
}

// 이전 버전이 만든 대상(ownerReference 로 소유)은 계속 관리하고, ownerReference 를 떼고 owner-uid 로 옮긴다.
func TestOctoVault_LegacyOwnerReference_IsMigrated(t *testing.T) {

	ctrlTrue := true
	existing := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name: ownershipTarget, Namespace: ownershipNS,
			OwnerReferences: []metav1.OwnerReference{
				{APIVersion: octovaultv1alpha1.GroupVersion.String(), Kind: "OctoVault", Name: fixtureOVName,
					UID: types.UID("ov-uid"), Controller: &ctrlTrue},
				{APIVersion: "v1", Kind: "Unrelated", Name: "keep", UID: types.UID("unrelated-uid")},
			},
		},
	}
	fx := newFixture(t, withNamespace(ownershipNS), withValues(ownershipPath, sampleConfigMapYAML), withObjects(existing))
	rec, cl, ov := fx.rec, fx.cl, fx.ov

	_, updated := reconcileOwnership(t, rec, cl, ov)
	require.Equal(t, octovaultv1alpha1.OVPhaseSynced, updated.Status.Phase)

	var cm corev1.ConfigMap
	getTarget(t, cl, &cm)
	assert.Equal(t, "ov-uid", cm.Annotations[AnnoOVOwnerUID])
	require.Len(t, cm.OwnerReferences, 1, "only this OctoVault's ownerReference is removed")
	assert.Equal(t, types.UID("unrelated-uid"), cm.OwnerReferences[0].UID)
	assert.Equal(t, "bar", cm.Data["foo"])
}

// 다른 OctoVault 가 owner-uid 로 소유한 대상은 덮어쓰지 않는다.
func TestOctoVault_TargetOwnedByAnotherOctoVaultUID_IsRefused(t *testing.T) {

	existing := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name: ownershipTarget, Namespace: ownershipNS,
			Annotations: map[string]string{
				AnnoOVOwnerUID:  "other-uid",
				AnnoOVOwnerFull: ownershipNS + "/someone-else",
			},
		},
		Data: map[string]string{"keep": "me"},
	}
	fx := newFixture(t, withNamespace(ownershipNS), withValues(ownershipPath, sampleConfigMapYAML), withObjects(existing))
	rec, cl, ov := fx.rec, fx.cl, fx.ov

	_, updated := reconcileOwnership(t, rec, cl, ov)
	assert.Equal(t, "TargetNotOwned", updated.Status.Conditions[0].Reason)

	var cm corev1.ConfigMap
	getTarget(t, cl, &cm)
	assert.Equal(t, "other-uid", cm.Annotations[AnnoOVOwnerUID])
	assert.Equal(t, "me", cm.Data["keep"])
}

// 파이널라이저가 돌지 못하고 OctoVault 가 지워져 owner-uid 가 옛 UID 로 남은 대상은, 같은 <ns>/<name> 이라도
// 그것만으로는 이어받지 않는다. adopt 가 붙어야 이어받는다.
func TestOctoVault_StaleOwnerUID_IsAdoptedOnlyWithAdopt(t *testing.T) {

	stale := func(extra map[string]string) *corev1.Secret {
		ann := map[string]string{AnnoOVOwnerUID: "previous-uid", AnnoOVOwnerFull: ownershipNS + "/" + fixtureOVName}
		for k, v := range extra {
			ann[k] = v
		}

		return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: ownershipTarget, Namespace: ownershipNS, Annotations: ann}}
	}

	fx := newFixture(t, withNamespace(ownershipNS), withValues(ownershipPath, sampleSecretYAML), withObjects(stale(nil)))
	rec, cl, ov := fx.rec, fx.cl, fx.ov
	_, updated := reconcileOwnership(t, rec, cl, ov)
	assert.Equal(t, "TargetNotOwned", updated.Status.Conditions[0].Reason, "the name alone is not enough")

	fx = newFixture(t, withNamespace(ownershipNS), withValues(ownershipPath, sampleSecretYAML),
		withObjects(stale(map[string]string{AnnoOVAdopt: "true"})))
	rec, cl, ov = fx.rec, fx.cl, fx.ov
	_, updated = reconcileOwnership(t, rec, cl, ov)
	require.Equal(t, octovaultv1alpha1.OVPhaseSynced, updated.Status.Phase)

	var sec corev1.Secret
	getTarget(t, cl, &sec)
	assert.Equal(t, "ov-uid", sec.Annotations[AnnoOVOwnerUID])
	assert.NotContains(t, sec.Annotations, AnnoOVAdopt)
}

func TestMapTargetToOctoVault(t *testing.T) {

	longName := "ov-" + strings.Repeat("x", 80)
	short := &octovaultv1alpha1.OctoVault{ObjectMeta: metav1.ObjectMeta{Name: "short", Namespace: "ns", UID: "short-uid"}}
	long := &octovaultv1alpha1.OctoVault{ObjectMeta: metav1.ObjectMeta{Name: longName, Namespace: "ns", UID: "long-uid"}}
	rec := &OctoVaultReconciler{Client: newFakeClient(t, short, long)}
	ctx := context.Background()

	target := func(labels, annotations map[string]string) *metav1.PartialObjectMetadata {
		return &metav1.PartialObjectMetadata{ObjectMeta: metav1.ObjectMeta{Name: "t", Namespace: "ns", Labels: labels,
			Annotations: annotations}}
	}
	names := func(obj client.Object) []string {
		reqs := rec.mapTargetToOctoVault(ctx, obj)
		out := make([]string, 0, len(reqs))
		for _, r := range reqs {
			out = append(out, r.Name)
		}

		return out
	}

	assert.Equal(t, []string{"short"},
		names(target(map[string]string{LabelOVOwnerNS: "ns", LabelOVOwnerName: "short"},
			map[string]string{AnnoOVOwnerUID: "short-uid"})))
	assert.Equal(t, []string{longName},
		names(target(map[string]string{LabelOVOwnerNS: "ns", LabelOVOwnerName: labelSafe(longName)},
			map[string]string{AnnoOVOwnerUID: "long-uid"})),
		"a hashed owner-name label still maps to the long-named OctoVault")
	assert.Equal(t, []string{"short"},
		names(target(nil, map[string]string{AnnoOVOwnerFull: "ns/short", AnnoOVOwnerUID: "short-uid"})),
		"falls back to the owner annotation when labels are gone")
	assert.Empty(t, names(target(map[string]string{LabelOVOwnerNS: "ns", LabelOVOwnerName: "short"},
		map[string]string{AnnoOVOwnerUID: "someone-else"})),
		"a different owner UID does not map")
	assert.Empty(t, names(target(nil, nil)), "objects without owner traces are ignored")

	foreign := &metav1.PartialObjectMetadata{ObjectMeta: metav1.ObjectMeta{Name: "t", Namespace: "attacker",
		Labels: map[string]string{LabelOVOwnerNS: "ns", LabelOVOwnerName: "short"}}}
	assert.Empty(t, names(foreign), "owner labels pointing at another namespace are ignored")

	foreignAnno := &metav1.PartialObjectMetadata{ObjectMeta: metav1.ObjectMeta{Name: "t", Namespace: "attacker",
		Annotations: map[string]string{AnnoOVOwnerFull: "ns/short"}}}
	assert.Empty(t, names(foreignAnno), "an owner annotation pointing at another namespace is ignored")
}

// 이름 표시(owner 라벨, owner 어노테이션)는 소유가 아니다. 이름이 맞아도 그 OctoVault 의 대상(ownedBy)일 때만 깨운다.
// 이전 빌드나 이전 릴리스가 놓아준 대상은 owner-uid 없이 이름 표시만 남았다. 그 표시로 깨우면 같은 이름으로 다시 만든
// OctoVault 가 그 대상의 모든 변경에 reconcile 하고 GitHub 요청을 쓰지만, 그 대상을 가져가지도 않는다(claimTarget).
func TestMapTargetToOctoVault_WakesOnlyTheOwner(t *testing.T) {

	const targetUID = types.UID("target-uid")
	ov := &octovaultv1alpha1.OctoVault{ObjectMeta: metav1.ObjectMeta{Name: "ov", Namespace: "ns", UID: "ov-uid"},
		Status: octovaultv1alpha1.OctoVaultStatus{TargetUID: string(targetUID)}}
	rec := &OctoVaultReconciler{Client: newFakeClient(t, ov)}
	ctx := context.Background()
	ctrlTrue := true
	named := map[string]string{LabelOVOwnerNS: "ns", LabelOVOwnerName: "ov"}

	for _, tc := range []struct {
		name        string
		uid         types.UID
		annotations map[string]string
		owners      []metav1.OwnerReference
		want        []string
	}{
		{name: "owner-uid", uid: "other", annotations: map[string]string{AnnoOVOwnerUID: "ov-uid"}, want: []string{"ov"}},
		{name: "stripped owner-uid, the object it last wrote", uid: targetUID, want: []string{"ov"}},
		{name: "ownerReference of an earlier version", uid: "other", want: []string{"ov"},
			owners: []metav1.OwnerReference{{APIVersion: "octovault.it/v1alpha1", Kind: "OctoVault", Name: "ov",
				UID: "ov-uid", Controller: &ctrlTrue}}},
		{name: "released by a deleted OctoVault with the same name (pre-release build)", uid: "other",
			annotations: map[string]string{AnnoOVRetainedBy: "ns/ov", AnnoOVRetainedFromUID: "deleted-ov-uid"}},
		{name: "released by a deleted OctoVault with the same name (earlier release)", uid: "other",
			annotations: map[string]string{AnnoOVRetainedBy: "ns/ov"}},
		{name: "another object with the same name", uid: "other"},
	} {
		t.Run(tc.name, func(t *testing.T) {

			obj := &metav1.PartialObjectMetadata{ObjectMeta: metav1.ObjectMeta{Name: "t", Namespace: "ns", UID: tc.uid,
				Labels: named, Annotations: tc.annotations, OwnerReferences: tc.owners}}
			var got []string
			for _, r := range rec.mapTargetToOctoVault(ctx, obj) {
				got = append(got, r.Name)
			}
			assert.Equal(t, tc.want, got)
		})
	}
}

// adopt 가 붙은 대상의 변경은 그 대상을 가져갈 수 있는 OctoVault(같은 네임스페이스에서 spec.targetName 이 같은 것)에도
// 전한다. 지금 소유자만 깨우면 adopt 를 기다리는 OctoVault(TargetNotOwned)는 poll 주기까지 모른다. retained-from-uid
// 로는 깨우지 않는다. 놓아준 OctoVault 의 targetName 은 그때 이미 다른 이름이고, 되돌리면 spec 변경이 그 OctoVault 를
// 깨운다.
func TestMapTargetToOctoVault_AdoptWakesClaimants(t *testing.T) {

	ov := func(name, uid, target string) *octovaultv1alpha1.OctoVault {
		return &octovaultv1alpha1.OctoVault{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "ns", UID: types.UID(uid)},
			Spec: octovaultv1alpha1.OctoVaultSpec{TargetName: target}}
	}
	other := &octovaultv1alpha1.OctoVault{ObjectMeta: metav1.ObjectMeta{Name: "elsewhere", Namespace: "other-ns",
		UID: "elsewhere-uid"},
		Spec: octovaultv1alpha1.OctoVaultSpec{TargetName: "t"}}
	rec := &OctoVaultReconciler{Client: newFakeClient(t,
		ov("owner", "owner-uid", "t"), ov("waiting", "waiting-uid", "t"), ov("unrelated", "unrelated-uid", "u"), other)}
	ctx := context.Background()

	names := func(labels, annotations map[string]string) []string {
		obj := &metav1.PartialObjectMetadata{ObjectMeta: metav1.ObjectMeta{Name: "t", Namespace: "ns", Labels: labels,
			Annotations: annotations}}
		reqs := rec.mapTargetToOctoVault(ctx, obj)
		out := make([]string, 0, len(reqs))
		for _, r := range reqs {
			out = append(out, r.Name)
		}
		slices.Sort(out)

		return out
	}
	owned := map[string]string{LabelOVOwnerNS: "ns", LabelOVOwnerName: "owner"}

	assert.Equal(t, []string{"owner"}, names(owned, map[string]string{AnnoOVOwnerUID: "owner-uid"}),
		"without ownership inputs only the owner is woken")
	assert.Equal(t, []string{"owner", "waiting"},
		names(owned, map[string]string{AnnoOVOwnerUID: "owner-uid", AnnoOVAdopt: AdoptTrue}),
		"adopt concerns every OctoVault whose targetName matches")
	assert.Equal(t, []string{"owner", "waiting"}, names(nil, map[string]string{AnnoOVAdopt: AdoptTrue}),
		"a released target has no owner marks; adopt still reaches the OctoVaults that want it")
	assert.Empty(t, names(nil, map[string]string{AnnoOVRetainedFromUID: "waiting-uid"}),
		"take-back is started by the OctoVault's own spec change, not by the target")
	assert.Empty(t, names(nil, map[string]string{AnnoOVAdopt: "false"}))
}

func TestTargetChanged_OwnerUID(t *testing.T) {

	base := func() *metav1.PartialObjectMetadata {
		return &metav1.PartialObjectMetadata{
			ObjectMeta: metav1.ObjectMeta{Annotations: map[string]string{AnnoOVOwnerUID: "ov"}},
		}
	}

	removed := base()
	delete(removed.Annotations, AnnoOVOwnerUID)
	// 이벤트가 나야 reconcile 이 돈다. 그 reconcile 이 대상을 되찾는지는 status.targetUID 에 달렸다
	// (TestOctoVault_StrippedOwnerUID_IsRecoveredFromStatus).
	assert.True(t, targetChanged(base(), removed), "removing owner-uid by hand must trigger a reconcile")
}

// 업그레이드 시점에 동기화가 실패하는 OctoVault 의 대상이나, targetName 을 바꾸기 전 이름으로 남은 대상도
// 동기화보다 먼저 ownerReference 를 떼야 한다. 남아 있으면 foreground 삭제 때 GC 가 지운다.
func TestOctoVault_LegacyOwnerReferences_AreMigratedEvenWhenSyncFails(t *testing.T) {

	ctrlTrue := true
	legacy := func(name string) metav1.ObjectMeta {
		return metav1.ObjectMeta{
			Name: name, Namespace: ownershipNS,
			Labels: map[string]string{LabelOVOwnerNS: ownershipNS, LabelOVOwnerName: fixtureOVName},
			OwnerReferences: []metav1.OwnerReference{
				{APIVersion: octovaultv1alpha1.GroupVersion.String(), Kind: "OctoVault", Name: fixtureOVName,
					UID: types.UID("ov-uid"), Controller: &ctrlTrue},
			},
		}
	}

	oldName := &corev1.ConfigMap{ObjectMeta: legacy("previous-target-name")}
	fx := newFixture(t, withNamespace(ownershipNS), withValues(ownershipPath, invalidTypeYAML), withObjects(oldName))
	rec, cl, ov := fx.rec, fx.cl, fx.ov
	require.NoError(t, cl.Create(context.Background(), &corev1.Secret{ObjectMeta: legacy("legacy-secret")}))

	_, updated := reconcileOwnership(t, rec, cl, ov)
	require.Equal(t, octovaultv1alpha1.OVPhaseFailed, updated.Status.Phase, "the sync itself fails")

	for _, obj := range []client.Object{&corev1.ConfigMap{}, &corev1.Secret{}} {
		name := "previous-target-name"
		if _, isSecret := obj.(*corev1.Secret); isSecret {

			name = "legacy-secret"
		}

		require.NoError(t, cl.Get(context.Background(), client.ObjectKey{Name: name, Namespace: ownershipNS}, obj))
		assert.Empty(t, obj.GetOwnerReferences(), "%s: the legacy ownerReference must be removed", name)
		assert.Equal(t, "ov-uid", obj.GetAnnotations()[AnnoOVOwnerUID], "%s: owner-uid must be set", name)
	}
}

// ConfigMap 은 기본 캐시가 목록에서 이미 전체 객체를 돌려주므로, 옮길 대상을 다시 읽지 않는다(복사본 두 번).
func TestOctoVault_LegacyOwnerReferenceMigration_DoesNotRereadListedConfigMaps(t *testing.T) {

	ctrlTrue := true
	legacyCM := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{
		Name: "previous-target-name", Namespace: ownershipNS,
		Labels: map[string]string{LabelOVOwnerNS: ownershipNS, LabelOVOwnerName: fixtureOVName},
		OwnerReferences: []metav1.OwnerReference{
			{APIVersion: octovaultv1alpha1.GroupVersion.String(), Kind: "OctoVault", Name: fixtureOVName,
				UID: types.UID("ov-uid"), Controller: &ctrlTrue},
		},
	}}
	fx := newFixture(t, withNamespace(ownershipNS), withValues(ownershipPath, invalidTypeYAML), withObjects(legacyCM))
	rec, cl, ov := fx.rec, fx.cl, fx.ov

	gets := 0
	rec.Client = interceptor.NewClient(cl.(client.WithWatch), interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object,
			opts ...client.GetOption) error {
			if _, ok := obj.(*corev1.ConfigMap); ok && key.Name == legacyCM.Name {

				gets++
			}

			return c.Get(ctx, key, obj, opts...)
		},
	})

	reconcileOwnership(t, rec, cl, ov)

	var got corev1.ConfigMap
	require.NoError(t, cl.Get(context.Background(), client.ObjectKeyFromObject(legacyCM), &got))
	assert.Empty(t, got.OwnerReferences)
	assert.Zero(t, gets, "the listed ConfigMap is migrated as listed")
}

// listCountingCache 조회를 src 로 넘기고 목록 조회를 세는 대상 메타데이터 캐시.
type listCountingCache struct {
	cache.Cache
	src   client.Reader
	lists *int
}

func (c listCountingCache) Get(ctx context.Context, key client.ObjectKey, obj client.Object,
	opts ...client.GetOption) error {
	return c.src.Get(ctx, key, obj, opts...)
}

func (c listCountingCache) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {

	*c.lists++
	return c.src.List(ctx, list, opts...)
}

// 한 번 모두 옮긴 뒤에는 poll 마다 이관할 대상을 다시 찾지 않는다. 운영 구성처럼 대상 메타데이터 캐시를 두면
// poll 마다 하는 대상 목록 조회(이름을 바꾸기 전 대상 찾기)는 두 종류 모두 그 캐시에서만 하고 API 서버를 부르지 않는다.
func TestOctoVault_LegacyOwnerReferenceMigration_RunsOnce(t *testing.T) {

	fx := newFixture(t, withNamespace(ownershipNS), withValues(ownershipPath, sampleConfigMapYAML),
		withObjects(&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "unrelated", Namespace: ownershipNS}}))
	rec, cl, ov := fx.rec, fx.cl, fx.ov

	apiLists, cacheLists := 0, 0
	rec.Client = interceptor.NewClient(cl.(client.WithWatch), interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			switch list.(type) {
			case *corev1.SecretList, *corev1.ConfigMapList:
				apiLists++
			}

			return c.List(ctx, list, opts...)
		},
	})
	rec.TargetMetadata = listCountingCache{src: cl, lists: &cacheLists}

	const polls = 3
	for range polls {
		reconcileOwnership(t, rec, cl, ov)
	}

	assert.Zero(t, apiLists)
	assert.Equal(t, (1+polls)*len(targetKinds), cacheLists,
		"one migration scan, then one renamed-target check per poll, per kind")
}

// 다른 field manager 가 대상의 data 를 고쳐도 apply 는 conflict 없이 되돌린다(ForceOwnership). 예전에는 Get 과
// Update 사이에 대상이 바뀌면 conflict 가 나 재시도해야 했다.
func TestOctoVault_FieldOwnedByAnotherManager_IsTakenOverWithoutConflict(t *testing.T) {

	fx := newFixture(t, withNamespace(ownershipNS), withValues(ownershipPath, sampleConfigMapYAML),
		withObjects(&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "unrelated", Namespace: ownershipNS}}))
	rec, cl, ov := fx.rec, fx.cl, fx.ov

	_, synced := reconcileOwnership(t, rec, cl, ov)
	require.Equal(t, octovaultv1alpha1.OVPhaseSynced, synced.Status.Phase)

	ctx := context.Background()
	key := client.ObjectKey{Name: ov.Spec.TargetName, Namespace: ov.Namespace}
	var cm corev1.ConfigMap
	require.NoError(t, cl.Get(ctx, key, &cm))
	cm.Data["foo"] = "tampered"
	require.NoError(t, cl.Update(ctx, &cm, client.FieldOwner("kubectl-edit")))

	res, updated := reconcileOwnership(t, rec, cl, ov)
	assertRequeueAfter(t, DefaultPollInterval, res.RequeueAfter)
	assert.Equal(t, octovaultv1alpha1.OVPhaseSynced, updated.Status.Phase)

	require.NoError(t, cl.Get(ctx, key, &cm))
	assert.Equal(t, "bar", cm.Data["foo"])
}

// owner-uid 가 살아 있는 다른 OctoVault 를 가리키면, adopt 가 있어도 가져오지 않는다.
// 같은 targetName 을 쓰는 두 OctoVault 사이에서 소유권이 번갈아 바뀌는 것을 막는다.
func TestOctoVault_AdoptDoesNotStealFromALiveOctoVault(t *testing.T) {

	ctx := context.Background()
	existing := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name: ownershipTarget, Namespace: ownershipNS,
			Annotations: map[string]string{AnnoOVOwnerUID: "uid-of-a", AnnoOVAdopt: "true"},
		},
		Data: map[string]string{"owned": "by-a"},
	}
	fx := newFixture(t, withNamespace(ownershipNS), withValues(ownershipPath, sampleConfigMapYAML), withObjects(existing))
	rec, cl, ov := fx.rec, fx.cl, fx.ov

	a := &octovaultv1alpha1.OctoVault{
		ObjectMeta: metav1.ObjectMeta{Name: "ov-a", Namespace: ownershipNS, UID: types.UID("uid-of-a")},
		Spec: octovaultv1alpha1.OctoVaultSpec{
			OctoRepositoryRef: octovaultv1alpha1.LocalObjectRef{Name: fixtureRepoName},
			Repository:        "test-org/test-repo",
			Path:              ownershipPath,
			TargetName:        ownershipTarget,
		},
	}
	require.NoError(t, cl.Create(ctx, a))

	_, updated := reconcileOwnership(t, rec, cl, ov)
	assert.Equal(t, "TargetNotOwned", updated.Status.Conditions[0].Reason)

	var cm corev1.ConfigMap
	getTarget(t, cl, &cm)
	assert.Equal(t, "uid-of-a", cm.Annotations[AnnoOVOwnerUID], "A keeps the target")
	assert.Equal(t, "by-a", cm.Data["owned"])

	// A 가 지워지고 나면 adopt 로 이어받을 수 있다.
	require.NoError(t, cl.Delete(ctx, a))
	_, updated = reconcileOwnership(t, rec, cl, ov)
	assert.Equal(t, octovaultv1alpha1.OVPhaseSynced, updated.Status.Phase)
	getTarget(t, cl, &cm)
	assert.Equal(t, "ov-uid", cm.Annotations[AnnoOVOwnerUID])
}

// owner-uid 가 지워진 대상(옛 manifest 를 다시 apply 하는 등)도, 이 OctoVault 가 마지막으로 쓴 그 객체면
// status.targetUID 로 되찾고 owner-uid 를 다시 써 넣는다. 다른 객체는 여전히 거부한다.
func TestOctoVault_StrippedOwnerUID_IsRecoveredFromStatus(t *testing.T) {

	stripped := func(uid string) *corev1.ConfigMap {
		return &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Name: ownershipTarget, Namespace: ownershipNS, UID: types.UID(uid),
				Labels:      map[string]string{LabelOVOwnerNS: ownershipNS, LabelOVOwnerName: fixtureOVName},
				Annotations: map[string]string{AnnoOVOwnerFull: ownershipNS + "/" + fixtureOVName},
			},
		}
	}

	for _, tc := range []struct {
		name   string
		objUID string
		synced bool
	}{
		{name: "same object", objUID: targetObjUID, synced: true},
		{name: "another object with the same name", objUID: "replacement-uid", synced: false},
	} {
		t.Run(tc.name, func(t *testing.T) {

			fx := newFixture(t, withNamespace(ownershipNS), withValues(ownershipPath, sampleConfigMapYAML),
				withObjects(stripped(tc.objUID)))
			rec, cl, ov := fx.rec, fx.cl, fx.ov
			ov.Status.TargetUID = targetObjUID
			require.NoError(t, cl.Status().Update(context.Background(), ov))

			_, updated := reconcileOwnership(t, rec, cl, ov)

			var cm corev1.ConfigMap
			getTarget(t, cl, &cm)
			if !tc.synced {

				assert.Equal(t, "TargetNotOwned", updated.Status.Conditions[0].Reason)
				assert.NotContains(t, cm.Annotations, AnnoOVOwnerUID)
				return
			}

			require.Equal(t, octovaultv1alpha1.OVPhaseSynced, updated.Status.Phase)
			assert.Equal(t, "ov-uid", cm.Annotations[AnnoOVOwnerUID], "owner-uid must be written back")
			assert.Equal(t, "bar", cm.Data["foo"])
			assert.Equal(t, targetObjUID, updated.Status.TargetUID)
		})
	}
}

// 동기화하면 쓴 대상의 UID 가 status.targetUID 에 남는다.
func TestOctoVault_Sync_RecordsTargetUID(t *testing.T) {

	existing := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{
		Name: ownershipTarget, Namespace: ownershipNS, UID: types.UID(targetObjUID),
		Annotations: map[string]string{AnnoOVOwnerUID: "ov-uid"},
	}}
	fx := newFixture(t, withNamespace(ownershipNS), withValues(ownershipPath, sampleConfigMapYAML), withObjects(existing))
	rec, cl, ov := fx.rec, fx.cl, fx.ov

	_, updated := reconcileOwnership(t, rec, cl, ov)
	require.Equal(t, octovaultv1alpha1.OVPhaseSynced, updated.Status.Phase)
	assert.Equal(t, targetObjUID, updated.Status.TargetUID)
}

// 다른 OctoVault 가 adopt 로 가져간 대상은, 그 뒤 owner-uid 가 지워져도 이전 소유자가 status.targetUID 만으로
// 되가져가지 않는다(가져간 쪽이 owner 라벨을 자기 것으로 다시 썼다). TargetNotOwned 를 기록하면서
// status.targetUID 도 비운다.
func TestOctoVault_TargetAdoptedAway_IsNotReclaimedThroughTargetUID(t *testing.T) {

	adoptedAway := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name: ownershipTarget, Namespace: ownershipNS, UID: types.UID(targetObjUID),
			Labels:      map[string]string{LabelOVOwnerNS: ownershipNS, LabelOVOwnerName: "ov-b"},
			Annotations: map[string]string{AnnoOVOwnerFull: ownershipNS + "/ov-b"},
		},
		Data: map[string]string{"keep": "me"},
	}
	fx := newFixture(t, withNamespace(ownershipNS), withValues(ownershipPath, sampleConfigMapYAML),
		withObjects(adoptedAway))
	rec, cl, ov := fx.rec, fx.cl, fx.ov
	ov.Status.TargetUID = targetObjUID
	require.NoError(t, cl.Status().Update(context.Background(), ov))

	_, updated := reconcileOwnership(t, rec, cl, ov)
	assert.Equal(t, "TargetNotOwned", updated.Status.Conditions[0].Reason)
	assert.Empty(t, updated.Status.TargetUID, "a target this OctoVault no longer owns must not stay recorded")

	var cm corev1.ConfigMap
	getTarget(t, cl, &cm)
	assert.Equal(t, "me", cm.Data["keep"])
}

// OctoVault 를 지울 때, owner-uid 가 이미 지워졌어도 status.targetUID 로 확인되는 대상에는 retained-from 을
// 남긴다. 남기지 않으면 roll-forward 안내의 필터가 그 대상을 걸러내지 못한다.
func TestReleaseTarget_UsesOwnedBy(t *testing.T) {

	ov := &octovaultv1alpha1.OctoVault{ObjectMeta: metav1.ObjectMeta{Name: "ov", Namespace: "ns", UID: "ov-uid"}}
	ov.Status.TargetUID = targetObjUID
	labels := func(name string) map[string]string {
		return map[string]string{LabelOVOwnerNS: "ns", LabelOVOwnerName: name}
	}

	stripped := &metav1.ObjectMeta{UID: targetObjUID, Labels: labels("ov")}
	require.True(t, releaseTarget(stripped, ov))
	assert.Equal(t, "ns/ov", stripped.Annotations[AnnoOVRetainedBy])
	assert.False(t, releaseTarget(stripped, ov), "releasing twice changes nothing")

	owned := &metav1.ObjectMeta{UID: "other", Annotations: map[string]string{AnnoOVOwnerUID: "ov-uid"}}
	require.True(t, releaseTarget(owned, ov))
	assert.NotContains(t, owned.Annotations, AnnoOVOwnerUID)
	assert.Equal(t, "ns/ov", owned.Annotations[AnnoOVRetainedBy])

	// 이전 빌드가 놓아준 대상(owner-uid 없음, retained-from-uid 는 이 OctoVault)은 남은 표시만 지운다. OctoVault 를
	// 지울 때(orphanTargets)도 그 표시가 지워진 OctoVault 를 가리키며 남지 않는다.
	releasedEarlier := &metav1.ObjectMeta{UID: "other", Labels: labels("ov"),
		Annotations: map[string]string{AnnoOVOwnerFull: "ns/ov", AnnoOVRetainedBy: "ns/ov", AnnoOVRetainedFromUID: "ov-uid"}}
	require.True(t, releaseTarget(releasedEarlier, ov))
	assert.Empty(t, releasedEarlier.Labels)
	assert.Equal(t, map[string]string{AnnoOVRetainedBy: "ns/ov", AnnoOVRetainedFromUID: "ov-uid"},
		releasedEarlier.Annotations)

	for name, obj := range map[string]*metav1.ObjectMeta{
		"another OctoVault's owner-uid": {UID: targetObjUID, Labels: labels("ov"),
			Annotations: map[string]string{AnnoOVOwnerUID: "b-uid"}},
		"labels point at another OctoVault": {UID: targetObjUID, Labels: labels("ov-b")},
		"a different object":                {UID: "other", Labels: labels("ov")},
		"released by another OctoVault": {UID: "other", Labels: labels("ov"),
			Annotations: map[string]string{AnnoOVRetainedFromUID: "b-uid"}},
	} {
		assert.False(t, releaseTarget(obj, ov), name)
		assert.NotContains(t, obj.Annotations, AnnoOVRetainedBy, name)
	}
}
