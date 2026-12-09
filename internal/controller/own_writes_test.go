package controller

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
)

// 대상을 만들거나(Create) 고친(Apply) 쓰기는 응답의 resourceVersion 을 남긴다. 그래야 대상 watch 가 그 쓰기로 생긴
// 이벤트를 거른다(TestTargetEventFilter_IgnoresTheControllersOwnWrite).
func TestOctoVault_RecordsItsOwnTargetWrites(t *testing.T) {

	ctx := context.Background()
	fx := newFixture(t)
	key := client.ObjectKeyFromObject(fx.ov)
	target := types.NamespacedName{Namespace: fixtureNS, Name: fixtureTarget}

	_, err := fx.rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
	require.NoError(t, err)
	var created corev1.ConfigMap
	require.NoError(t, fx.cl.Get(ctx, target, &created))
	require.True(t, fx.rec.ownWrites.ours(&created), "the create")

	fx.rec.Git = &staticFetcher{files: map[string][]byte{fixturePath: []byte(
		"metadata:\n  type: ConfigMap\nspec:\n  data:\n    - key: k\n      value: changed\n")}, rev: "rev2"}
	_, err = fx.rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
	require.NoError(t, err)
	var applied corev1.ConfigMap
	require.NoError(t, fx.cl.Get(ctx, target, &applied))
	require.NotEqual(t, created.ResourceVersion, applied.ResourceVersion, "the values changed, so the target was written")
	require.True(t, fx.rec.ownWrites.ours(&applied), "the apply")
}

// 놓아주는 쓰기는 컨트롤러 자신의 쓰기로 남기지 않는다. 그 이벤트는 대상을 넘겨받으려고 기다리는 다른 OctoVault 를
// 깨워야 한다(mapTargetToOctoVault, mayClaim). 거르면 넘겨받기가 그 OctoVault 의 다음 poll 까지 늦어진다.
func TestOctoVault_DoesNotRecordReleasingWrites(t *testing.T) {

	ctx := context.Background()
	fx := newFixture(t)
	key := client.ObjectKeyFromObject(fx.ov)
	target := types.NamespacedName{Namespace: fixtureNS, Name: fixtureTarget}

	_, err := fx.rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
	require.NoError(t, err)
	var ov octovaultv1alpha1.OctoVault
	require.NoError(t, fx.cl.Get(ctx, key, &ov))

	require.NoError(t, fx.rec.orphanTargets(ctx, &ov))
	var released corev1.ConfigMap
	require.NoError(t, fx.cl.Get(ctx, target, &released))
	require.False(t, ownedBy(&released, &ov), "the target was released")
	require.False(t, fx.rec.ownWrites.ours(&released), "the release must reach the OctoVaults that may claim it")
}
