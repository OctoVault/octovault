package main

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
	"github.com/octovault/octovault/internal/controller"
)

// 기본 캐시(OctoVault, OctoRepository, 자격증명 Secret)는 managedFields 를 담지 않는다. 컨트롤러가 읽지 않는 필드라
// 객체마다 메모리만 차지한다. 대상 메타데이터 캐시는 손으로 바꾼 값을 managedFields 로 알아채므로(foreignValueWrites)
// 그대로 담아야 한다.
func TestDefaultCacheDropsManagedFields(t *testing.T) {

	direct := envtestClient(t)
	ns := testNamespace(t, direct)
	mgr := testManager(t, ns)

	targetMetadata, err := newTargetMetadataCache(mgr)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = mgr.Start(ctx) }()
	require.True(t, mgr.GetCache().WaitForCacheSync(ctx))

	cred := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{
		Name: "cred", Namespace: ns,
		Labels: map[string]string{controller.LabelRepo: controller.LabelRepoTrue},
	}}
	orepo := &octovaultv1alpha1.OctoRepository{
		ObjectMeta: metav1.ObjectMeta{Name: ns},
		Spec: octovaultv1alpha1.OctoRepositorySpec{
			Organization:   "github.com/" + ns,
			CredentialsRef: octovaultv1alpha1.NamespacedObjectRef{Name: "cred", Namespace: ns},
		},
	}
	ov := &octovaultv1alpha1.OctoVault{
		ObjectMeta: metav1.ObjectMeta{Name: "ov", Namespace: ns},
		Spec: octovaultv1alpha1.OctoVaultSpec{
			OctoRepositoryRef: octovaultv1alpha1.LocalObjectRef{Name: orepo.Name},
			Repository:        "repo",
			Path:              "values.yaml",
			TargetName:        "out",
		},
	}
	target := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{
		Name: "out", Namespace: ns,
		Labels: map[string]string{controller.LabelManagedBy: controller.ManagedByValue},
	}}
	for _, obj := range []client.Object{cred, orepo, ov, target} {

		require.NoError(t, direct.Create(ctx, obj))
		require.NotEmpty(t, obj.GetManagedFields(), "the API server records managedFields for %T", obj)
	}

	for _, tc := range []struct {
		key client.ObjectKey
		obj client.Object
	}{
		{client.ObjectKeyFromObject(cred), &corev1.Secret{}},
		{client.ObjectKeyFromObject(orepo), &octovaultv1alpha1.OctoRepository{}},
		{client.ObjectKeyFromObject(ov), &octovaultv1alpha1.OctoVault{}},
	} {

		require.Eventually(t, func() bool {
			return mgr.GetCache().Get(ctx, tc.key, tc.obj) == nil
		}, 10*time.Second, 50*time.Millisecond, "%T", tc.obj)
		require.Empty(t, tc.obj.GetManagedFields(), "the default cache must not keep managedFields of %T", tc.obj)
	}

	meta := &metav1.PartialObjectMetadata{}
	meta.SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind("ConfigMap"))
	require.Eventually(t, func() bool {
		return targetMetadata.Get(ctx, client.ObjectKeyFromObject(target), meta) == nil
	}, 10*time.Second, 50*time.Millisecond)
	require.NotEmpty(t, meta.GetManagedFields(), "the target metadata cache must keep managedFields")
}
