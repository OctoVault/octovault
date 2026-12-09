package main

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/config"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
	"github.com/octovault/octovault/internal/controller"
	ghclient "github.com/octovault/octovault/internal/github"
)

// countingFetcher valuesFetcher 에 Fetch 횟수를 더한 것.
type countingFetcher struct {
	valuesFetcher
	calls atomic.Int64
}

func (f *countingFetcher) Fetch(ctx context.Context, ref ghclient.ContentRef, token string) ([]byte, string, error) {

	f.calls.Add(1)

	return f.valuesFetcher.Fetch(ctx, ref, token)
}

// 대상 watch 는 컨트롤러 자신의 쓰기로 생긴 이벤트를 거른다(controller 의 ownWrites). 거르는 것은 컨트롤러가 쓴 바로
// 그 resourceVersion 뿐이어야 한다. 실제 API 서버와 watch 로, 거른 뒤에도 값 변경이 적용되고 다른 주체가 고친 대상은
// 바로 되돌리는지 본다. 거르는 효과(다시 깨어나지 않음)는 이벤트가 응답보다 먼저 올 수 있어 시간에 기대야 하므로
// internal/controller 의 단위 테스트가 본다.
func TestOwnWriteFilterKeepsForeignTargetChanges(t *testing.T) {

	admin := envtestClient(t)
	ns := testNamespace(t, admin)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	opts := managerOptions(metricsserver.Options{BindAddress: "0"}, "0", false)
	opts.Cache.DefaultNamespaces = map[string]cache.Config{ns: {}}
	opts.Controller = config.Controller{SkipNameValidation: ptr.To(true)}
	mgr, err := ctrl.NewManager(envtestConfig(t), opts)
	require.NoError(t, err)
	targetMetadata, err := newTargetMetadataCache(mgr)
	require.NoError(t, err)

	git := &countingFetcher{}
	git.set("metadata:\n  type: ConfigMap\nspec:\n  data:\n    - key: k\n      value: v1\n")
	require.NoError(t, controller.Setup(mgr, controller.Deps{
		Git: git, Checker: accessibleChecker{}, TargetMetadata: targetMetadata,
	}))
	go func() { _ = mgr.Start(ctx) }()

	cred := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "cred", Namespace: ns,
			Labels: map[string]string{controller.LabelRepo: controller.LabelRepoTrue}},
		Data: map[string][]byte{"password": []byte("token")},
	}
	require.NoError(t, admin.Create(ctx, cred))
	orepo := &octovaultv1alpha1.OctoRepository{
		ObjectMeta: metav1.ObjectMeta{Name: "own-" + ns},
		Spec: octovaultv1alpha1.OctoRepositorySpec{Organization: "github.com/acme",
			CredentialsRef: octovaultv1alpha1.NamespacedObjectRef{Name: cred.Name, Namespace: ns}},
	}
	require.NoError(t, admin.Create(ctx, orepo))
	t.Cleanup(func() { _ = admin.Delete(context.Background(), orepo) })
	ov := &octovaultv1alpha1.OctoVault{
		ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: ns},
		Spec: octovaultv1alpha1.OctoVaultSpec{
			OctoRepositoryRef: octovaultv1alpha1.LocalObjectRef{Name: orepo.Name},
			Repository:        "acme/app", Path: "values.yaml", TargetName: "app-config",
		},
	}
	require.NoError(t, admin.Create(ctx, ov))

	require.Eventually(t, func() bool {
		var got octovaultv1alpha1.OctoVault
		if admin.Get(ctx, client.ObjectKeyFromObject(ov), &got) != nil {

			return false
		}

		return meta.IsStatusConditionTrue(got.Status.Conditions, "Ready")
	}, 30*time.Second, 100*time.Millisecond, "the OctoVault syncs")

	// 값 변경은 평소대로 적용된다.
	git.set("metadata:\n  type: ConfigMap\nspec:\n  data:\n    - key: k\n      value: v2\n")
	var got octovaultv1alpha1.OctoVault
	require.NoError(t, admin.Get(ctx, client.ObjectKeyFromObject(ov), &got))
	got.Annotations = map[string]string{octovaultv1alpha1.ReconcileRequestAnnotation: "1"}
	require.NoError(t, admin.Update(ctx, &got))
	require.Eventually(t, func() bool {
		var now corev1.ConfigMap

		return admin.Get(ctx, client.ObjectKey{Namespace: ns, Name: "app-config"}, &now) == nil &&
			now.Data["k"] == "v2"
	}, 30*time.Second, 100*time.Millisecond, "the new value is applied")
	afterSync := git.calls.Load()

	// 다른 주체가 컨트롤러가 책임지는 라벨을 고치면 poll 주기(5분)를 기다리지 않고 바로 되돌린다.
	var cm corev1.ConfigMap
	require.NoError(t, admin.Get(ctx, client.ObjectKey{Namespace: ns, Name: "app-config"}, &cm))
	cm.Labels[controller.LabelRevision] = "tampered"
	require.NoError(t, admin.Update(ctx, &cm))
	require.Eventually(t, func() bool {
		var now corev1.ConfigMap
		if admin.Get(ctx, client.ObjectKeyFromObject(&cm), &now) != nil {

			return false
		}

		return now.Labels[controller.LabelRevision] != "tampered"
	}, 30*time.Second, 100*time.Millisecond, "a foreign write is still reverted")
	require.Greater(t, git.calls.Load(), afterSync)
}
