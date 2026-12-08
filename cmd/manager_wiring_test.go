package main

import (
	"context"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
	"github.com/octovault/octovault/internal/controller"
	ghclient "github.com/octovault/octovault/internal/github"
)

type countingChecker struct{ calls atomic.Int32 }

func (c *countingChecker) CheckAccess(context.Context, string, string) (ghclient.AccessResult, error) {

	c.calls.Add(1)

	return ghclient.AccessResult{}, nil
}

// main 과 같은 방식으로 두 컨트롤러를 manager 에 붙여, 컨트롤러끼리 잇는 인덱스와 watch 가 실제로 동작하는지 본다.
// 인덱스는 컨트롤러가 SetupWithManager 에서 등록하므로(ensureIndexes), 등록이 빠지면 매핑 목록이 실패해 이 테스트가 실패한다.
func TestManagerWiring(t *testing.T) {

	env := &envtest.Environment{
		BinaryAssetsDirectory: firstEnvtestBinaryDir(),
		CRDDirectoryPaths:     []string{filepath.Join("..", "config", "crd", "bases")},
		ErrorIfCRDPathMissing: true,
	}
	cfg, err := env.Start()
	if err != nil {

		skipOrFailEnvtest(t, err)
	}
	t.Cleanup(func() { _ = env.Stop() })

	mgr, err := ctrl.NewManager(cfg, ctrl.Options{
		Scheme:                 scheme,
		Metrics:                metricsserver.Options{BindAddress: "0"},
		HealthProbeBindAddress: "0",
		Cache:                  secretCacheOptions(),
		Client:                 clientOptions(),
		// 같은 프로세스의 다른 테스트도 같은 이름의 컨트롤러를 만든다.
		Controller: config.Controller{SkipNameValidation: ptr.To(true)},
	})
	require.NoError(t, err)

	targetMetadata, err := newTargetMetadataCache(mgr)
	require.NoError(t, err)

	checker := &countingChecker{}
	fetcher := &mapFetcher{files: map[string][]byte{
		"cm.yaml": []byte("metadata:\n  type: ConfigMap\nspec:\n  data:\n    - key: a\n      value: b\n"),
	}}

	require.NoError(t, (&controller.OctoRepositoryReconciler{
		Client:      mgr.GetClient(),
		Recorder:    mgr.GetEventRecorder("octorepository-controller"),
		Checker:     checker,
		SecretCache: mgr.GetCache(),
	}).SetupWithManager(mgr))
	require.NoError(t, (&controller.OctoVaultReconciler{
		Client:         mgr.GetClient(),
		APIReader:      mgr.GetAPIReader(),
		Recorder:       mgr.GetEventRecorder("octovault"),
		Git:            fetcher,
		SecretCache:    mgr.GetCache(),
		TargetMetadata: targetMetadata,
	}).SetupWithManager(mgr))

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = mgr.Start(ctx) }()

	direct, err := client.New(cfg, client.Options{Scheme: scheme})
	require.NoError(t, err)

	cred := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name: "cred", Namespace: "default",
			Labels: map[string]string{controller.LabelRepo: controller.LabelRepoTrue},
		},
		Data: map[string][]byte{"password": []byte("tok")},
	}
	require.NoError(t, direct.Create(ctx, cred))
	orepo := &octovaultv1alpha1.OctoRepository{
		ObjectMeta: metav1.ObjectMeta{Name: "org"},
		Spec: octovaultv1alpha1.OctoRepositorySpec{
			Organization:   "github.com/test-org",
			CredentialsRef: octovaultv1alpha1.NamespacedObjectRef{Name: "cred", Namespace: "default"},
		},
	}
	require.NoError(t, direct.Create(ctx, orepo))
	require.NoError(t, direct.Create(ctx, &octovaultv1alpha1.OctoVault{
		ObjectMeta: metav1.ObjectMeta{Name: "ov", Namespace: "default"},
		Spec: octovaultv1alpha1.OctoVaultSpec{
			OctoRepositoryRef: octovaultv1alpha1.LocalObjectRef{Name: "org"},
			Repository:        "test-repo",
			Path:              "cm.yaml",
			TargetName:        "out",
			PollInterval:      "60m",
		},
	}))

	const wait, tick = 20 * time.Second, 100 * time.Millisecond
	require.Eventually(t, func() bool {
		return direct.Get(ctx, client.ObjectKey{Name: "out", Namespace: "default"}, &corev1.ConfigMap{}) == nil
	}, wait, tick, "the target is created")
	require.Eventually(t, func() bool { return checker.calls.Load() > 0 }, wait, tick, "the OctoRepository is checked")

	// 자격증명 Secret 이 바뀌면(IndexCredentialsRef) 그것을 쓰는 OctoRepository 를 재검증 주기를 기다리지 않고 다시 본다.
	checks := checker.calls.Load()
	cred.Data["password"] = []byte("rotated")
	require.NoError(t, direct.Update(ctx, cred))
	require.Eventually(t, func() bool { return checker.calls.Load() > checks }, wait, tick,
		"a credentials Secret change re-checks its OctoRepository")

	// 같은 변경은 그 OctoRepository 를 쓰는 OctoVault 도 poll 주기를 기다리지 않고 다시 동기화하게 한다
	// (IndexCredentialsRef -> IndexOctoRepositoryRef). OctoVault 는 토큰을 Secret 에서 직접 읽는다.
	fetches := fetcher.calls.Load()
	require.NoError(t, direct.Get(ctx, client.ObjectKeyFromObject(cred), cred))
	cred.Data["password"] = []byte("rotated-again")
	require.NoError(t, direct.Update(ctx, cred))
	require.Eventually(t, func() bool { return fetcher.calls.Load() > fetches }, wait, tick,
		"a credentials Secret change reconciles the OctoVaults that use it")

	// OctoRepository 의 spec 이 바뀌면(IndexOctoRepositoryRef) 그것을 쓰는 OctoVault 를 poll 주기를 기다리지 않고 다시 본다.
	fetches = fetcher.calls.Load()
	require.NoError(t, direct.Get(ctx, client.ObjectKeyFromObject(orepo), orepo))
	orepo.Spec.AllowedNamespaces = []string{"default"}
	require.NoError(t, direct.Update(ctx, orepo))
	require.Eventually(t, func() bool { return fetcher.calls.Load() > fetches }, wait, tick,
		"an OctoRepository spec change reconciles its OctoVaults")
}
