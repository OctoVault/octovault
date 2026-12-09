package main

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
	"github.com/octovault/octovault/internal/controller"
	ghclient "github.com/octovault/octovault/internal/github"
)

// countingChecker 모든 검사를 통과시키고, organization 이 org 인 검사의 수를 센다. 공용 API 서버에는 다른 테스트가
// 남긴 OctoRepository(클러스터 범위)도 있으므로 이 테스트의 것만 센다.
type countingChecker struct {
	org   string
	calls atomic.Int32
}

func (c *countingChecker) CheckAccess(_ context.Context, org, _ string) (ghclient.AccessResult, error) {
	if org == c.org {

		c.calls.Add(1)
	}

	return ghclient.AccessResult{}, nil
}

// main 과 같은 함수(controller.Setup)로 두 컨트롤러를 manager 에 붙여, 컨트롤러끼리 잇는 인덱스와 watch 가 실제로
// 동작하는지 본다. 인덱스는 Setup 이 등록하므로, 등록이 빠지면 매핑 목록이 실패해 이 테스트가 실패한다.
func TestManagerWiring(t *testing.T) {

	direct := envtestClient(t)
	ns := testNamespace(t, direct)
	mgr := testManager(t, ns)

	targetMetadata, err := newTargetMetadataCache(mgr)
	require.NoError(t, err)

	checker := &countingChecker{org: "github.com/" + ns}
	fetcher := &mapFetcher{files: map[string][]byte{
		"cm.yaml": []byte("metadata:\n  type: ConfigMap\nspec:\n  data:\n    - key: a\n      value: b\n"),
	}}

	require.NoError(t, controller.Setup(mgr, controller.Deps{
		Git:            fetcher,
		Checker:        checker,
		TargetMetadata: targetMetadata,
	}))

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = mgr.Start(ctx) }()

	cred := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name: "cred", Namespace: ns,
			Labels: map[string]string{controller.LabelRepo: controller.LabelRepoTrue},
		},
		Data: map[string][]byte{"password": []byte("tok")},
	}
	require.NoError(t, direct.Create(ctx, cred))
	orepo := &octovaultv1alpha1.OctoRepository{
		ObjectMeta: metav1.ObjectMeta{Name: ns},
		Spec: octovaultv1alpha1.OctoRepositorySpec{
			Organization:   checker.org,
			CredentialsRef: octovaultv1alpha1.NamespacedObjectRef{Name: "cred", Namespace: ns},
		},
	}
	require.NoError(t, direct.Create(ctx, orepo))
	require.NoError(t, direct.Create(ctx, &octovaultv1alpha1.OctoVault{
		ObjectMeta: metav1.ObjectMeta{Name: "ov", Namespace: ns},
		Spec: octovaultv1alpha1.OctoVaultSpec{
			OctoRepositoryRef: octovaultv1alpha1.LocalObjectRef{Name: orepo.Name},
			Repository:        "test-repo",
			Path:              "cm.yaml",
			TargetName:        "out",
			PollInterval:      "60m",
		},
	}))

	const wait, tick = 20 * time.Second, 100 * time.Millisecond
	require.Eventually(t, func() bool {
		return direct.Get(ctx, client.ObjectKey{Name: "out", Namespace: ns}, &corev1.ConfigMap{}) == nil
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
	fetches := fetcher.fetches("cm.yaml")
	require.NoError(t, direct.Get(ctx, client.ObjectKeyFromObject(cred), cred))
	cred.Data["password"] = []byte("rotated-again")
	require.NoError(t, direct.Update(ctx, cred))
	require.Eventually(t, func() bool { return fetcher.fetches("cm.yaml") > fetches }, wait, tick,
		"a credentials Secret change reconciles the OctoVaults that use it")

	// OctoRepository 의 spec 이 바뀌면(IndexOctoRepositoryRef) 그것을 쓰는 OctoVault 를 poll 주기를 기다리지 않고 다시 본다.
	fetches = fetcher.fetches("cm.yaml")
	require.NoError(t, direct.Get(ctx, client.ObjectKeyFromObject(orepo), orepo))
	orepo.Spec.AllowedNamespaces = []string{ns}
	require.NoError(t, direct.Update(ctx, orepo))
	require.Eventually(t, func() bool { return fetcher.fetches("cm.yaml") > fetches }, wait, tick,
		"an OctoRepository spec change reconciles its OctoVaults")
}
