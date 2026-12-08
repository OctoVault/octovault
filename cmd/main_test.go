package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/octovault/octovault/internal/controller"
)

// 이 패키지의 envtest 테스트는 TestMain 이 한 번 띄운 API 서버(config/crd/bases 의 CRD 설치)를 함께 쓴다. 테스트끼리
// 겹치지 않게 각 테스트는 자기 네임스페이스(testNamespace)에 객체를 만들고, 클러스터 범위 객체(OctoRepository)의
// 이름에는 그 네임스페이스 이름을 붙인다. manager 의 캐시는 그 네임스페이스만 본다(testManager). 클러스터 범위의
// 공용 상태(CRD)를 바꾸는 테스트는 끝날 때 되돌린다.
var (
	testCfg    *rest.Config
	testEnvErr error
)

func TestMain(m *testing.M) {

	env := &envtest.Environment{
		BinaryAssetsDirectory: firstEnvtestBinaryDir(),
		CRDDirectoryPaths:     []string{filepath.Join("..", "config", "crd", "bases")},
		ErrorIfCRDPathMissing: true,
	}
	testCfg, testEnvErr = env.Start()

	code := m.Run()
	if testEnvErr == nil {
		if err := env.Stop(); err != nil {

			fmt.Fprintf(os.Stderr, "stop envtest: %v\n", err)
		}
	}

	os.Exit(code)
}

// envtestConfig TestMain 이 띄운 API 서버의 설정. 띄우지 못했으면 skipOrFailEnvtest 로 끝낸다.
func envtestConfig(t *testing.T) *rest.Config {

	t.Helper()
	if testEnvErr != nil {

		skipOrFailEnvtest(t, testEnvErr)
	}

	return testCfg
}

// envtestClient 공용 API 서버에 캐시 없이 붙은 클라이언트.
func envtestClient(t *testing.T) client.Client {

	t.Helper()
	c, err := client.New(envtestConfig(t), client.Options{Scheme: scheme})
	require.NoError(t, err)

	return c
}

// testNamespace 이 테스트만 쓰는 네임스페이스를 만든다.
func testNamespace(t *testing.T, c client.Client) string {

	t.Helper()
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{GenerateName: "test-"}}
	require.NoError(t, c.Create(context.Background(), ns))

	return ns.Name
}

// testManager main 과 같은 설정(managerOptions)으로 공용 API 서버에 붙은 manager. 캐시는 ns 의 객체만 본다(클러스터
// 범위인 OctoRepository 는 모두). 다른 테스트가 남긴 OctoVault 와 Secret 을 reconcile 하지 않게 한다.
func testManager(t *testing.T, ns string) ctrl.Manager {

	t.Helper()
	opts := managerOptions(metricsserver.Options{BindAddress: "0"}, "0", false)
	opts.Cache.DefaultNamespaces = map[string]cache.Config{ns: {}}
	// 같은 프로세스의 다른 테스트도 같은 이름의 컨트롤러를 만든다.
	opts.Controller = config.Controller{SkipNameValidation: ptr.To(true)}

	mgr, err := ctrl.NewManager(envtestConfig(t), opts)
	require.NoError(t, err)

	return mgr
}

// Secret 캐시는 라벨이 붙은 Secret 만 담고, 클라이언트 조회는 라벨과 무관하게 동작해야 한다.
func TestSecretCacheIsLabelScoped(t *testing.T) {

	direct := envtestClient(t)
	ns := testNamespace(t, direct)
	mgr := testManager(t, ns)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = mgr.Start(ctx) }()
	require.True(t, mgr.GetCache().WaitForCacheSync(ctx))

	labelled := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{
		Name: "labelled", Namespace: ns,
		Labels: map[string]string{controller.LabelRepo: controller.LabelRepoTrue},
	}}
	plain := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "plain", Namespace: ns}}
	require.NoError(t, direct.Create(ctx, labelled))
	require.NoError(t, direct.Create(ctx, plain))

	var got corev1.Secret
	require.NoError(t, mgr.GetClient().Get(ctx, client.ObjectKeyFromObject(plain), &got),
		"unlabelled Secrets must still be readable through the manager client")

	assert.Eventually(t, func() bool {
		var list corev1.SecretList
		if err := mgr.GetCache().List(ctx, &list, client.InNamespace(ns)); err != nil {

			return false
		}

		return len(list.Items) == 1 && list.Items[0].Name == "labelled"
	}, 10*time.Second, 100*time.Millisecond, "cache must hold only labelled Secrets")
}

func firstEnvtestBinaryDir() string {

	base := filepath.Join("..", "bin", "k8s")
	entries, err := os.ReadDir(base)
	if err != nil {

		return ""
	}

	for _, e := range entries {
		if e.IsDir() {

			return filepath.Join(base, e.Name())
		}
	}

	return ""
}

// skipOrFailEnvtest envtest 를 띄우지 못하면 실패로 본다. 조용히 skip 하면 "ok" 로 보여, 캐시 범위처럼
// 실제 API 서버로만 확인할 수 있는 동작이 검증되지 않은 채 넘어간다. 바이너리 없이 돌려야 하면
// OCTOVAULT_SKIP_ENVTEST=1 로 명시적으로 건너뛴다(make test 와 CI 는 바이너리를 받아 둔다).
func skipOrFailEnvtest(t *testing.T, err error) {
	t.Helper()

	if os.Getenv("OCTOVAULT_SKIP_ENVTEST") == "1" {

		t.Skipf("envtest unavailable and OCTOVAULT_SKIP_ENVTEST=1: %v", err)
	}

	t.Fatalf("envtest unavailable (run 'make setup-envtest', or set OCTOVAULT_SKIP_ENVTEST=1 to skip): %v", err)
}
