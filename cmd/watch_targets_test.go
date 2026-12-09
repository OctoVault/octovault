package main

import (
	"context"
	"sync"
	"testing"
	"time"

	ghclient "github.com/octovault/octovault/internal/github"

	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
	"github.com/octovault/octovault/internal/controller"
)

// mapFetcher 경로마다 values.yaml 을 돌려주고, 경로마다 조회 수를 센다. 한 OctoVault 의 조회만 보려면 그 경로의
// 수를 본다. 모든 경로를 합친 수는 다른 OctoVault 의 늦은 재시도(백오프)에도 움직인다.
type mapFetcher struct {
	mu    sync.Mutex
	files map[string][]byte
	calls map[string]int
}

func (m *mapFetcher) Fetch(ctx context.Context, src ghclient.ContentRef, token string) ([]byte, string, error) {

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.calls == nil {

		m.calls = map[string]int{}
	}
	m.calls[src.Path()]++

	return m.files[src.Path()], "rev1", nil
}

// fetches path 를 조회한 수.
func (m *mapFetcher) fetches(path string) int {

	m.mu.Lock()
	defer m.mu.Unlock()

	return m.calls[path]
}

// waitIdle quiet 동안 path 조회가 없을 때까지 기다리고, 그때의 조회 수를 돌려준다.
func (m *mapFetcher) waitIdle(t *testing.T, path string, quiet time.Duration) int {

	t.Helper()

	last, since := m.fetches(path), time.Now()
	require.Eventually(t, func() bool {
		if n := m.fetches(path); n != last {

			last, since = n, time.Now()
		}

		return time.Since(since) >= quiet
	}, 20*time.Second, 50*time.Millisecond, "reconciles did not settle")

	return last
}

func (m *mapFetcher) set(path string, b []byte) {

	m.mu.Lock()
	defer m.mu.Unlock()

	m.files[path] = b
}

// 대상 ConfigMap/Secret 이 지워지면 poll 주기(여기선 60m)를 기다리지 않고 바로 다시 만들어져야 한다.
func TestDeletedTargetsAreRestoredByWatch(t *testing.T) {

	direct := envtestClient(t)
	ns := testNamespace(t, direct)
	mgr := testManager(t, ns)

	targetMetadata, err := newTargetMetadataCache(mgr)
	require.NoError(t, err)

	fetcher := &mapFetcher{files: map[string][]byte{
		"cm.yaml":  []byte("metadata:\n  type: ConfigMap\nspec:\n  data:\n    - key: a\n      value: b\n"),
		"sec.yaml": []byte("metadata:\n  type: Secret\nspec:\n  data:\n    - key: a\n      value: b\n"),
	}}

	require.NoError(t, controller.Setup(mgr, controller.Deps{
		Git:            fetcher,
		Checker:        &countingChecker{},
		TargetMetadata: targetMetadata,
	}))

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = mgr.Start(ctx) }()

	require.NoError(t, direct.Create(ctx, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name: "cred", Namespace: ns,
			Labels: map[string]string{controller.LabelRepo: controller.LabelRepoTrue},
		},
		Data: map[string][]byte{"password": []byte("tok")},
	}))
	require.NoError(t, direct.Create(ctx, &octovaultv1alpha1.OctoRepository{
		ObjectMeta: metav1.ObjectMeta{Name: ns},
		Spec: octovaultv1alpha1.OctoRepositorySpec{
			Organization:   "github.com/" + ns,
			CredentialsRef: octovaultv1alpha1.NamespacedObjectRef{Name: "cred", Namespace: ns},
		},
	}))

	for _, tc := range []struct {
		path   string
		target client.Object
	}{
		{path: "cm.yaml", target: &corev1.ConfigMap{}},
		{path: "sec.yaml", target: &corev1.Secret{}},
	} {
		name := "out-" + tc.path[:len(tc.path)-len(".yaml")]
		require.NoError(t, direct.Create(ctx, &octovaultv1alpha1.OctoVault{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
			Spec: octovaultv1alpha1.OctoVaultSpec{
				OctoRepositoryRef: octovaultv1alpha1.LocalObjectRef{Name: ns},
				Repository:        "test-repo",
				Path:              tc.path,
				TargetName:        name,
				PollInterval:      "60m",
			},
		}))

		key := client.ObjectKey{Name: name, Namespace: ns}
		exists := func() bool { return direct.Get(ctx, key, tc.target) == nil }

		require.Eventually(t, exists, 20*time.Second, 100*time.Millisecond, "%s must be created", name)
		uid := tc.target.GetUID()

		// 소유는 owner-uid 어노테이션으로 표시하고 ownerReference 는 붙이지 않는다.
		// ownerReference 가 있으면 foreground 삭제에서 GC 가 대상을 지운다.
		require.Empty(t, tc.target.GetOwnerReferences(), "%s must not carry an ownerReference", name)
		require.NotEmpty(t, tc.target.GetAnnotations()["octovault.it/owner-uid"], "%s must carry owner-uid", name)

		require.NoError(t, direct.Delete(ctx, tc.target))
		require.Eventually(t, func() bool {

			return exists() && tc.target.GetUID() != uid
		}, 20*time.Second, 100*time.Millisecond, "%s must be recreated without waiting for the poll interval", name)
	}

	// 다른 주체가 붙인 라벨은 reconcile 을 일으키지 않아야 한다(webhook 과의 덮어쓰기 루프 방지). 어떤 변경에 반응하는지는
	// TestTargetEventFilter(internal/controller)가 시간 창 없이 본다. 여기서는 실제 watch 로 한 번 거칠게 확인한다.
	// out-cm 의 조회(cm.yaml)만 센다. out-sec 의 늦은 재시도는 이 확인과 무관하다.
	cmKey := client.ObjectKey{Name: "out-cm", Namespace: ns}
	var cm corev1.ConfigMap
	require.Eventually(t, func() bool { return direct.Get(ctx, cmKey, &cm) == nil }, 20*time.Second, 100*time.Millisecond)
	// 앞선 재생성으로 인한 reconcile 이 끝나 조회 수가 멈출 때까지 기다린다.
	before := fetcher.waitIdle(t, "cm.yaml", 500*time.Millisecond)

	cm.Labels["injected-by-webhook"] = "yes"
	require.NoError(t, direct.Update(ctx, &cm))
	// 일어나지 않아야 하는 일이므로 시간 창을 두고 본다(watch 이벤트는 보통 수십 ms 안에 도착한다).
	require.Never(t, func() bool { return fetcher.fetches("cm.yaml") != before }, 2*time.Second, 50*time.Millisecond,
		"a foreign label must not trigger a reconcile")

	// 데이터를 손으로 바꾸면 바로 되돌린다.
	require.NoError(t, direct.Get(ctx, cmKey, &cm))
	cm.Data["a"] = "edited"
	require.NoError(t, direct.Update(ctx, &cm))
	require.Eventually(t, func() bool {
		return direct.Get(ctx, cmKey, &cm) == nil && cm.Data["a"] == "b"
	}, 20*time.Second, 100*time.Millisecond,
		"a hand edit to managed data must be reverted without waiting for the poll interval")

	// 키를 손으로 지워도 바로 되살린다. 지우기만 한 쓰기는 쓴 주체의 managedFields 항목에 남지 않고 컨트롤러의 항목에서
	// 그 키가 빠지는 것으로만 드러난다.
	require.NoError(t, direct.Get(ctx, cmKey, &cm))
	delete(cm.Data, "a")
	require.NoError(t, direct.Update(ctx, &cm))
	require.Eventually(t, func() bool {
		return direct.Get(ctx, cmKey, &cm) == nil && cm.Data["a"] == "b"
	}, 20*time.Second, 100*time.Millisecond,
		"a managed key removed by hand must be restored without waiting for the poll interval")

	// Secret 에서 ConfigMap 으로 바꾸면 남은 Secret 이 지워진다. 직전 출력이 Secret 이므로 이 정리는
	// 메타데이터 캐시가 아니라 API 로 직접 확인하는 경로를 탄다(라벨이 바뀐 Secret 도 찾기 위해).
	secKey := client.ObjectKey{Name: "out-sec", Namespace: ns}
	fetcher.set("sec.yaml", []byte("metadata:\n  type: ConfigMap\nspec:\n  data:\n    - key: a\n      value: b\n"))

	var ov octovaultv1alpha1.OctoVault
	require.NoError(t, direct.Get(ctx, secKey, &ov))
	ov.Spec.PollInterval = "61m" // spec 을 바꿔 바로 reconcile 하게 한다
	require.NoError(t, direct.Update(ctx, &ov))

	require.Eventually(t, func() bool {
		secretGone := apierrors.IsNotFound(direct.Get(ctx, secKey, &corev1.Secret{}))
		configMapThere := direct.Get(ctx, secKey, &corev1.ConfigMap{}) == nil

		return secretGone && configMapThere
	}, 20*time.Second, 100*time.Millisecond, "the previous Secret must be deleted after switching to ConfigMap")

	// 평소(직전 출력이 ConfigMap)에 이 OctoVault 소유의 Secret 이 다시 생기면, Secret watch 이벤트로 바로
	// reconcile 되고 메타데이터 캐시(실제 informer)로 확인해 지운다.
	var switched corev1.ConfigMap
	require.NoError(t, direct.Get(ctx, secKey, &switched))
	require.NoError(t, direct.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{
		Name: secKey.Name, Namespace: secKey.Namespace,
		Labels:          switched.Labels,
		Annotations:     switched.Annotations,
		OwnerReferences: switched.OwnerReferences,
	}}))

	require.Eventually(t, func() bool {
		return apierrors.IsNotFound(direct.Get(ctx, secKey, &corev1.Secret{}))
	}, 20*time.Second, 100*time.Millisecond, "a reappearing owned Secret must be deleted through the metadata cache")
}
