package main

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	eventsv1 "k8s.io/api/events/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/config"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/yaml"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
	"github.com/octovault/octovault/internal/controller"
	ghclient "github.com/octovault/octovault/internal/github"
)

// valuesFetcher 바꿀 수 있는 values.yaml 을 돌려주는 GitFetcher.
type valuesFetcher struct {
	mu     sync.Mutex
	values string
	rev    int
}

func (f *valuesFetcher) set(v string) {

	f.mu.Lock()
	f.values = v
	f.rev++
	f.mu.Unlock()
}

func (f *valuesFetcher) Fetch(context.Context, ghclient.ContentRef, string) ([]byte, string, error) {

	f.mu.Lock()
	defer f.mu.Unlock()

	return []byte(f.values), "rev" + strconv.Itoa(f.rev), nil
}

type accessibleChecker struct{}

func (accessibleChecker) CheckAccess(context.Context, string, string) (ghclient.AccessResult, error) {

	return ghclient.AccessResult{}, nil
}

// asControllerRole config/rbac/role.yaml(마커에서 생성한 ClusterRole)만 가진 사용자로 API 서버에 붙는 설정. 그 역할을
// 이 테스트만의 이름으로 만들어 그 사용자에게 묶는다. 차트의 ClusterRole 은 test/chart 가 이 파일과 같다고 확인한다.
func asControllerRole(t *testing.T, admin client.Client, ns string) *rest.Config {

	t.Helper()
	ctx := context.Background()
	user := "system:serviceaccount:" + ns + ":octovault-controller"

	b, err := os.ReadFile(filepath.Join("..", "config", "rbac", "role.yaml"))
	require.NoError(t, err)
	var role rbacv1.ClusterRole
	require.NoError(t, yaml.Unmarshal(b, &role))
	role.ObjectMeta = metav1.ObjectMeta{Name: "octovault-rbac-" + ns}
	require.NoError(t, admin.Create(ctx, &role))

	binding := &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: role.Name},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: role.Name},
		Subjects:   []rbacv1.Subject{{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: user}},
	}
	t.Cleanup(func() {
		_ = admin.Delete(context.Background(), binding)
		_ = admin.Delete(context.Background(), &role)
	})

	cfg := rest.CopyConfig(envtestConfig(t))
	cfg.Impersonate = rest.ImpersonationConfig{UserName: user}

	// 묶기 전에는 거부된다: 이 API 서버가 RBAC 으로 인가한다는 것을 먼저 확인한다. 아니면 아래 검사가 의미가 없다.
	as, err := client.New(cfg, client.Options{Scheme: scheme})
	require.NoError(t, err)
	err = as.List(ctx, &octovaultv1alpha1.OctoVaultList{}, client.InNamespace(ns))
	require.True(t, apierrors.IsForbidden(err), "the API server must authorize with RBAC: %v", err)

	require.NoError(t, admin.Create(ctx, binding))
	require.Eventually(t, func() bool {
		return as.List(ctx, &octovaultv1alpha1.OctoVaultList{}, client.InNamespace(ns)) == nil
	}, 10*time.Second, 100*time.Millisecond, "the binding takes effect")

	return cfg
}

// 컨트롤러는 마커가 주는 권한만으로 모든 경로를 돈다: 시작 검사(CRD 확인), 캐시(목록, watch), 파이널라이저 추가와
// 제거(patch), status patch, 대상 생성과 Server-Side Apply, 종류가 바뀐 이전 대상 삭제, 이벤트 기록. envtest 의 다른
// 테스트는 관리자로 돌아 권한이 빠져도 통과한다. 권한이 모자라면 운영에서는 403 이 Ready=Unknown 으로만 드러난다.
func TestControllerRunsWithItsOwnRBAC(t *testing.T) {

	admin := envtestClient(t)
	ns := testNamespace(t, admin)
	cfg := asControllerRole(t, admin, ns)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	as, err := client.New(cfg, client.Options{Scheme: scheme})
	require.NoError(t, err)
	require.NoError(t, verifyCRDs(ctx, as), "the start-up CRD check")

	opts := managerOptions(metricsserver.Options{BindAddress: "0"}, "0", false)
	opts.Cache.DefaultNamespaces = map[string]cache.Config{ns: {}}
	opts.Controller = config.Controller{SkipNameValidation: ptr.To(true)}
	mgr, err := ctrl.NewManager(cfg, opts)
	require.NoError(t, err)
	targetMetadata, err := newTargetMetadataCache(mgr)
	require.NoError(t, err)

	git := &valuesFetcher{}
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
		ObjectMeta: metav1.ObjectMeta{Name: "rbac-" + ns},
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

	ready := func(obj client.Object, conds func() []metav1.Condition) func() bool {
		return func() bool {
			if err := admin.Get(ctx, client.ObjectKeyFromObject(obj), obj); err != nil {

				return false
			}

			ok := meta.IsStatusConditionTrue(conds(), "Ready")
			if !ok {

				t.Logf("%s not ready yet: %+v", obj.GetName(), conds())
			}

			return ok
		}
	}
	var gotRepo octovaultv1alpha1.OctoRepository
	gotRepo.Name = orepo.Name
	require.Eventually(t, ready(&gotRepo, func() []metav1.Condition { return gotRepo.Status.Conditions }),
		30*time.Second, 100*time.Millisecond, "OctoRepository status patch")

	var got octovaultv1alpha1.OctoVault
	got.Name, got.Namespace = ov.Name, ns
	require.Eventually(t, ready(&got, func() []metav1.Condition { return got.Status.Conditions }),
		30*time.Second, 100*time.Millisecond, "OctoVault finalizer, target create and status patch")
	require.Contains(t, got.Finalizers, controller.FinalizerOV)

	target := client.ObjectKey{Namespace: ns, Name: "app-config"}
	require.NoError(t, admin.Get(ctx, target, &corev1.ConfigMap{}))

	// 종류를 바꾸면 새 종류로 쓰고 이전 대상을 지운다(delete). 수동 요청으로 바로 다시 보게 한다.
	git.set("metadata:\n  type: Secret\nspec:\n  data:\n    - key: k\n      value: v2\n")
	require.NoError(t, admin.Get(ctx, client.ObjectKeyFromObject(ov), &got))
	got.Annotations = map[string]string{octovaultv1alpha1.ReconcileRequestAnnotation: "1"}
	require.NoError(t, admin.Update(ctx, &got))
	require.Eventually(t, func() bool {
		err := admin.Get(ctx, target, &corev1.ConfigMap{})

		return apierrors.IsNotFound(err) && admin.Get(ctx, target, &corev1.Secret{}) == nil
	}, 30*time.Second, 100*time.Millisecond, "the Secret is written and the previous ConfigMap deleted")

	require.Eventually(t, func() bool {
		var list eventsv1.EventList
		if err := admin.List(ctx, &list, client.InNamespace(ns)); err != nil {

			return false
		}

		return len(list.Items) > 0
	}, 30*time.Second, 100*time.Millisecond, "events are recorded")

	// 지우면 대상을 놓아준 뒤 파이널라이저를 지운다(patch).
	require.NoError(t, admin.Delete(ctx, &got))
	require.Eventually(t, func() bool {
		return apierrors.IsNotFound(admin.Get(ctx, client.ObjectKeyFromObject(ov), &octovaultv1alpha1.OctoVault{}))
	}, 30*time.Second, 100*time.Millisecond, "the finalizer is removed")
	require.NoError(t, admin.Get(ctx, target, &corev1.Secret{}), "the target is kept")
}
