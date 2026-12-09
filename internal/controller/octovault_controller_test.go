package controller

import (
	"context"
	"fmt"
	"testing"
	"time"

	ghclient "github.com/octovault/octovault/internal/github"

	corev1 "k8s.io/api/core/v1"

	"github.com/stretchr/testify/require"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

// --- 테스트용 고정 Fetcher ----------------------------------------------------

// staticFetcher 경로마다 정해 둔 values.yaml 을 돌려준다. 정하지 않은 경로는 GitHub 처럼 404 로 실패한다.
// 빈 내용으로 성공하면 경로를 잘못 적은 테스트가 빈 values.yaml 을 동기화한 것으로 통과한다.
type staticFetcher struct {
	files map[string][]byte // key: path (e.g. "test/resources/configmap-values.yaml")
	rev   string
}

func (f *staticFetcher) Fetch(ctx context.Context, src ghclient.ContentRef, token string) ([]byte, string, error) {
	if b, ok := f.files[src.Path()]; ok {

		return b, f.rev, nil
	}

	return nil, "", fmt.Errorf("404 not found: %s", src.Path())
}

// 경로를 잘못 적은 테스트는 values.yaml 을 찾지 못해 실패해야 한다.
func TestStaticFetcher_UnknownPathIsNotFound(t *testing.T) {

	f := &staticFetcher{files: map[string][]byte{"values/a.yaml": sampleConfigMapYAML}, rev: "rev1"}
	ref, err := ghclient.ParseContentRef(ghclient.ContentSpec{Organization: "github.com/test-org",
		Repository: "test-repo", Path: "values/b.yaml"})
	require.NoError(t, err)

	b, rev, err := f.Fetch(context.Background(), ref, "tok")
	require.ErrorContains(t, err, "404 not found: values/b.yaml")
	require.Nil(t, b)
	require.Empty(t, rev)
}

// --- 샘플 values.yaml ---------------------------------------------------------

var sampleConfigMapYAML = []byte(`
metadata:
  type: ConfigMap
spec:
  data:
    - key: foo
      value: bar
    - key: hello
      value: world
`)

var sampleSecretYAML = []byte(`
metadata:
  type: Secret
spec:
  data:
    - key: token
      type: Text
      value: s3cr3t
    - key: another
      value: xyz
`)

// ------------------------------------------------------------------------------

func TestOctoVault_Reconcile_ConfigMap_Success(t *testing.T) {
	ctx := context.Background()
	const path = "test/resources/configmap-values.yaml"

	fx := newFixture(t,
		withFetcher(path, &staticFetcher{files: map[string][]byte{path: sampleConfigMapYAML}, rev: "cafebabe1234567"}),
		withOctoVault(func(ov *octovaultv1alpha1.OctoVault) { ov.Spec.TargetName = "my-configmap" }),
	)
	rec, cl, ov := fx.rec, fx.cl, fx.ov
	ns := ov.Namespace

	// 실행
	res, err := rec.Reconcile(ctx, reconcile.Request{
		NamespacedName: client.ObjectKey{Name: ov.Name, Namespace: ns},
	})
	require.NoError(t, err)
	require.Greater(t, int64(res.RequeueAfter), int64(0))

	// 결과 확인: ConfigMap 생성/내용
	var cm corev1.ConfigMap
	require.NoError(t, cl.Get(ctx, client.ObjectKey{Namespace: ns, Name: "my-configmap"}, &cm))
	require.Equal(t, "bar", cm.Data["foo"])
	require.Equal(t, "world", cm.Data["hello"])

	// 상태 확인: Phase, Type, Rev
	var got octovaultv1alpha1.OctoVault
	require.NoError(t, cl.Get(ctx, client.ObjectKey{Name: ov.Name, Namespace: ns}, &got))
	require.Equal(t, octovaultv1alpha1.OVPhaseSynced, got.Status.Phase)
	require.Equal(t, string(octovaultv1alpha1.OutputConfigMap), got.Status.ResolvedType)
	require.NotEmpty(t, cm.Annotations[AnnoDataHash])
	require.NotEmpty(t, got.Status.ObservedRevision) // 커밋 SHA or sha256:xxxx
	require.WithinDuration(t, time.Now(), got.Status.LastSyncedTime.Time, 5*time.Second)
}

func TestOctoVault_Reconcile_Secret_Success(t *testing.T) {
	ctx := context.Background()
	const path = "test/resources/secret-values.yaml"

	fx := newFixture(t,
		withFetcher(path, &staticFetcher{files: map[string][]byte{path: sampleSecretYAML}, rev: "deadbeefcafebabe"}),
		withOctoVault(func(ov *octovaultv1alpha1.OctoVault) { ov.Spec.TargetName = "my-secret" }),
	)
	rec, cl, ov := fx.rec, fx.cl, fx.ov
	ns := ov.Namespace

	// 실행
	res, err := rec.Reconcile(ctx, reconcile.Request{
		NamespacedName: client.ObjectKey{Name: ov.Name, Namespace: ns},
	})
	require.NoError(t, err)
	require.Greater(t, int64(res.RequeueAfter), int64(0))

	// 결과 확인: Secret 생성/내용
	var sec corev1.Secret
	require.NoError(t, cl.Get(ctx, client.ObjectKey{Namespace: ns, Name: "my-secret"}, &sec))
	require.Equal(t, corev1.SecretTypeOpaque, sec.Type)
	require.Equal(t, []byte("s3cr3t"), sec.Data["token"])
	require.Equal(t, []byte("xyz"), sec.Data["another"])

	// 상태 확인
	var got octovaultv1alpha1.OctoVault
	require.NoError(t, cl.Get(ctx, client.ObjectKey{Name: ov.Name, Namespace: ns}, &got))
	require.Equal(t, octovaultv1alpha1.OVPhaseSynced, got.Status.Phase)
	require.Equal(t, string(octovaultv1alpha1.OutputSecret), got.Status.ResolvedType)
	require.NotEmpty(t, sec.Annotations[AnnoDataHash])
	require.NotEmpty(t, got.Status.ObservedRevision)
}
