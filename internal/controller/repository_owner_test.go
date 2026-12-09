package controller

import (
	"context"
	"fmt"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	ghclient "github.com/octovault/octovault/internal/github"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

// spec.repository 의 owner 는 OctoRepository 의 조직(github.com/test-org)과 같아야 한다.

func reconcileWithRepository(t *testing.T, repository string) octovaultv1alpha1.OctoVault {
	t.Helper()

	ctx := context.Background()
	const path = "values/owner.yaml"

	fx := newFixture(t, withValues(path, sampleConfigMapYAML))
	rec, cl, ov := fx.rec, fx.cl, fx.ov
	key := client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace}

	var current octovaultv1alpha1.OctoVault
	require.NoError(t, cl.Get(ctx, key, &current))
	current.Spec.Repository = repository
	require.NoError(t, cl.Update(ctx, &current))

	_, err := rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
	require.NoError(t, err)

	var updated octovaultv1alpha1.OctoVault
	require.NoError(t, cl.Get(ctx, key, &updated))

	return updated
}

func TestOctoVault_RepositoryOwnerMismatch_IsRejected(t *testing.T) {

	updated := reconcileWithRepository(t, "other-org/test-repo")

	assert.Equal(t, octovaultv1alpha1.OVPhaseFailed, updated.Status.Phase)
	assert.Equal(t, "RepositoryOwnerMismatch", updated.Status.Conditions[0].Reason)
}

func TestOctoVault_RepositoryOwner_IsCaseInsensitive(t *testing.T) {

	updated := reconcileWithRepository(t, "Test-Org/test-repo")

	assert.Equal(t, octovaultv1alpha1.OVPhaseSynced, updated.Status.Phase)
}

func TestOctoVault_RepositoryWithoutOwner_UsesOctoRepositoryOrg(t *testing.T) {

	updated := reconcileWithRepository(t, "test-repo")

	assert.Equal(t, octovaultv1alpha1.OVPhaseSynced, updated.Status.Phase)
}

type countingFetcher struct {
	GitFetcher
	calls int
}

func (f *countingFetcher) Fetch(ctx context.Context, src ghclient.ContentRef, token string) ([]byte, string, error) {

	f.calls++

	return f.GitFetcher.Fetch(ctx, src, token)
}

// 저장소 좌표가 잘못됐으면(owner 불일치, ".." 경로) 자격증명 Secret 을 읽지도, GitHub 를 부르지도 않아야 한다.
// GitHub 은 요청 경로의 ".." 를 정규화하므로, 경로를 그대로 보내면 이 토큰으로 다른 저장소를 읽게 된다.
func TestOctoVault_InvalidReference_StopsBeforeCredentialsAndFetch(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*octovaultv1alpha1.OctoVault)
		reason string
	}{
		{"owner mismatch", func(ov *octovaultv1alpha1.OctoVault) { ov.Spec.Repository = "other-org/test-repo" },
			octovaultv1alpha1.ReasonRepositoryOwnerMismatch},
		{"path traversal",
			func(ov *octovaultv1alpha1.OctoVault) { ov.Spec.Path = "../../../other-org/secret/contents/values.yaml" },
			octovaultv1alpha1.ReasonInvalidRepositoryReference},
		{"repository dot segment", func(ov *octovaultv1alpha1.OctoVault) { ov.Spec.Repository = "test-org/.." },
			octovaultv1alpha1.ReasonInvalidRepositoryReference},
	} {
		t.Run(tc.name, func(t *testing.T) {

			ctx := context.Background()
			const path = "values/owner.yaml"

			static := &staticFetcher{files: map[string][]byte{path: sampleConfigMapYAML}, rev: "rev1"}
			fx := newFixture(t, withFetcher(path, static))
			rec, cl, ov := fx.rec, fx.cl, fx.ov
			fetcher := &countingFetcher{GitFetcher: static}
			rec.Git = fetcher
			key := client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace}

			var current octovaultv1alpha1.OctoVault
			require.NoError(t, cl.Get(ctx, key, &current))
			tc.mutate(&current)
			require.NoError(t, cl.Update(ctx, &current))

			secretReads := 0
			rec.Client = interceptor.NewClient(cl.(client.WithWatch), interceptor.Funcs{
				Get: func(ctx context.Context, c client.WithWatch, k client.ObjectKey, obj client.Object,
					opts ...client.GetOption) error {
					if _, ok := obj.(*corev1.Secret); ok {

						secretReads++
					}

					return c.Get(ctx, k, obj, opts...)
				},
			})

			_, err := rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			require.NoError(t, err)

			require.NoError(t, cl.Get(ctx, key, &current))
			assert.Equal(t, tc.reason, current.Status.Conditions[0].Reason)
			assert.Zero(t, secretReads, "the credentials Secret must not be read")
			assert.Zero(t, fetcher.calls, "GitHub must not be called")
		})
	}
}

// movedFetcher GitHub 이 옛 주소를 다른 owner 의 저장소로 리다이렉트했을 때 Fetcher 가 돌려주는 실패.
type movedFetcher struct{}

func (movedFetcher) Fetch(context.Context, ghclient.ContentRef, string) ([]byte, string, error) {

	return nil, "", fmt.Errorf("fetch values.yaml failed: %w",
		&ghclient.RepositoryMovedError{Requested: "test-org/test-repo", Actual: "other-org/test-repo"})
}

// 저장소가 organization 밖으로 옮겨졌으면 spec 의 owner 가 다를 때와 같은 이유로 거절한다. 대상은 쓰지 않는다.
func TestOctoVault_RepositoryMovedOutOfTheOrganization_IsOwnerMismatch(t *testing.T) {

	ctx := context.Background()
	fx := newFixture(t, withFetcher("values/owner.yaml", movedFetcher{}))
	key := client.ObjectKeyFromObject(fx.ov)

	_, err := fx.rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
	require.NoError(t, err)

	var got octovaultv1alpha1.OctoVault
	require.NoError(t, fx.cl.Get(ctx, key, &got))
	assert.Equal(t, octovaultv1alpha1.OVPhaseFailed, got.Status.Phase)
	assert.Equal(t, octovaultv1alpha1.ReasonRepositoryOwnerMismatch, got.Status.Conditions[0].Reason)
	assert.Equal(t, metav1.ConditionFalse, got.Status.Conditions[0].Status)
	assert.Equal(t, `repository "test-org/test-repo" moved to "other-org/test-repo", outside OctoRepository `+
		`organization "github.com/test-org"; update spec.repository`, got.Status.Message)

	var cm corev1.ConfigMap
	err = fx.cl.Get(ctx, client.ObjectKey{Name: fx.ov.Spec.TargetName, Namespace: fx.ov.Namespace}, &cm)
	assert.True(t, apierrors.IsNotFound(err), "nothing from the moved repository is written: %v", err)
}

// organization 앞뒤 공백은 다른 경로처럼 무시한다.
func TestOctoVault_RepositoryOwner_IgnoresOrganizationWhitespace(t *testing.T) {

	ctx := context.Background()
	const path = "values/owner.yaml"

	fx := newFixture(t, withValues(path, sampleConfigMapYAML))
	rec, cl, ov := fx.rec, fx.cl, fx.ov

	var orepo octovaultv1alpha1.OctoRepository
	require.NoError(t, cl.Get(ctx, client.ObjectKey{Name: ov.Spec.OctoRepositoryRef.Name}, &orepo))
	orepo.Spec.Organization = " github.com/test-org "
	require.NoError(t, cl.Update(ctx, &orepo))

	key := client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace}
	_, err := rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
	require.NoError(t, err)

	var updated octovaultv1alpha1.OctoVault
	require.NoError(t, cl.Get(ctx, key, &updated))
	assert.Equal(t, octovaultv1alpha1.OVPhaseSynced, updated.Status.Phase)
}
