package controller

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/tools/events"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime/schema"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
	ghclient "github.com/octovault/octovault/internal/github"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

// OctoRepository 의 첫 검증 성공은 상태를 한 번만 써야 한다.
func TestOctoRepository_FirstSync_WritesStatusOnce(t *testing.T) {

	ctx := context.Background()
	writes := 0
	fx := newFixture(t,
		withoutOctoVault(),
		withOrganization("github.com/octovault"),
		withInterceptor(interceptor.Funcs{
			SubResourcePatch: func(ctx context.Context, c client.Client, sub string, obj client.Object,
				patch client.Patch, opts ...client.SubResourcePatchOption) error {

				writes++

				return c.SubResource(sub).Patch(ctx, obj, patch, opts...)
			},
		}),
	)
	cl, r := fx.cl, fx.repo

	_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: "orepo"}})
	require.NoError(t, err)
	assert.Equal(t, 1, writes)

	var got octovaultv1alpha1.OctoRepository
	require.NoError(t, cl.Get(ctx, client.ObjectKey{Name: "orepo"}, &got))
	assert.Equal(t, "creds", got.Status.SyncedSecretName)
}

// syncedSecretName 은 마지막으로 접근 검증에 성공한 자격증명 Secret 의 이름이다. 실패는 다른 실패(CredentialsNotFound,
// AccessDenied)와 마찬가지로 InvalidOrganization 도 이 기록을 지우지 않는다.
func TestOctoRepository_InvalidOrganization_KeepsSyncedSecretName(t *testing.T) {

	ctx := context.Background()
	fx := newFixture(t, withoutOctoVault(), withOrganization("github.com/octovault"))
	cl, r := fx.cl, fx.repo
	key := client.ObjectKey{Name: "orepo"}

	_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
	require.NoError(t, err)

	var got octovaultv1alpha1.OctoRepository
	require.NoError(t, cl.Get(ctx, key, &got))
	require.Equal(t, "creds", got.Status.SyncedSecretName)

	got.Spec.Organization = "gitlab.com/octovault"
	require.NoError(t, cl.Update(ctx, &got))

	_, err = r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
	require.NoError(t, err)

	require.NoError(t, cl.Get(ctx, key, &got))
	assert.Equal(t, octovaultv1alpha1.OctoRepoPhaseFailed, got.Status.Phase)
	assert.Equal(t, octovaultv1alpha1.ReasonInvalidOrganization,
		meta.FindStatusCondition(got.Status.Conditions, CondReady).Reason)
	assert.Equal(t, "creds", got.Status.SyncedSecretName)
}

type deniedChecker struct{}

func (deniedChecker) CheckAccess(ctx context.Context, org, pwd string) (ghclient.AccessResult, error) {
	return ghclient.AccessResult{}, &ghclient.AccessDeniedError{StatusCode: http.StatusUnauthorized,
		Message: "401 unauthorized: token revoked"}
}

// conflictingStatusWrites 상태 쓰기를 모두 conflict 로 실패시킨다.
var conflictingStatusWrites = interceptor.Funcs{
	SubResourcePatch: func(ctx context.Context, c client.Client, sub string, obj client.Object, patch client.Patch,
		opts ...client.SubResourcePatchOption) error {
		return apierrors.NewConflict(schema.GroupResource{Resource: "octorepositories"}, obj.GetName(), errors.New("stale"))
	},
}

// 상태를 기록하지 못하면 이벤트를 남기지 않고, poll 주기가 아니라 곧 다시 시도해야 한다(에러를 돌려 rate limiter 가
// 5s 부터 다시 시도한다).
// 성공(Synced), 실패(AccessDenied), 잘못된 organization 경로를 모두 확인한다.
func TestOctoRepository_StatusWriteFailure_EmitsNoEventAndRetriesSoon(t *testing.T) {

	ctx := context.Background()
	for _, tc := range []struct {
		name    string
		org     string
		checker OrgAccessChecker
	}{
		{name: "synced", org: "github.com/octovault", checker: fixedChecker{}},
		{name: "access denied (token revoked)", org: "github.com/octovault", checker: deniedChecker{}},
		{name: "invalid organization", org: "not-a-github-org", checker: fixedChecker{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newFixture(t,
				withoutOctoVault(),
				withOrganization(tc.org),
				withChecker(tc.checker),
				withInterceptor(conflictingStatusWrites),
			)
			r, recorder := fx.repo, fx.repo.Recorder.(*events.FakeRecorder)

			res, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: "orepo"}})
			require.True(t, apierrors.IsConflict(err),
				"must be returned so the rate limiter retries soon, not after the poll interval: %v", err)
			assert.Zero(t, res, "a result returned with an error is ignored")
			assert.Empty(t, recorder.Events, "no event may claim a status that was not written")
		})
	}
}

// OctoVault 의 첫 동기화도 상태를 한 번만 쓴다(Pending 을 따로 쓰지 않는다). 바뀐 것이 없는 다음 poll 은 쓰지 않는다.
func TestOctoVault_FirstSync_WritesStatusOnce(t *testing.T) {

	ctx := context.Background()
	const path = "values/write-once.yaml"

	fx := newFixture(t, withValues(path, sampleConfigMapYAML))
	rec, cl, ov := fx.rec, fx.cl, fx.ov
	writes := 0
	rec.Client = interceptor.NewClient(cl.(client.WithWatch), interceptor.Funcs{
		SubResourcePatch: func(ctx context.Context, c client.Client, sub string, obj client.Object, patch client.Patch,
			opts ...client.SubResourcePatchOption) error {

			writes++

			return c.SubResource(sub).Patch(ctx, obj, patch, opts...)
		},
	})
	key := client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace}

	_, err := rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
	require.NoError(t, err)
	assert.Equal(t, 1, writes, "the first sync writes the final status once")

	_, err = rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
	require.NoError(t, err)
	assert.Equal(t, 1, writes, "an unchanged poll writes nothing")

	var got octovaultv1alpha1.OctoVault
	require.NoError(t, cl.Get(ctx, key, &got))
	assert.Equal(t, octovaultv1alpha1.OVPhaseSynced, got.Status.Phase)
}
