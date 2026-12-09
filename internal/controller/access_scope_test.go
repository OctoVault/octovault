package controller

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
	ghclient "github.com/octovault/octovault/internal/github"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

// public 저장소로 제한된 토큰은 Ready 로 두되, 이유와 경고 이벤트로 알려야 한다.

type fixedChecker struct {
	result ghclient.AccessResult
}

func (c fixedChecker) CheckAccess(ctx context.Context, org, pwd string) (ghclient.AccessResult, error) {
	return c.result, nil
}

func TestOctoRepository_PublicOnlyToken_IsFlagged(t *testing.T) {

	ctx := context.Background()
	fx := newFixture(t,
		withoutOctoVault(),
		withOrganization("github.com/octovault"),
		withChecker(fixedChecker{result: ghclient.AccessResult{LimitedToPublic: true}}),
	)
	cl, r := fx.cl, fx.repo

	_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: "orepo"}})
	require.NoError(t, err)

	var got octovaultv1alpha1.OctoRepository
	require.NoError(t, cl.Get(ctx, client.ObjectKey{Name: "orepo"}, &got))
	assert.Equal(t, octovaultv1alpha1.OctoRepoPhaseSynced, got.Status.Phase)

	ready := meta.FindStatusCondition(got.Status.Conditions, CondReady)
	require.NotNil(t, ready)
	assert.Equal(t, metav1.ConditionTrue, ready.Status)
	assert.Equal(t, "AccessibleLimitedToPublic", ready.Reason)
	assert.Contains(t, got.Status.Message, `lacks the "repo" scope`)

	assert.Positive(t, countEvents(drainEvents(r.Recorder), "Warning AccessibleLimitedToPublic"),
		"a Warning event must be emitted")
}
