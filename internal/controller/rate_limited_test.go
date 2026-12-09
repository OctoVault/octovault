package controller

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
	ghclient "github.com/octovault/octovault/internal/github"
)

// GitHub rate limit 은 두 컨트롤러에서 같은 실패다: RateLimited, 일시적(Ready=Unknown), 백오프 없이 리셋 시각에
// 다시 본다(TerminalError + retryAfter). 원인(RateLimitError)은 errors.As 로 볼 수 있다. status 문구는 그대로다.
func TestRateLimited_SameFailureInBothControllers(t *testing.T) {

	ctx := context.Background()
	limit := &ghclient.RateLimitError{StatusCode: 403, Kind: "primary", RetryAfter: 7 * time.Minute,
		Until: time.Date(2026, 12, 8, 13, 0, 0, 0, time.UTC)}

	_, _, ovErr := (&OctoVaultReconciler{Git: failingFetcher{err: limit}}).tryFetch(ctx, repoAccess{})
	_, repoErr := (&OctoRepositoryReconciler{Checker: failingChecker{err: limit}}).checkAccess(ctx,
		&octovaultv1alpha1.OctoRepository{}, "pwd")

	for name, tc := range map[string]struct {
		err error
		msg string
	}{
		"OctoVault":      {ovErr, "github rate limit: " + limit.Error()},
		"OctoRepository": {repoErr, limit.Error()},
	} {

		f := failureOf(t, tc.err)
		assert.Equal(t, octovaultv1alpha1.ReasonRateLimited, f.reason, name)
		assert.Equal(t, tc.msg, f.msg, name)
		assert.True(t, f.temporary, name)
		assert.Equal(t, 7*time.Minute, f.retryAfter, name)
		assert.ErrorIs(t, tc.err, reconcile.TerminalError(nil), "%s: waits for the reset instead of backing off", name)

		got, ok := errors.AsType[*ghclient.RateLimitError](tc.err)
		require.True(t, ok, "%s: the cause stays inspectable", name)
		assert.Same(t, limit, got, name)
	}
}

// 같은 토큰의 차례를 기다리다 보내지 않은 GitHub 요청(ErrTokenBusy)은 두 컨트롤러에서 같다: GitHub 나 대상에 대해
// 알게 된 것이 없으므로 상태에 남기지 않고(Ready 를 바꾸지 않는다), 백오프로 늘리지 않고 ErrorRetryBaseInterval 뒤에
// 다시 본다. RateLimited 가 아니다. GitHub 는 이 토큰을 제한하지 않았다.
func TestTokenBusy_SilentShortRetryInBothControllers(t *testing.T) {

	ctx := context.Background()
	busy := fmt.Errorf("commit lookup: %w", ghclient.ErrTokenBusy)

	_, _, ovErr := (&OctoVaultReconciler{Git: failingFetcher{err: busy}}).tryFetch(ctx, repoAccess{})
	_, repoErr := (&OctoRepositoryReconciler{Checker: failingChecker{err: ghclient.ErrTokenBusy}}).checkAccess(ctx,
		&octovaultv1alpha1.OctoRepository{}, "pwd")

	for name, err := range map[string]error{"OctoVault": ovErr, "OctoRepository": repoErr} {

		var recorded []*syncFailure
		res, settled := settle(ctx, ctrl.Result{}, err, time.Hour,
			recordOnly(func(f *syncFailure) { recorded = append(recorded, f) }))

		require.NoError(t, settled, "%s: not returned as an error (no backoff, no error log)", name)
		assert.Empty(t, recorded, "%s: the status is left as it was", name)
		assertRequeueAfter(t, ErrorRetryBaseInterval, res.RequeueAfter, name)
		assert.ErrorIs(t, err, ghclient.ErrTokenBusy, "%s: the cause stays inspectable", name)
	}
}
