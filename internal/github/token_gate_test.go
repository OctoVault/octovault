package github

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// 401 은 토큰에 대한 판정이다. 한 클라이언트가 받으면 같은 TokenGate 를 쓰는 다른 클라이언트도 RejectedTokenTTL
// 동안 그 토큰으로 GitHub 를 부르지 않는다. 다른 토큰(Secret 을 고친 경우)은 바로 쓰인다.
func TestTokenGate_SharesRejectedToken(t *testing.T) {

	now := time.Unix(1_700_000_000, 0)
	gate := NewTokenGate(func() time.Time { return now })

	stub := &stubRT{t: t}
	stub.handler = func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("Authorization") == "Bearer revoked" {

			return jsonResp(http.StatusUnauthorized, map[string]any{"message": "Bad credentials"}), nil
		}

		return jsonResp(http.StatusOK, []any{}), nil
	}
	hc := &http.Client{Transport: stub}

	f := NewFetcher(Options{HTTPClient: hc, TokenGate: gate})
	c := NewAccessChecker(AccessOptions{HTTPClient: hc, TokenGate: gate})
	src := mustContentRef(t, ContentSpec{Organization: "github.com/acme", Repository: "repo", Path: "values.yaml"})

	_, _, err := f.Fetch(context.Background(), src, "revoked")
	require.ErrorAs(t, err, new(*AccessDeniedError), "got %v", err)
	require.Len(t, stub.requests, 1)

	require.ErrorAs(t, checkErr(c.CheckAccess(context.Background(), "github.com/acme", "revoked")),
		new(*AccessDeniedError))
	_, _, err = f.Fetch(context.Background(), src, "revoked")
	require.ErrorAs(t, err, new(*AccessDeniedError), "got %v", err)
	require.Len(t, stub.requests, 1, "the rejected token is not sent again")

	require.NoError(t, checkErr(c.CheckAccess(context.Background(), "github.com/acme", "rotated")))
	require.Greater(t, len(stub.requests), 1, "another token is not affected")

	sent := len(stub.requests)
	now = now.Add(RejectedTokenTTL)
	_, _, _ = f.Fetch(context.Background(), src, "revoked")
	require.Greater(t, len(stub.requests), sent, "the token is tried again after the TTL")
}

// 토큰이 유효한지는 TokenGate 한 곳이 정한다. 다른 클라이언트가 401 을 받았거나 토큰이 rate limit 대기 중이면, 캐시에
// 남은 성공으로 접근 가능하다고 보고하지 않는다. 그러지 않으면 OctoVault 가 모두 401 로 실패하는 동안에도
// OctoRepository 는 GIT_CRED_TTL 내내 접근 가능하다고 보고한다. 게이트가 막는 동안 요청은 나가지 않는다.
func TestAccessChecker_CachedSuccessYieldsToTokenGate(t *testing.T) {

	now := time.Unix(1_700_000_000, 0)
	gate := NewTokenGate(func() time.Time { return now })
	stub := &stubRT{t: t}
	stub.handler = func(*http.Request) (*http.Response, error) {
		return jsonResp(http.StatusOK, []any{}), nil
	}
	c := NewAccessChecker(AccessOptions{HTTPClient: &http.Client{Transport: stub}, TokenGate: gate})
	check := func(token string) error {
		return checkErr(c.CheckAccess(context.Background(), "github.com/acme", token))
	}

	require.NoError(t, check("revoked"))
	require.NoError(t, check("limited"))
	sent := len(stub.requests)

	require.Nil(t, observeOn(gate, "revoked", jsonResp(http.StatusUnauthorized, nil)))
	err := check("revoked")
	require.ErrorAs(t, err, new(*AccessDeniedError), "got %v", err)

	require.NotNil(t, observeOn(gate, "limited", secondaryLimited()))
	_, limited := RetryAfterFor(check("limited"))
	require.True(t, limited)
	require.Equal(t, sent, len(stub.requests), "the gate refuses without sending")

	// 대기가 끝나면 다시 확인한다.
	now = now.Add(SecondaryRateLimitBackoff)
	require.NoError(t, check("limited"))
	require.Greater(t, len(stub.requests), sent)
}
