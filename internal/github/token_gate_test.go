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
	require.True(t, IsAccessDenied(err), "got %v", err)
	require.Len(t, stub.requests, 1)

	require.True(t, IsAccessDenied(checkErr(c.CheckAccess(context.Background(), "github.com/acme", "revoked"))))
	_, _, err = f.Fetch(context.Background(), src, "revoked")
	require.True(t, IsAccessDenied(err), "got %v", err)
	require.Len(t, stub.requests, 1, "the rejected token is not sent again")

	require.NoError(t, checkErr(c.CheckAccess(context.Background(), "github.com/acme", "rotated")))
	require.Greater(t, len(stub.requests), 1, "another token is not affected")

	sent := len(stub.requests)
	now = now.Add(RejectedTokenTTL)
	_, _, _ = f.Fetch(context.Background(), src, "revoked")
	require.Greater(t, len(stub.requests), sent, "the token is tried again after the TTL")
}
