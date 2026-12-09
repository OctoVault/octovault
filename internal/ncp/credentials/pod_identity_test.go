package credentials

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/octovault/octovault/internal/apierr"
)

// podIdentityFor 토큰 파일과 엔드포인트로 Pod Identity Credentials 를 만든다. New 를 거친다.
func podIdentityFor(t *testing.T, tokenFile, endpoint string) *Credentials {

	t.Helper()

	c, err := New(Config{Getenv: envOf(map[string]string{
		"NCLOUD_POD_IDENTITY_TOKEN_FILE": tokenFile, "NCLOUD_POD_IDENTITY_API_ENDPOINT": endpoint})})
	require.NoError(t, err)
	require.Equal(t, SourcePodIdentity, c.Source())

	return c
}

// Pod Identity 교환의 실패는 원인으로 나눈다. 엔드포인트가 답하지 않거나 5xx 면 기다리면 풀리는 일시적 실패이고,
// 토큰을 거절했거나(ServiceAccount 가 Service Role 에 연결되지 않음) 토큰 파일이 없거나 응답이 쓸 수 없으면 고쳐야
// 풀리는 영구 실패다. 영구 실패를 일시적으로 보면 Ready=Unknown 으로만 남아 알림이 울리지 않는다.
func TestPodIdentity_ClassifiesExchangeFailuresByCause(t *testing.T) {

	token := writeFile(t, t.TempDir(), "token", "sa-token\n")
	valid := map[string]any{"accessKey": "AK", "secretKey": "SK",
		"expiration": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}

	serve := func(t *testing.T, h http.HandlerFunc) string {
		srv := httptest.NewServer(h)
		t.Cleanup(srv.Close)

		return srv.URL
	}

	// closed 연결을 받지 않는 주소.
	closed := func(t *testing.T) string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		addr := l.Addr().String()
		require.NoError(t, l.Close())

		return "http://" + addr
	}

	cases := []struct {
		name      string
		tokenFile string
		endpoint  func(t *testing.T) string
		temporary bool
		msg       string
	}{
		{name: "rejected token", tokenFile: token, msg: "credential endpoint rejected the Pod Identity token " +
			"(403 Forbidden); check that the ServiceAccount is linked to a Service Role",
			endpoint: func(t *testing.T) string {
				return serve(t, func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusForbidden)
					_, _ = w.Write([]byte(`{"error":"AccessDenied","message":"no role for 10.0.0.7"}`))
				})
			}},
		{name: "endpoint error", tokenFile: token, temporary: true,
			msg: "credential endpoint answered 503 Service Unavailable",
			endpoint: func(t *testing.T) string {
				return serve(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
			}},
		{name: "endpoint down", tokenFile: token, temporary: true, msg: "credential endpoint: " + apierr.MsgNetworkError,
			endpoint: closed},
		{name: "body cut off", tokenFile: token, temporary: true, msg: "credential endpoint: " + apierr.MsgNetworkError,
			endpoint: func(t *testing.T) string {
				return serve(t, func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Length", "1000")
					_, _ = w.Write([]byte(`{"accessKey":"AK"`))
				})
			}},
		{name: "rejection whose body is cut off is still a rejection", tokenFile: token,
			msg: "credential endpoint rejected the Pod Identity token (401 Unauthorized); " +
				"check that the ServiceAccount is linked to a Service Role",
			endpoint: func(t *testing.T) string {
				return serve(t, func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Length", "1000")
					w.WriteHeader(http.StatusUnauthorized)
					_, _ = w.Write([]byte(`{"error":"Unauth`))
				})
			}},
		{name: "unusable answer", tokenFile: token,
			msg: "credential endpoint returned a response without usable credentials",
			endpoint: func(t *testing.T) string {
				return serve(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>")) })
			}},
		{name: "token file missing", tokenFile: filepath.Join(t.TempDir(), "absent"),
			msg: "cannot read the Pod Identity token file or build the request " +
				"(NCLOUD_POD_IDENTITY_TOKEN_FILE, NCLOUD_POD_IDENTITY_API_ENDPOINT)",
			endpoint: func(t *testing.T) string {
				return serve(t, func(http.ResponseWriter, *http.Request) { t.Error("no request expected") })
			}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {

			c := podIdentityFor(t, tc.tokenFile, tc.endpoint(t))

			_, err := c.Key(context.Background())
			require.Error(t, err)
			require.Equal(t, "ncp credentials (PodIdentity): "+tc.msg, err.Error())
			require.Equal(t, tc.temporary, apierr.IsTemporary(err))
			require.NotContains(t, err.Error(), "127.0.0.1", "the endpoint address stays in the log detail")
			require.NotContains(t, err.Error(), "10.0.0.7", "the server's message stays in the log detail")
		})
	}

	// http.Client.Timeout 이 지나면 transport 는 원인 없는 "request canceled" 를 돌려준다. 원인은 요청의 context 다.
	t.Run("timeout", func(t *testing.T) {

		release := make(chan struct{})
		endpoint := serve(t, func(http.ResponseWriter, *http.Request) { <-release })
		t.Cleanup(func() { close(release) })

		c := podIdentityFor(t, token, endpoint)
		c.provider.(*podIdentityProvider).timeout = 50 * time.Millisecond

		_, err := c.Key(context.Background())
		require.Error(t, err)
		require.Equal(t, "ncp credentials (PodIdentity): credential endpoint: "+apierr.MsgTimeout, err.Error())
		require.True(t, apierr.IsTemporary(err))
	})

	// 응답 헤더를 받은 뒤 바디를 기다리다 시간이 다 된 것도 timeout 이다. 시간 제한은 바디를 다 읽을 때까지다.
	t.Run("timeout while reading the body", func(t *testing.T) {

		release := make(chan struct{})
		endpoint := serve(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "1000")
			_, _ = w.Write([]byte(`{"accessKey":"AK"`))
			w.(http.Flusher).Flush()
			<-release
		})
		t.Cleanup(func() { close(release) })

		c := podIdentityFor(t, token, endpoint)
		c.provider.(*podIdentityProvider).timeout = 50 * time.Millisecond

		_, err := c.Key(context.Background())
		require.Error(t, err)
		require.Equal(t, "ncp credentials (PodIdentity): credential endpoint: "+apierr.MsgTimeout, err.Error())
		require.True(t, apierr.IsTemporary(err))
	})

	t.Run("success", func(t *testing.T) {

		var auth string
		endpoint := serve(t, func(w http.ResponseWriter, r *http.Request) {
			auth = r.Header.Get("Authorization")
			_ = json.NewEncoder(w).Encode(valid)
		})

		key, err := podIdentityFor(t, token, endpoint).Key(context.Background())
		require.NoError(t, err)
		require.Equal(t, "AK", key.AccessKey)
		require.Equal(t, "Bearer sa-token", auth)
	})
}
