package signer

import (
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// 기대값은 openssl 로 따로 계산했다:
// printf 'GET /api/v1/secrets\n1700000000000\nAKTEST' | openssl dgst -sha256 -hmac SKTEST -binary | openssl base64 -A
func TestSignature_Golden(t *testing.T) {

	key := Key{AccessKey: "AKTEST", SecretKey: "SKTEST"}

	cases := []struct {
		name, method, uri, want string
	}{
		{"list", http.MethodGet, "/api/v1/secrets", "Nxjx0bnhlFp7Bq5YsMkLcihRrDln96pJ1zGG7HagyMg="},
		{"ocapi prefix", http.MethodGet, "/secretmanager/api/v1/secrets/abc123/values",
			"wa63/HgOrDL8c0bgLTJnNBWpYvbuiRF168FYvaIfT50="},
		{"query", http.MethodGet, "/api/v1/secrets?pageNo=2", "yFasnzmn+QdrIccgSLyWQ9ruZZUaC9Os4XKvDxxyUJI="},
	}
	for _, tc := range cases {
		require.Equal(t, tc.want, key.Signature(tc.method, tc.uri, "1700000000000"), tc.name)
	}
}

// 서명 대상은 호스트를 뺀 경로 전체다. 엔드포인트의 경로 접두사(/secretmanager)와 쿼리가 들어가야 한다.
func TestSign_UsesFullRequestURI(t *testing.T) {

	req, err := http.NewRequest(http.MethodGet,
		"https://ocapi-kr.ncloud.com/secretmanager/api/v1/secrets/abc123/values", nil)
	require.NoError(t, err)

	key := Key{AccessKey: "AKTEST", SecretKey: "SKTEST"}
	Sign(req, key, time.UnixMilli(1700000000000))

	require.Equal(t, "1700000000000", req.Header.Get(HeaderTimestamp))
	require.Equal(t, "AKTEST", req.Header.Get(HeaderAccessKey))
	require.Equal(t, "wa63/HgOrDL8c0bgLTJnNBWpYvbuiRF168FYvaIfT50=", req.Header.Get(HeaderSignature))
}

func TestKey_Valid(t *testing.T) {
	require.True(t, Key{AccessKey: "a", SecretKey: "s"}.Valid())
	require.False(t, Key{AccessKey: "a"}.Valid())
	require.False(t, Key{SecretKey: "s"}.Valid())
}
