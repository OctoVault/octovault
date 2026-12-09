package apierr

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTransport_SummaryIsStable(t *testing.T) {

	dial := func(ip string) error {
		return &net.OpError{Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: net.ParseIP(ip), Port: 443},
			Err: errors.New("connection refused")}
	}

	a, b := Transport(dial("140.82.112.5")), Transport(dial("140.82.112.6"))
	assert.Equal(t, a.Error(), b.Error(), "the summary must not depend on the address")
	assert.Equal(t, "network error", a.Error())
	assert.Contains(t, Detail(a), "140.82.112.5", "the address stays available for logs")
	assert.True(t, IsTemporary(fmt.Errorf("wrapped: %w", a)))

	assert.Equal(t, "timeout", Transport(fmt.Errorf("get: %w", context.DeadlineExceeded)).Error())
}

// 응답을 받지 못한 실패는 원인으로 나눈다. 설정을 고쳐야 풀리는 원인(인증서를 검증할 수 없음, 없는 호스트)은
// 영구 실패다. 일시적으로 보면 원인이 계속되는 동안 Ready=Unknown 으로만 남아 Ready=False 알림이 울리지 않는다.
func TestTransport_ClassifiesByCause(t *testing.T) {

	// 실제 TLS 핸드셰이크의 에러 모양을 쓴다. 테스트 서버의 인증서는 이 클라이언트가 신뢰하지 않는 CA 가 서명했다.
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	_, tlsErr := (&http.Client{}).Get(srv.URL)
	require.Error(t, tlsErr)

	lookup := func(dnsErr *net.DNSError) error {
		return &url.Error{Op: "Get", URL: "https://ghe.example.invalid/api/v3",
			Err: &net.OpError{Op: "dial", Net: "tcp", Err: dnsErr}}
	}

	cases := []struct {
		name      string
		err       error
		msg       string
		temporary bool
	}{
		{name: "unknown certificate authority", err: tlsErr, msg: MsgTLSVerification},
		{name: "host does not exist", msg: MsgHostNotFound,
			err: lookup(&net.DNSError{Err: "no such host", Name: "ghe.example.invalid", IsNotFound: true})},
		{name: "DNS server did not answer", msg: MsgNetworkError, temporary: true,
			err: lookup(&net.DNSError{Err: "server misbehaving", Name: "ghe.example.com", IsTemporary: true})},
		{name: "DNS timeout", msg: MsgTimeout, temporary: true,
			err: lookup(&net.DNSError{Err: "i/o timeout", Name: "ghe.example.com", IsTimeout: true})},
		{name: "connection refused", msg: MsgNetworkError, temporary: true,
			err: &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}},
		{name: "deadline", msg: MsgTimeout, temporary: true, err: context.DeadlineExceeded},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {

			got := Transport(tc.err)
			assert.Equal(t, tc.msg, got.Error())
			assert.Equal(t, tc.temporary, IsTemporary(got))
			assert.ErrorIs(t, got, tc.err, "the original error stays in the chain for logs")
		})
	}
}

// 여러 에러를 묶은 것(errors.Join)은 갈래마다 원본을 남긴다. 첫 갈래만 남기면 나머지 실패의 원인이 로그에서 사라진다.
func TestDetail_JoinedErrorsKeepEveryCause(t *testing.T) {

	a := Transport(errors.New("dial tcp 10.0.0.1:443"))
	b := Transport(errors.New("dial tcp 10.0.0.2:443"))
	joined := fmt.Errorf("cleanup: %w", errors.Join(a, errors.New("plain"), b))

	assert.Equal(t, "dial tcp 10.0.0.1:443; dial tcp 10.0.0.2:443", Detail(joined))
	assert.Equal(t, "dial tcp 10.0.0.1:443", Detail(fmt.Errorf("one: %w", a)))
	assert.Empty(t, Detail(errors.Join(errors.New("plain"))))
}

// 분류한 실패에 출처를 붙여 다시 감싼 *Error 는 가장 안쪽 *Error 의 원본을 남긴다. 안쪽의 요약을 원본으로 보면
// 로그에 요약만 두 번 남고 provider 가 보낸 문구(왜 거절했는지)가 사라진다.
func TestDetail_NestedErrorKeepsTheInnermostCause(t *testing.T) {

	inner := New("credential endpoint rejected the token (403 Forbidden)",
		errors.New("AccessDenied: no role for 10.0.0.7"))
	outer := &Error{Msg: "ncp credentials: " + inner.Msg, Err: inner}

	assert.Equal(t, "AccessDenied: no role for 10.0.0.7", Detail(outer))
	assert.Equal(t, "AccessDenied: no role for 10.0.0.7", Detail(New("x", fmt.Errorf("source: %w", outer))))
	assert.Equal(t, "get: plain", Detail(New("x", fmt.Errorf("get: %w", errors.New("plain")))),
		"an original without *Error inside is kept as written")
	assert.Equal(t, "x", New("x", inner).Error(), "the summary is unchanged")
}

func TestTemporaryStatus(t *testing.T) {

	for code, want := range map[int]bool{400: false, 401: false, 403: false, 404: false, 408: true, 429: true,
		500: true, 503: true} {
		assert.Equal(t, want, TemporaryStatus(code), code)
	}

	assert.Equal(t, "503 Service Unavailable", StatusMessage(503))
}

func TestNew_IsPermanent(t *testing.T) {

	err := New("AccessDeniedException: not authorized", errors.New("RequestID: 1234"))
	assert.False(t, IsTemporary(err))
	assert.Equal(t, "AccessDeniedException: not authorized", err.Error())
	assert.Equal(t, "RequestID: 1234", Detail(err))
	assert.Empty(t, Detail(errors.New("plain")))
}
