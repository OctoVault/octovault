package github

import (
	"context"
	"errors"
	"net"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/octovault/octovault/internal/apierr"
)

// GitHub 에 닿지 못한 실패는 시도마다 접속한 주소가 달라도 같은 문구여야 한다. 문구는 OctoVault 의 status 로
// 가므로, 달라지면 장애가 이어지는 동안 poll 마다 status 를 다시 쓰고 Warning 이벤트를 새로 남긴다.
func TestFetcher_TransportFailure_HasStableMessage(t *testing.T) {

	ips := []string{"140.82.112.6", "140.82.121.4"}
	stub := &stubRT{t: t}
	stub.handler = func(*http.Request) (*http.Response, error) {

		ip := ips[(len(stub.requests)-1)%len(ips)]

		return nil, &net.OpError{Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: net.ParseIP(ip), Port: 443}, Err: errors.New("connection refused")}
	}
	f := NewFetcher(Options{HTTPClient: &http.Client{Transport: stub}})
	src := mustContentRef(t, ContentSpec{Organization: "github.com/acme", Repository: "repo", Path: "values.yaml"})

	_, _, _, first := f.Fetch(context.Background(), src, "tok")
	_, _, _, second := f.Fetch(context.Background(), src, "tok")

	require.Error(t, first)
	require.Equal(t, first.Error(), second.Error())
	require.NotContains(t, first.Error(), "140.82.")
	require.True(t, apierr.IsTemporary(first))
	require.Contains(t, apierr.Detail(first), "140.82.112.6", "the address stays available for logs")
}
