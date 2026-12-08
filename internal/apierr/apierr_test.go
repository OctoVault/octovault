package apierr

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestTransport_SummaryIsStable(t *testing.T) {

	dial := func(ip string) error {
		return &net.OpError{Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: net.ParseIP(ip), Port: 443}, Err: errors.New("connection refused")}
	}

	a, b := Transport(dial("140.82.112.5")), Transport(dial("140.82.112.6"))
	assert.Equal(t, a.Error(), b.Error(), "the summary must not depend on the address")
	assert.Equal(t, "network error", a.Error())
	assert.Contains(t, Detail(a), "140.82.112.5", "the address stays available for logs")
	assert.True(t, IsTemporary(fmt.Errorf("wrapped: %w", a)))

	assert.Equal(t, "timeout", Transport(fmt.Errorf("get: %w", context.DeadlineExceeded)).Error())
}

func TestTemporaryStatus(t *testing.T) {

	for code, want := range map[int]bool{400: false, 401: false, 403: false, 404: false, 408: true, 429: true, 500: true, 503: true} {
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
