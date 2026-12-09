package httpbody

import (
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

type body struct {
	io.Reader
	closed bool
}

func (b *body) Close() error {

	b.closed = true

	return nil
}

// 작은 바디는 끝까지 읽어 커넥션을 돌려주고, MaxDrainBytes 를 넘는 바디는 그만큼만 읽고 닫는다.
func TestDrainAndClose(t *testing.T) {

	small := &body{Reader: strings.NewReader("rest of the body")}
	DrainAndClose(small)
	require.True(t, small.closed)
	n, _ := small.Read(make([]byte, 1))
	require.Zero(t, n, "a small body is read to the end")

	r := strings.NewReader(strings.Repeat("x", MaxDrainBytes+10))
	large := &body{Reader: r}
	DrainAndClose(large)
	require.True(t, large.closed)
	require.Equal(t, 10, r.Len(), "at most MaxDrainBytes are read")
}
