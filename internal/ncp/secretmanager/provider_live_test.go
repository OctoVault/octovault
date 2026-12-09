//go:build ncp_live

package ncpsm

import (
	"context"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/octovault/octovault/internal/extsrc"
	"github.com/octovault/octovault/internal/extsrc/jsonkey"
	"github.com/octovault/octovault/internal/ncp/credentials"
)

// TestLive_Fetch 실제 NCP 에 요청한다. 기본 빌드에서는 빠진다.
//
//	NCLOUD_ACCESS_KEY_ID=... NCLOUD_SECRET_KEY=... NCP_LIVE_SECRET_ID=<secretId> \
//	  go test -tags ncp_live -run TestLive -v ./internal/ncp/secretmanager/
//
// NCP_LIVE_JSON_KEY(선택), NCP_LIVE_SECRET_NAME(선택, 이름으로 찾은 시크릿이 NCP_LIVE_SECRET_ID 와 같은지
// 확인)을 줄 수 있다.
// 값은 출력하지 않고 길이만 출력한다.
func TestLive_Fetch(t *testing.T) {

	id := os.Getenv("NCP_LIVE_SECRET_ID")
	if id == "" {

		t.Skip("NCP_LIVE_SECRET_ID not set")
	}

	creds, err := credentials.New(credentials.Config{})
	require.NoError(t, err)

	p, err := New(Endpoint, creds)
	require.NoError(t, err)

	v, err := p.Fetch(context.Background(), extsrc.Ref{Name: id})
	require.NoError(t, err)
	require.NotEmpty(t, v.Data)
	require.NotEmpty(t, v.VersionID)
	t.Logf("source=%s stage=%v version=%s value length=%d", creds.Source(), v.VersionStages, v.VersionID, len(v.Data))

	if name := os.Getenv("NCP_LIVE_SECRET_NAME"); name != "" {

		byName, err := p.Fetch(context.Background(), extsrc.Ref{Name: name})
		require.NoError(t, err)
		require.Equal(t, v.Data, byName.Data)
		require.Equal(t, v.VersionID, byName.VersionID)
		t.Logf("name=%q resolves to the same secret", name)
	}

	if k := os.Getenv("NCP_LIVE_JSON_KEY"); k != "" {

		out, err := jsonkey.Extract(v.Data, k)
		require.NoError(t, err)
		t.Logf("jsonKey=%q value length=%d", k, len(out))
	}
}
