//go:build ncp_live

package ncpsm

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/octovault/octovault/internal/ncp/credentials"
)

// TestLive_GetSecret 실제 NCP 에 요청한다. 기본 빌드에서는 빠진다.
//
//	NCLOUD_ACCESS_KEY_ID=... NCLOUD_SECRET_KEY=... NCP_LIVE_SECRET_ID=<secretId> \
//	  go test -tags ncp_live -run TestLive -v ./internal/ncp/secretmanager/
//
// NCP_LIVE_ENDPOINT(기본 DefaultEndpoint), NCP_LIVE_JSON_KEY(선택), NCP_LIVE_SECRET_NAME(선택, 이름으로
// 찾은 ID 가 NCP_LIVE_SECRET_ID 와 같은지 확인)을 줄 수 있다.
// 값은 출력하지 않고 길이만 출력한다.
func TestLive_GetSecret(t *testing.T) {

	id := os.Getenv("NCP_LIVE_SECRET_ID")
	if id == "" {

		t.Skip("NCP_LIVE_SECRET_ID not set")
	}

	creds, err := credentials.New(credentials.Config{})
	require.NoError(t, err)

	endpoint := os.Getenv("NCP_LIVE_ENDPOINT")
	if endpoint == "" {

		endpoint = DefaultEndpoint
	}

	p, err := New(endpoint, creds)
	require.NoError(t, err)

	v, meta, err := p.GetSecret(context.Background(), id, "")
	require.NoError(t, err)
	require.NotEmpty(t, v)
	require.NotEmpty(t, meta.VersionID)
	t.Logf("source=%s stage=%s version=%s value length=%d", creds.Source(), meta.Stage, meta.VersionID, len(v))

	if name := os.Getenv("NCP_LIVE_SECRET_NAME"); name != "" {

		byName, nameMeta, err := p.GetSecret(context.Background(), name, "")
		require.NoError(t, err)
		require.Equal(t, v, byName)
		require.Equal(t, meta.VersionID, nameMeta.VersionID)
		t.Logf("name=%q resolves to the same secret", name)
	}

	if k := os.Getenv("NCP_LIVE_JSON_KEY"); k != "" {

		out, err := p.ExtractJSONKey(v, k)
		require.NoError(t, err)
		t.Logf("jsonKey=%q value length=%d", k, len(out))
	}
}

// TestLive_KREndpoints 한국 리전의 두 엔드포인트(kr, kr-global)를 실제로 호출한다. 기본 빌드에서는 빠진다.
// NCP_LIVE_SECRET_ID 는 ENABLE 상태인 시크릿의 ID 나 이름이어야 한다.
//
//	NCLOUD_ACCESS_KEY_ID=... NCLOUD_SECRET_KEY=... NCP_LIVE_SECRET_ID=<secretId> \
//	  go test -tags ncp_live -run TestLive_KREndpoints -v ./internal/ncp/secretmanager/
//
// 엔드포인트마다 목록 API(서명, 경로, 응답 형태)가 통과하는지 확인하고, NCP_LIVE_SECRET_ID 를 그 엔드포인트에서
// 읽어 본다. 시크릿은 KMS 키 격리 유형에 맞는 엔드포인트에서만 보이므로, 한쪽에서는 읽히고 다른 쪽에서는
// 오류 코드만 기록된다. 값은 출력하지 않는다.
func TestLive_KREndpoints(t *testing.T) {

	id := os.Getenv("NCP_LIVE_SECRET_ID")
	if id == "" {

		t.Skip("NCP_LIVE_SECRET_ID not set")
	}

	creds, err := credentials.New(credentials.Config{})
	require.NoError(t, err)

	r, err := NewRouter(RouterConfig{Default: EndpointKR, Allowed: []string{EndpointKRGlobal}}, creds)
	require.NoError(t, err)

	readable := 0
	for _, name := range []string{EndpointKR, EndpointKRGlobal} {
		names, err := r.providers[name].listNames(context.Background())
		require.NoError(t, err, "list secrets at %s", name)
		t.Logf("endpoint=%s url=%s list ok: %d named secrets", name, endpointURLs[name], len(names))

		_, meta, err := r.GetSecret(context.Background(), SecretRef{Endpoint: name, Secret: id})
		var apiErr *APIError
		switch {
		case err == nil:
			readable++
			t.Logf("endpoint=%s secret readable (version=%s)", name, meta.VersionID)
		case errors.As(err, &apiErr):
			// 키 격리 유형이 맞지 않으면 4xx 가 온다(kr-global 은 HTTP 400 errorCode=500001 로 실측). 서버 오류,
			// throttling, 권한 없음, 인증 실패는 엔드포인트가 제대로 답하지 못한 것이므로 실패로 본다.
			require.False(t, apiErr.Temporary() || apiErr.AuthenticationFailed() || isPermissionCode(apiErr.Code),
				"endpoint=%s: %v", name, err)
			t.Logf("endpoint=%s secret not readable: HTTP %d errorCode=%s", name, apiErr.HTTPStatus, apiErr.Code)
		case isName(id) && strings.Contains(err.Error(), "no secret named"):
			// NCP_LIVE_SECRET_ID 에 이름을 줬고 이 엔드포인트의 목록에 없다.
			t.Logf("endpoint=%s secret not readable: not in this endpoint's list", name)
		default:
			t.Fatalf("endpoint=%s: %v", name, err)
		}
	}
	require.Equal(t, 1, readable, "the secret should be readable at exactly one KR endpoint")
}
