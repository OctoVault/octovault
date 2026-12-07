package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/octovault/octovault/internal/extsrc/ttlcache"
	"github.com/octovault/octovault/internal/ncp/credentials"
	ncpsm "github.com/octovault/octovault/internal/ncp/secretmanager"
)

func envMap(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestNcpSecretManagerFromEnv(t *testing.T) {

	dir := t.TempDir()
	akf := filepath.Join(dir, "ak")
	skf := filepath.Join(dir, "sk")
	require.NoError(t, os.WriteFile(akf, []byte("AK"), 0o600))
	require.NoError(t, os.WriteFile(skf, []byte("SK"), 0o600))

	cases := []struct {
		name       string
		env        map[string]string
		wantNil    bool
		wantSource credentials.Source
		wantErr    string
		// wantEndpoints 비우면 기본값(kr)만.
		wantEndpoints []string
	}{
		{name: "disabled by default even with keys", env: map[string]string{"NCLOUD_ACCESS_KEY_ID": "a", "NCLOUD_SECRET_KEY": "s"}, wantNil: true},
		{name: "explicitly disabled", env: map[string]string{"NCP_SM_ENABLED": "false"}, wantNil: true},
		{name: "typo is an error, not silently off", env: map[string]string{"NCP_SM_ENABLED": "ture"}, wantErr: "not a boolean"},
		{name: "enabled without credentials", env: map[string]string{"NCP_SM_ENABLED": "true"}, wantErr: credentials.ErrNotConfigured.Error()},
		{name: "env keys", env: map[string]string{"NCP_SM_ENABLED": "true", "NCLOUD_ACCESS_KEY_ID": "a", "NCLOUD_SECRET_KEY": "s"}, wantSource: credentials.SourceEnv},
		{name: "key files", env: map[string]string{"NCP_SM_ENABLED": "1", "NCLOUD_ACCESS_KEY_ID_FILE": akf, "NCLOUD_SECRET_KEY_FILE": skf}, wantSource: credentials.SourceFile},
		{name: "server role opt-in", env: map[string]string{"NCP_SM_ENABLED": "true", "NCP_USE_SERVER_ROLE": "true"}, wantSource: credentials.SourceServerRole},
		{name: "bad server role flag", env: map[string]string{"NCP_SM_ENABLED": "true", "NCP_USE_SERVER_ROLE": "yes please"}, wantErr: "not a boolean"},
		{name: "endpoint URL is not accepted, only names", env: map[string]string{"NCP_SM_ENABLED": "true", "NCLOUD_ACCESS_KEY_ID": "a", "NCLOUD_SECRET_KEY": "s",
			"NCP_SM_ENDPOINT": "https://ocapi-kr.ncloud.com/secretmanager"}, wantErr: "unknown NCP endpoint"},
		{name: "unknown allowed endpoint", env: map[string]string{"NCP_SM_ENABLED": "true", "NCLOUD_ACCESS_KEY_ID": "a", "NCLOUD_SECRET_KEY": "s",
			"NCP_SM_ALLOWED_ENDPOINTS": "kr-global, us"}, wantErr: "unknown NCP endpoint"},
		{name: "default and allowed endpoints", env: map[string]string{"NCP_SM_ENABLED": "true", "NCLOUD_ACCESS_KEY_ID": "a", "NCLOUD_SECRET_KEY": "s",
			"NCP_SM_ENDPOINT": "kr-global", "NCP_SM_ALLOWED_ENDPOINTS": " kr ,,"}, wantSource: credentials.SourceEnv, wantEndpoints: []string{"kr", "kr-global"}},
		{name: "jp is not supported", env: map[string]string{"NCP_SM_ENABLED": "true", "NCLOUD_ACCESS_KEY_ID": "a", "NCLOUD_SECRET_KEY": "s",
			"NCP_SM_ALLOWED_ENDPOINTS": "jp"}, wantErr: "unknown NCP endpoint"},
	}
	for _, tc := range cases {
		p, src, err := ncpSecretManagerFromEnv(envMap(tc.env))
		// assert.Nil 은 nil 포인터를 담은 인터페이스도 nil 로 본다. 컨트롤러는 == nil 로 보므로 똑같이 본다.
		if tc.wantErr != "" {

			require.ErrorContains(t, err, tc.wantErr, tc.name)
			assert.True(t, p == nil, tc.name)
			continue
		}

		require.NoError(t, err, tc.name)
		if tc.wantNil {

			assert.True(t, p == nil, tc.name)
			continue
		}
		require.NotNil(t, p, tc.name)
		assert.Equal(t, tc.wantSource, src, tc.name)
		want := tc.wantEndpoints
		if want == nil {

			want = []string{"kr"}
		}
		assert.Equal(t, want, p.(*ncpsm.Router).Endpoints(), tc.name)
	}
}

// 꺼져 있으면 NCP_SM_ENABLED 만 읽는다. 다른 NCP 설정(예: 잘못된 NCP_CACHE_MAX_ENTRIES)으로 경고를 남기지 않는다.
func TestNcpSecretManagerFromEnv_DisabledReadsOnlyEnabledFlag(t *testing.T) {

	var read []string
	getenv := func(k string) string {

		read = append(read, k)

		return map[string]string{"NCP_CACHE_MAX_ENTRIES": "2e+06", "NCP_SM_ENDPOINT": "http://x"}[k]
	}

	p, _, err := ncpSecretManagerFromEnv(getenv)
	require.NoError(t, err)
	assert.True(t, p == nil)
	assert.Equal(t, []string{"NCP_SM_ENABLED"}, read)
}

func TestCacheMaxEntriesEnv(t *testing.T) {

	const key = "CACHE_MAX"
	for v, want := range map[string]int{
		"":          ttlcache.DefaultMaxEntries,
		"2e+06":     ttlcache.DefaultMaxEntries,
		"500":       500,
		"999999999": maxExternalCacheEntries,
	} {
		assert.Equal(t, want, cacheMaxEntriesEnv(envMap(map[string]string{key: v}), key), v)
	}
}
