package config

import (
	"flag"
	"io"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/octovault/octovault/internal/ttlcache"
)

// parseFlags args 를 BindFlags 로 등록한 플래그로 읽는다.
func parseFlags(t *testing.T, args ...string) *Flags {

	t.Helper()
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	f := BindFlags(fs)
	require.NoError(t, fs.Parse(args))

	return f
}

// 명령줄에 준 --max-workers 가 MAX_WORKERS 보다, MAX_WORKERS 가 플래그 기본값보다 앞선다.
func TestResolve_Workers(t *testing.T) {

	cases := []struct {
		name      string
		env       int
		args      []string
		want      int
		wantError string
	}{
		{name: "default", want: 1},
		{name: "env", env: 4, want: 4},
		{name: "flag", args: []string{"--max-workers=3"}, want: 3},
		{name: "given flag wins over env", env: 4, args: []string{"--max-workers=2"}, want: 2},
		{name: "given flag equal to the default still wins", env: 4, args: []string{"--max-workers=1"}, want: 1},
		{name: "zero flag", args: []string{"--max-workers=0"}, wantError: "--max-workers=0"},
		{name: "negative flag", env: 4, args: []string{"--max-workers=-3"}, wantError: "--max-workers=-3"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {

			got, err := parseFlags(t, tc.args...).Resolve(Config{MaxWorkers: tc.env})
			if tc.wantError != "" {

				assert.ErrorContains(t, err, tc.wantError)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.want, got.MaxWorkers)
		})
	}
}

// 보안을 강화하는 설정은 플래그와 환경 변수 중 하나만 켜도 켜지고, 한쪽이 다른 쪽을 끄지 못한다(fail-closed).
func TestResolve_SecurityTogglesFailClosed(t *testing.T) {

	cases := []struct {
		name string
		env  bool
		args []string
		want bool
	}{
		{name: "off", want: false},
		{name: "env", env: true, want: true},
		{name: "flag", args: []string{"--require-allowed-namespaces", "--require-external-secret-allowlist"}, want: true},
		{name: "flag false cannot turn env off", env: true,
			args: []string{"--require-allowed-namespaces=false", "--require-external-secret-allowlist=false"}, want: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {

			got, err := parseFlags(t, tc.args...).Resolve(Config{
				RequireAllowedNamespaces: tc.env, RequireExternalSecretAllowlist: tc.env,
			})
			require.NoError(t, err)
			assert.Equal(t, tc.want, got.RequireAllowedNamespaces)
			assert.Equal(t, tc.want, got.RequireExternalSecretAllowlist)
		})
	}
}

// Resolve 는 플래그와 합치는 값만 바꾸고 나머지 설정은 그대로 둔다.
func TestResolve_KeepsTheRest(t *testing.T) {

	c, err := Load(func(k string) string {
		return map[string]string{"GIT_REF": "develop", "AWS_SM_TTL": "5m", "NCP_SM_ENABLED": "true"}[k]
	})
	require.NoError(t, err)

	got, err := parseFlags(t).Resolve(c)
	require.NoError(t, err)

	want := c
	want.MaxWorkers = 1
	assert.Equal(t, want, got)
}

// 외부 소스 캐시 설정은 config 가 ttlcache.Config 로 만든다. provider 를 만드는 곳마다 따로 옮겨 적지 않는다.
func TestCacheConfigs(t *testing.T) {

	c, err := Load(func(k string) string {
		return map[string]string{
			"AWS_SM_TTL": "2m", "AWS_PS_TTL": "3m", "AWS_CACHE_MAX_ENTRIES": "50",
			"NCP_SM_ENABLED": "true", "NCP_SM_TTL": "4m", "NCP_CACHE_MAX_ENTRIES": "60",
		}[k]
	})
	require.NoError(t, err)

	assert.Equal(t, ttlcache.Config{TTL: 2 * time.Minute, MaxEntries: 50}, c.AWS.SMCache())
	assert.Equal(t, ttlcache.Config{TTL: 3 * time.Minute, MaxEntries: 50}, c.AWS.PSCache())
	assert.Equal(t, ttlcache.Config{TTL: 4 * time.Minute, MaxEntries: 60}, c.NCP.Cache())
}
