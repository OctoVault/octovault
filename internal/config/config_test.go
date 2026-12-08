package config

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/octovault/octovault/internal/extsrc/ttlcache"
	"github.com/octovault/octovault/internal/github"
)

func envMap(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestLoad_Defaults(t *testing.T) {

	c, err := Load(envMap(nil))
	require.NoError(t, err)

	assert.Equal(t, Config{
		Git: Git{CredTTL: github.DefaultAccessTTL},
		AWS: AWS{
			SMTTL: DefaultExternalCacheTTL, PSTTL: DefaultExternalCacheTTL, CacheMaxEntries: ttlcache.DefaultMaxEntries,
		},
	}, c)
}

func TestLoad_Values(t *testing.T) {

	c, err := Load(envMap(map[string]string{
		"MAX_WORKERS":                       " 4 ",
		"REQUIRE_ALLOWED_NAMESPACES":        "TRUE",
		"REQUIRE_EXTERNAL_SECRET_ALLOWLIST": "1",
		"GIT_API_URL":                       "https://ghe.example.com/api/v3",
		"GIT_REF":                           "main",
		"GIT_CRED_TTL":                      "2m",
		"GIT_REVISION_FROM_COMMIT":          "true",
		"AWS_REGION":                        "ap-northeast-2",
		"AWS_SM_TTL":                        "3m",
		"AWS_PS_TTL":                        "90s",
		"AWS_CACHE_MAX_ENTRIES":             "4096",
		"NCP_SM_ENABLED":                    "true",
		"NCP_SM_TTL":                        "5m",
		"NCP_CACHE_MAX_ENTRIES":             "10",
		"NCP_USE_SERVER_ROLE":               "false",
		"NCLOUD_ACCESS_KEY_ID_FILE":         "/keys/ak",
		"NCLOUD_SECRET_KEY_FILE":            "/keys/sk",
	}))
	require.NoError(t, err)

	assert.Equal(t, Config{
		MaxWorkers:                     4,
		RequireAllowedNamespaces:       true,
		RequireExternalSecretAllowlist: true,
		Git: Git{
			APIURL: "https://ghe.example.com/api/v3", Ref: "main", CredTTL: 2 * time.Minute, RevisionFromCommit: true,
		},
		AWS: AWS{
			Region: "ap-northeast-2", SMTTL: 3 * time.Minute, PSTTL: 90 * time.Second, CacheMaxEntries: 4096,
		},
		NCP: NCP{Enabled: true, TTL: 5 * time.Minute, CacheMaxEntries: 10,
			AccessKeyFile: "/keys/ak", SecretKeyFile: "/keys/sk"},
	}, c)
}

// 해석할 수 없는 값은 기본값으로 바꾸지 않고 시작을 막는다. 잘못된 값은 한 번에 모두 알린다.
func TestLoad_RejectsWhatItCannotRead(t *testing.T) {

	bad := map[string]string{
		"MAX_WORKERS":                "four",
		"REQUIRE_ALLOWED_NAMESPACES": "yes",
		"GIT_CRED_TTL":               "0s",
		"GIT_REVISION_FROM_COMMIT":   "on",
		"AWS_SM_TTL":                 "30",
		"AWS_PS_TTL":                 "-1m",
		"AWS_CACHE_MAX_ENTRIES":      "2e+06",
		"NCP_SM_ENABLED":             "true",
		"NCP_CACHE_MAX_ENTRIES":      "999999999",
		"NCP_USE_SERVER_ROLE":        "yes please",
	}
	_, err := Load(envMap(bad))
	require.Error(t, err)
	for key := range bad {
		if key == "NCP_SM_ENABLED" {

			continue
		}

		assert.Contains(t, err.Error(), key+"=", key)
	}
	assert.Contains(t, err.Error(), "at most 100000")

	_, err = Load(envMap(map[string]string{"NCP_SM_ENABLED": "ture"}))
	assert.ErrorContains(t, err, "is not a boolean", "a typo must not turn NCP off silently")
}

// NCP 를 켜지 않았으면 NCP 설정은 읽지 않는다. 쓰지 않는 설정 때문에 시작을 막지 않는다.
func TestLoad_NCPDisabledIgnoresItsSettings(t *testing.T) {

	var read []string
	getenv := func(k string) string {

		read = append(read, k)

		return map[string]string{"NCP_CACHE_MAX_ENTRIES": "2e+06", "NCP_SM_TTL": "bogus"}[k]
	}

	c, err := Load(getenv)
	require.NoError(t, err)
	assert.False(t, c.NCP.Enabled)
	for _, k := range read {

		assert.False(t, strings.HasPrefix(k, "NCP_") && k != "NCP_SM_ENABLED", "read %s", k)
	}
}

func TestRemovedSet(t *testing.T) {

	assert.Empty(t, RemovedSet(envMap(map[string]string{"GIT_SCHEMA_FILE": " "})))
	set := RemovedSet(envMap(map[string]string{"GIT_SCHEMA_FILE": "schema.json"}))
	assert.Equal(t, []string{"GIT_SCHEMA_FILE"}, set)
}
