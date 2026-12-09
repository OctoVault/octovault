package config

import (
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"sigs.k8s.io/yaml"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/octovault/octovault/internal/config/configtest"
	"github.com/octovault/octovault/internal/github"
	"github.com/octovault/octovault/internal/ttlcache"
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
			APIURL: &url.URL{Scheme: "https", Host: "ghe.example.com", Path: "/api/v3"}, Ref: "main",
			CredTTL: 2 * time.Minute, RevisionFromCommit: true,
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
		"GIT_REF":                    "feature branch",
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

// 정수 설정의 판정은 공용 표를 따른다. test/chart 가 같은 표로 차트 schema 를 확인한다.
func TestLoad_IntCases(t *testing.T) {

	for _, s := range []struct {
		key   string
		env   map[string]string
		cases []configtest.IntCase
	}{
		{"MAX_WORKERS", nil, configtest.MaxWorkersCases},
		{"AWS_CACHE_MAX_ENTRIES", nil, configtest.CacheMaxEntriesCases},
		{"NCP_CACHE_MAX_ENTRIES", map[string]string{"NCP_SM_ENABLED": "true"}, configtest.CacheMaxEntriesCases},
	} {
		for _, tc := range s.cases {

			env := map[string]string{s.key: tc.Value}
			for k, v := range s.env {

				env[k] = v
			}
			_, err := Load(envMap(env))
			if tc.OK {

				assert.NoError(t, err, "%s=%q", s.key, tc.Value)
				continue
			}
			assert.ErrorContains(t, err, s.key+"=", "%s=%q", s.key, tc.Value)
		}
	}
}

// 끝의 / 는 떼고 읽는다. 포트가 있는 GHES 주소도 받는다.
func TestLoad_GitAPIURL_TrimsTrailingSlash(t *testing.T) {

	c, err := Load(envMap(map[string]string{"GIT_API_URL": " https://ghe.example.com:8443/api/v3/ "}))
	require.NoError(t, err)
	assert.Equal(t, "https://ghe.example.com:8443/api/v3", c.Git.APIURL.String())
}

// GIT_API_URL 은 시작할 때 한 번 해석한다. 토큰을 보내는 주소이므로 https 절대 URL 만 받는다. 이전에는 문자열
// 그대로 받아 scheme 이 없거나(ghe.example.com/api/v3) ftp:// 이면 모든 요청이 network error 로 끝없이 재시도됐고,
// http:// 이면 토큰이 평문으로 나갔다. 판정은 공용 표를 따른다. test/chart 가 같은 표로 차트 schema 를 확인한다.
func TestLoad_GitAPIURLCases(t *testing.T) {

	for _, tc := range configtest.GitAPIURLCases {

		c, err := Load(envMap(map[string]string{"GIT_API_URL": tc.Value}))
		if tc.OK {

			assert.NoError(t, err, "%q", tc.Value)
			assert.Equal(t, strings.TrimSpace(tc.Value) == "", c.Git.APIURL == nil, "%q", tc.Value)
			continue
		}
		if assert.Error(t, err, "%q", tc.Value) {

			assert.Contains(t, err.Error(), "GIT_API_URL=", tc.Value)
			assert.NotContains(t, err.Error(), "s3cr3t", "the password leaked into the error")
		}
	}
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

// GIT_REF 는 spec.gitRef 가 빈 OctoVault 의 ref 다. spec.gitRef 의 CRD 패턴과 같은 값을 받고 같은 값을 거부한다.
func TestGitRefPatternMatchesTheCRD(t *testing.T) {

	b, err := os.ReadFile(filepath.Join("..", "..", "config", "crd", "bases", "octovault.it_octovaults.yaml"))
	require.NoError(t, err)
	var crd apiextensionsv1.CustomResourceDefinition
	require.NoError(t, yaml.Unmarshal(b, &crd))
	spec := crd.Spec.Versions[0].Schema.OpenAPIV3Schema.Properties["spec"]
	crdPattern := spec.Properties["gitRef"].Pattern
	require.NotEmpty(t, crdPattern)

	crdRE, ours := regexp.MustCompile(crdPattern), regexp.MustCompile(GitRefPattern)
	refs := []string{"main", "release/v1.2", "feature_x-1", "v1.0.0", "a b", "main?x", "a:b", "", "~1", "a@{1}"}
	for _, ref := range refs {

		assert.Equal(t, crdRE.MatchString(ref), ours.MatchString(ref), ref)
	}
}
