package chart

import (
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/octovault/octovault/internal/config"
)

// 컨트롤러 설정의 규칙은 internal/config 하나에만 있다. 여기서는 차트가 렌더링한 env 를 컨트롤러와 같은 함수
// (config.Load)로 읽어, values.schema.json 이나 템플릿이 받은 값으로 컨트롤러가 시작하지 못하는 일이 없는지,
// 차트 기본값이 문서대로 읽히는지 확인한다.

// loadRendered values 로 렌더링한 manager 컨테이너의 env 를 config.Load 로 읽는다. valueFrom 은 렌더링 시점에
// 값을 알 수 없으므로 빈 값으로 본다.
func loadRendered(t *testing.T, values map[string]any) (config.Config, error) {

	t.Helper()
	env := envOf(t, manager(t, deployment(t, values)))

	return config.Load(func(k string) string { return env[k].Value })
}

func TestConfig_DefaultsLoad(t *testing.T) {

	c, err := loadRendered(t, map[string]any{})
	require.NoError(t, err)

	assert.Equal(t, config.Config{
		MaxWorkers: 1,
		Git: config.Git{
			APIURL: &url.URL{Scheme: "https", Host: "api.github.com"}, Ref: "main", CredTTL: 10 * time.Minute,
		},
		AWS: config.AWS{SMTTL: 3 * time.Minute, PSTTL: 3 * time.Minute, CacheMaxEntries: 1024},
	}, c)
}

func TestConfig_MissingKeysLoadTheDefaults(t *testing.T) {

	// --reuse-values 로 이 설정들이 없던 릴리스에서 올라온 경우와 같다(null 은 키를 지운다).
	c, err := loadRendered(t, ctrl(map[string]any{"env": nil, "ncp": nil}))
	require.NoError(t, err)
	assert.Equal(t, 1, c.MaxWorkers)
	assert.Equal(t, 1024, c.AWS.CacheMaxEntries)
}

func TestConfig_NCPLoads(t *testing.T) {

	c, err := loadRendered(t, ctrl(map[string]any{"ncp": ncpWithSecret()}))
	require.NoError(t, err)

	assert.Equal(t, config.NCP{
		Enabled: true, TTL: time.Minute, CacheMaxEntries: 1024,
		AccessKeyFile: "/var/run/secrets/ncp/accessKey", SecretKeyFile: "/var/run/secrets/ncp/secretKey",
	}, c.NCP)
}

// schema 가 받는 값은 컨트롤러도 받아야 한다. schema 가 더 너그러우면 helm install 은 성공하고 Pod 는 시작하지
// 못한다(이전에는 AWS_SM_TTL: 60 이나 MAX_WORKERS: 0 이 그랬다).
func TestConfig_AcceptedValuesLoad(t *testing.T) {

	for _, tc := range documentedValues() {

		_, err := loadRendered(t, tc.values)
		assert.NoError(t, err, tc.name)
	}
}

// schema 의 캐시 크기 상한은 컨트롤러의 상한과 같다.
func TestConfig_SchemaLimitsMatchTheController(t *testing.T) {

	for _, path := range [][]string{
		{"controller", "env", "AWS_CACHE_MAX_ENTRIES"},
		{"controller", "ncp", "cacheMaxEntries"},
	} {

		node := schemaProperty(t, path...)
		anyOf, ok := node["anyOf"].([]any)
		require.True(t, ok, "%v: no anyOf", path)
		integer, ok := anyOf[0].(map[string]any)
		require.True(t, ok, "%v: anyOf[0] is not an object", path)
		assert.Equal(t, "integer", integer["type"], path)
		assert.EqualValues(t, config.MaxCacheEntries, integer["maximum"], path)
	}
}

// schemaProperty values.schema.json 에서 values 경로(path)의 schema 를 찾는다.
func schemaProperty(t testing.TB, path ...string) map[string]any {

	t.Helper()
	raw, err := os.ReadFile(filepath.Join(chartDir, "values.schema.json"))
	require.NoError(t, err)
	var node map[string]any
	require.NoError(t, json.Unmarshal(raw, &node))

	for _, key := range path {

		props, ok := node["properties"].(map[string]any)
		require.True(t, ok, "%v: no properties at %s", path, key)
		node, ok = props[key].(map[string]any)
		require.True(t, ok, "%v: no %s", path, key)
	}

	return node
}
