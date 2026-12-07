package chart

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
)

// env 는 차트 설정과 controller.extraEnv 를 하나의 순서 있는 맵으로 합쳐 이름당 한 번만 렌더링한다.
// extraEnv 가 차트 값을 덮어쓴다.

func ncpWithSecret() map[string]any {

	return map[string]any{"enabled": true, "credentials": map[string]any{"existingSecret": "ncp-keys-secret"}}
}

func names(c corev1.Container) []string {

	out := make([]string, 0, len(c.Env))
	for _, e := range c.Env {

		out = append(out, e.Name)
	}

	return out
}

func TestEnv_Defaults(t *testing.T) {

	env := envOf(t, manager(t, deployment(t, nil)))

	assert.Equal(t, "1", env["MAX_WORKERS"].Value)
	assert.Equal(t, "10m", env["GIT_CRED_TTL"].Value)
	assert.Equal(t, "main", env["GIT_REF"].Value)
	assert.Equal(t, "false", env["GIT_REVISION_FROM_COMMIT"].Value)
	assert.Equal(t, "1024", env["AWS_CACHE_MAX_ENTRIES"].Value)
	assert.Contains(t, env, "GIT_SCHEMA_FILE")
	assert.Empty(t, env["GIT_SCHEMA_FILE"].Value)
	for name := range env {

		assert.NotRegexp(t, "^(NCP|NCLOUD)_", name, "NCP is off by default")
	}
}

func TestEnv_ExtraEnvOverridesChartValue(t *testing.T) {

	c := manager(t, deployment(t, map[string]any{"controller": map[string]any{
		"env": map[string]any{"GIT_SCHEMA_FILE": "values.schema.json"},
		"extraEnv": []any{
			map[string]any{"name": "GIT_REF", "value": "develop"},
			map[string]any{"name": "GIT_SCHEMA_FILE", "value": "other.json"},
			map[string]any{"name": "MAX_WORKERS", "value": 4},
		},
	}}))
	env := envOf(t, c) // 중복이면 실패한다.

	assert.Equal(t, "develop", env["GIT_REF"].Value)
	assert.Equal(t, "other.json", env["GIT_SCHEMA_FILE"].Value)
	assert.Equal(t, "4", env["MAX_WORKERS"].Value)
}

func TestEnv_ExtraEnvValueFrom(t *testing.T) {

	c := manager(t, deployment(t, map[string]any{"controller": map[string]any{
		"extraEnv": []any{
			map[string]any{"name": "GIT_API_URL", "valueFrom": map[string]any{
				"configMapKeyRef": map[string]any{"name": "github", "key": "url"},
			}},
		},
	}}))
	env := envOf(t, c)

	got := env["GIT_API_URL"]
	assert.Empty(t, got.Value, "valueFrom replaces the chart's value instead of being merged with it")
	require.NotNil(t, got.ValueFrom)
	require.NotNil(t, got.ValueFrom.ConfigMapKeyRef)
	assert.Equal(t, "github", got.ValueFrom.ConfigMapKeyRef.Name)
	assert.Equal(t, "url", got.ValueFrom.ConfigMapKeyRef.Key)
}

func TestEnv_ExtraEnvOrder(t *testing.T) {

	// extraEnv 는 차트 변수 뒤에 쓴 순서대로 온다. 그래야 $(VAR) 참조가 앞의 값을 본다.
	c := manager(t, deployment(t, map[string]any{"controller": map[string]any{
		"extraEnv": []any{
			map[string]any{"name": "B", "value": "b"},
			map[string]any{"name": "GIT_REF", "value": "$(B)"},
			map[string]any{"name": "A", "value": "a"},
			map[string]any{"name": "B", "value": "b2"},
		},
	}}))

	got := names(c)
	require.GreaterOrEqual(t, len(got), 3)
	assert.Equal(t, []string{"GIT_REF", "A", "B"}, got[len(got)-3:])
	assert.Equal(t, "b2", envOf(t, c)["B"].Value, "the last entry with a name wins")
}

func TestEnv_ExtraEnvOverridesNCPSettings(t *testing.T) {

	c := manager(t, deployment(t, map[string]any{"controller": map[string]any{
		"ncp":      ncpWithSecret(),
		"extraEnv": []any{map[string]any{"name": "NCP_SM_TTL", "value": "5m"}},
	}}))
	env := envOf(t, c)

	assert.Equal(t, "5m", env["NCP_SM_TTL"].Value)
	assert.Equal(t, "true", env["NCP_SM_ENABLED"].Value)
	assert.Equal(t, "/var/run/secrets/ncp/accessKey", env["NCLOUD_ACCESS_KEY_ID_FILE"].Value)
}

func TestEnv_ExtraEnvCannotChangeNCPCredentialSource(t *testing.T) {

	for _, name := range []string{"NCLOUD_ACCESS_KEY_ID", "NCLOUD_SECRET_KEY_FILE", "NCP_USE_SERVER_ROLE"} {

		out, err := render(t, map[string]any{"controller": map[string]any{
			"ncp":      ncpWithSecret(),
			"extraEnv": []any{map[string]any{"name": name, "value": "x"}},
		}})
		require.Error(t, err, name)
		assert.Contains(t, out, "controller.extraEnv sets "+name, name)
	}

	// NCP 가 꺼져 있으면 extraEnv 로 직접 설정할 수 있다.
	env := envOf(t, manager(t, deployment(t, map[string]any{"controller": map[string]any{
		"extraEnv": []any{map[string]any{"name": "NCLOUD_ACCESS_KEY_ID", "value": "x"}},
	}})))
	assert.Equal(t, "x", env["NCLOUD_ACCESS_KEY_ID"].Value)
}

func TestEnv_ExtraEnvNeedsName(t *testing.T) {

	out, err := render(t, map[string]any{"controller": map[string]any{
		"extraEnv": []any{map[string]any{"value": "x"}},
	}})
	require.Error(t, err)
	assert.Contains(t, out, "controller.extraEnv entries need a name")
}

func TestEnv_ValuesAreStrings(t *testing.T) {

	// YAML 에서 다른 타입으로 읽힐 문자열도 문자열로 남아야 한다(UnmarshalStrict 가 타입을 확인한다).
	special := []string{"y", "on", "no", "~", "null", "0x10", "1e3", "- x", "a: b", "'q'", "*a", `a"b`}
	extra := make([]any, 0, len(special))
	for i, v := range special {

		extra = append(extra, map[string]any{"name": "V" + string(rune('A'+i)), "value": v})
	}
	env := envOf(t, manager(t, deployment(t, map[string]any{"controller": map[string]any{
		"env":      map[string]any{"GIT_REVISION_FROM_COMMIT": true, "AWS_SM_TTL": 60},
		"extraEnv": extra,
	}})))

	for i, v := range special {

		assert.Equal(t, v, env["V"+string(rune('A'+i))].Value)
	}
	assert.Equal(t, "true", env["GIT_REVISION_FROM_COMMIT"].Value)
	assert.Equal(t, "60", env["AWS_SM_TTL"].Value)
}

func TestEnv_IntegerSettings(t *testing.T) {

	cases := []struct {
		name  string
		value any
		want  string
	}{
		{name: "number", value: 4, want: "4"},
		{name: "large number", value: 2000000, want: "2000000"},
		{name: "string", value: "8", want: "8"},
		// 0 이나 "" 는 그대로 넘겨 extraArgs 의 --max-workers 가 쓰이게 한다.
		{name: "zero", value: 0, want: "0"},
		{name: "empty", value: "", want: ""},
		// 키가 없으면(--reuse-values 로 이전 릴리스에서 올라온 경우 등) 차트 기본값.
		{name: "missing", value: nil, want: "1"},
	}
	for _, tc := range cases {

		env := envOf(t, manager(t, deployment(t, map[string]any{"controller": map[string]any{
			"env": map[string]any{"MAX_WORKERS": tc.value},
		}})))
		assert.Equal(t, tc.want, env["MAX_WORKERS"].Value, tc.name)
	}

	out, err := render(t, map[string]any{"controller": map[string]any{"env": map[string]any{"MAX_WORKERS": 1.5}}})
	require.Error(t, err)
	assert.Contains(t, out, "non-integer value 1.5")
}
