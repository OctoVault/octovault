package chart

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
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
	for name := range env {

		assert.NotRegexp(t, "^(NCP|NCLOUD)_", name, "NCP is off by default")
	}
}

func TestEnv_ExtraEnvOverridesChartValue(t *testing.T) {

	c := manager(t, deployment(t, map[string]any{"controller": map[string]any{
		"env": map[string]any{"GIT_API_URL": "https://ghe.example.com/api/v3"},
		"extraEnv": []any{
			map[string]any{"name": "GIT_REF", "value": "develop"},
			map[string]any{"name": "GIT_API_URL", "value": "https://other.example.com/api/v3"},
			map[string]any{"name": "MAX_WORKERS", "value": 4},
		},
	}}))
	env := envOf(t, c) // 중복이면 실패한다.

	assert.Equal(t, "develop", env["GIT_REF"].Value)
	assert.Equal(t, "https://other.example.com/api/v3", env["GIT_API_URL"].Value)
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

// position 이름의 env 위치.
func position(t *testing.T, c corev1.Container, name string) int {

	t.Helper()
	for i, e := range c.Env {

		if e.Name == name {

			return i
		}
	}
	t.Fatalf("no env %s", name)

	return -1
}

func TestEnv_ExtraEnvOrder(t *testing.T) {

	// extraEnv 만 쓰는 이름은 차트 변수 뒤에 쓴 순서대로 오고, 같은 이름은 처음 자리에서 마지막 값으로 바뀐다.
	c := manager(t, deployment(t, map[string]any{"controller": map[string]any{
		"extraEnv": []any{
			map[string]any{"name": "B", "value": "b"},
			map[string]any{"name": "A", "value": "a"},
			map[string]any{"name": "B", "value": "b2"},
		},
	}}))

	got := names(c)
	require.GreaterOrEqual(t, len(got), 2)
	assert.Equal(t, []string{"B", "A"}, got[len(got)-2:])
	assert.Equal(t, "b2", envOf(t, c)["B"].Value, "the last entry with a name wins")
}

func TestEnv_OverrideStaysInPlace(t *testing.T) {

	// 차트 변수를 덮어쓴 항목은 차트 자리에 남는다. 그 앞에 쓴 extraEnv 항목의 참조도 덮어쓴 값을 본다.
	c := manager(t, deployment(t, map[string]any{"controller": map[string]any{
		"extraEnv": []any{
			map[string]any{"name": "SCHEMA_URL", "value": "$(GIT_API_URL)/schema"},
			map[string]any{"name": "GIT_API_URL", "value": "https://ghe/api"},
		},
	}}))

	assert.Equal(t, position(t, c, "GIT_CRED_TTL")+1, position(t, c, "GIT_API_URL"), "stays at the chart's position")
	assert.Less(t, position(t, c, "GIT_API_URL"), position(t, c, "SCHEMA_URL"))
	assert.Equal(t, "https://ghe/api", envOf(t, c)["GIT_API_URL"].Value)
}

func TestEnv_ReferencesComeAfterTheirVariable(t *testing.T) {

	// 차트 변수를 덮어쓴 값이 extraEnv 에만 있는 변수를 참조하면, 그 변수 뒤로 옮겨진다.
	c := manager(t, deployment(t, map[string]any{"controller": map[string]any{
		"extraEnv": []any{
			map[string]any{"name": "BRANCH", "value": "release"},
			map[string]any{"name": "GIT_REF", "value": "$(BRANCH)"},
			map[string]any{"name": "LITERAL", "value": "$$(MAX_WORKERS) $(UNDEFINED)"},
			map[string]any{"name": "MAX_WORKERS", "value": "$$(LITERAL)"},
		},
	}}))

	assert.Less(t, position(t, c, "BRANCH"), position(t, c, "GIT_REF"))
	// 참조가 없으면 순서를 바꾸지 않는다. $$(VAR) 는 이스케이프라 참조가 아니다.
	assert.Equal(t, 0, position(t, c, "MAX_WORKERS"))
	assert.Less(t, position(t, c, "BRANCH"), position(t, c, "LITERAL"))
}

func TestEnv_ReferenceCycleFails(t *testing.T) {

	out, err := render(t, map[string]any{"controller": map[string]any{
		"extraEnv": []any{
			map[string]any{"name": "A", "value": "$(B)"},
			map[string]any{"name": "B", "value": "x$$$(A)"},
		},
	}})
	require.Error(t, err, out)
	assert.Contains(t, out, "form a cycle")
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

	names := []string{"NCLOUD_ACCESS_KEY_ID", "NCLOUD_SECRET_KEY_FILE", "NCP_USE_SERVER_ROLE", "NCP_SM_ENABLED"}
	for _, name := range names {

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

	// NCP 가 켜져 있으면 octovault.ncp 가 extraEnv 를 먼저 읽는다. 그래도 같은 메시지가 나와야 한다.
	for _, ncp := range []any{nil, ncpWithSecret()} {
		for _, entry := range []any{
			map[string]any{"value": "x"},
			"FOO=bar",
			map[string]any{"name": 123, "value": "x"},
			map[string]any{"name": true, "value": "x"},
			map[string]any{"name": "", "value": "x"},
		} {

			controller := map[string]any{"extraEnv": []any{entry}}
			if ncp != nil {

				controller["ncp"] = ncp
			}
			assertRejected(t, map[string]any{"controller": controller}, "controller.extraEnv.0",
				"controller.extraEnv entries need a name")
		}
	}
}

func TestEnv_ExtraEnvRejectsUnknownKeys(t *testing.T) {

	for _, tc := range []struct {
		entry map[string]any
		want  string
	}{
		{map[string]any{"name": "GIT_REF", "valuefrom": map[string]any{}}, "unknown key \"valuefrom\""},
		{map[string]any{"name": "A", "value": "x", "valueFrom": map[string]any{
			"configMapKeyRef": map[string]any{"name": "c", "key": "k"},
		}}, "sets both value and valueFrom"},
	} {

		// 템플릿 검증을 확인한다(schema 도 모르는 키는 거부한다: TestSchema_TemplateStillValidatesWithoutSchema).
		out, err := renderNoSchema(t, map[string]any{"controller": map[string]any{"extraEnv": []any{tc.entry}}})
		require.Error(t, err, "%v", tc.entry)
		assert.Contains(t, out, tc.want)
	}
}

func TestEnv_NullValue(t *testing.T) {

	// value: (빈 값) 은 null 이다. 빈 값으로 렌더링된다.
	env := envOf(t, manager(t, deployment(t, map[string]any{"controller": map[string]any{
		"extraEnv": []any{map[string]any{"name": "FOO", "value": nil}},
	}})))

	require.Contains(t, env, "FOO")
	assert.Empty(t, env["FOO"].Value)
	assert.Nil(t, env["FOO"].ValueFrom)
}

func TestEnv_LargeNumbersAreNotScientific(t *testing.T) {

	env := envOf(t, manager(t, deployment(t, map[string]any{"controller": map[string]any{
		"env": map[string]any{"AWS_SM_TTL": 1000000},
		"extraEnv": []any{
			map[string]any{"name": "SOME_LIMIT", "value": 2000000},
			map[string]any{"name": "RATIO", "value": 1.5},
		},
	}})))

	assert.Equal(t, "1000000", env["AWS_SM_TTL"].Value)
	assert.Equal(t, "2000000", env["SOME_LIMIT"].Value)
	assert.Equal(t, "1.5", env["RATIO"].Value)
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

	assertRejected(t, map[string]any{"controller": map[string]any{"env": map[string]any{"MAX_WORKERS": 1.5}}},
		"controller.env.MAX_WORKERS", "non-integer value 1.5")
}

// assertTemplateRejected 스키마 검증을 켜고(Helm 기본) 끄고 모두, 템플릿의 메시지로 거절되는지 본다. 스키마가
// 먼저 거절하면 사용자는 넣을 곳을 알려 주는 메시지를 보지 못한다.
func assertTemplateRejected(t *testing.T, values map[string]any, msg string) {

	t.Helper()
	for name, r := range map[string]func(*testing.T, map[string]any) (string, error){
		"schema": render, "no schema": renderNoSchema,
	} {
		out, err := r(t, values)
		require.Error(t, err, "%s: accepted %v: %s", name, values, out)
		assert.Contains(t, out, msg, name)
	}
}

// controller.env 는 차트가 아는 키만 받는다. 다른 키는 조용히 버리지도, 그대로 렌더링하지도 않고 넣을 곳을
// 알려 주며 실패한다. 버리면 켰다고 믿은 설정(REQUIRE_ALLOWED_NAMESPACES)이 꺼진 채 배포되고, 그대로 렌더링하면
// extraEnv 에 붙은 검사를 비켜 가는 두 번째 길이 된다.
func TestEnv_RejectsUnknownKeys(t *testing.T) {

	owners := map[string]string{
		"REQUIRE_ALLOWED_NAMESPACES":        "controller.tenancy",
		"REQUIRE_EXTERNAL_SECRET_ALLOWLIST": "controller.tenancy",
		"NCP_SM_TTL":                        "controller.ncp",
		"NCLOUD_ACCESS_KEY_ID":              "controller.ncp",
		"HTTPS_PROXY":                       "controller.extraEnv",
		"BAD NAME":                          "controller.extraEnv",
	}
	for name, owner := range owners {
		t.Run(name, func(t *testing.T) {

			assertTemplateRejected(t, ctrlEnv(name, "x"),
				fmt.Sprintf("controller.env has the unknown key %q; set it through %s", name, owner))
		})
	}
}

// NCP 가 켜져 있을 때 자격증명 출처는 controller.ncp 로만 정한다. controller.env 로 정적 키나 Server Role 을
// 넣으면 Pod Identity 를 고른 차트 설정이 조용히 바뀌고(정적 키가 먼저다), 키가 Deployment 에 평문으로 남는다.
func TestEnv_NCPCredentialSourceCannotComeFromEnv(t *testing.T) {

	for _, name := range []string{"NCLOUD_ACCESS_KEY_ID", "NCLOUD_SECRET_KEY", "NCP_USE_SERVER_ROLE", "NCP_SM_ENABLED"} {
		t.Run(name, func(t *testing.T) {

			assertTemplateRejected(t, map[string]any{
				"serviceAccount": map[string]any{"name": "ov"},
				"controller": map[string]any{
					"ncp": map[string]any{"enabled": true, "podIdentity": true},
					"env": map[string]any{name: "x"},
				},
			}, fmt.Sprintf("controller.env has the unknown key %q", name))
		})
	}
}

// GIT_SCHEMA_FILE 은 컨트롤러가 더는 읽지 않는다. 이전 릴리스의 values 를 그대로 쓰는 업그레이드
// (helm upgrade --reuse-values)가 깨지지 않게 받되 렌더링하지 않는다.
func TestEnv_RemovedKeyIsAcceptedAndNotRendered(t *testing.T) {

	for _, render := range []func(*testing.T, map[string]any) *appsv1.Deployment{deployment, deploymentNoSchema} {

		env := envOf(t, manager(t, render(t, ctrlEnv("GIT_SCHEMA_FILE", "schema.json"))))
		assert.NotContains(t, env, "GIT_SCHEMA_FILE")
	}
}
