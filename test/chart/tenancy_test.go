package chart

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// controller.tenancy 는 켰을 때만 REQUIRE_* 환경 변수를 렌더링한다. 끄거나 블록이 없으면(--reuse-values) 렌더링하지
// 않아 컨트롤러 기본값(끔)을 따른다.

func tenancy(v map[string]any) map[string]any {

	return map[string]any{"controller": map[string]any{"tenancy": v}}
}

func TestTenancy_OffByDefault(t *testing.T) {

	env := envOf(t, manager(t, deployment(t, nil)))

	assert.NotContains(t, env, "REQUIRE_ALLOWED_NAMESPACES")
	assert.NotContains(t, env, "REQUIRE_EXTERNAL_SECRET_ALLOWLIST")
}

func TestTenancy_OnRendersEnv(t *testing.T) {

	cases := []struct {
		name  string
		value any
	}{
		{"bool", true},
		{"string from --set-string", "True"},
	}
	for _, tc := range cases {

		env := envOf(t, manager(t, deployment(t, tenancy(map[string]any{
			"requireAllowedNamespaces":       tc.value,
			"requireExternalSecretAllowlist": tc.value,
		}))))

		assert.Equal(t, "true", env["REQUIRE_ALLOWED_NAMESPACES"].Value, tc.name)
		assert.Equal(t, "true", env["REQUIRE_EXTERNAL_SECRET_ALLOWLIST"].Value, tc.name)
	}
}

func TestTenancy_EachFlagIndependent(t *testing.T) {

	env := envOf(t, manager(t, deployment(t, tenancy(map[string]any{"requireAllowedNamespaces": true}))))

	assert.Equal(t, "true", env["REQUIRE_ALLOWED_NAMESPACES"].Value)
	assert.NotContains(t, env, "REQUIRE_EXTERNAL_SECRET_ALLOWLIST")
}

func TestTenancy_FalseStringStaysOff(t *testing.T) {

	// Go 템플릿은 비어 있지 않은 문자열을 참으로 보므로, "false" 가 켜지지 않는지 확인한다.
	env := envOf(t, manager(t, deployment(t, tenancy(map[string]any{
		"requireAllowedNamespaces":       "false",
		"requireExternalSecretAllowlist": "FALSE",
	}))))

	assert.NotContains(t, env, "REQUIRE_ALLOWED_NAMESPACES")
	assert.NotContains(t, env, "REQUIRE_EXTERNAL_SECRET_ALLOWLIST")
}

func TestTenancy_RejectsNonBoolean(t *testing.T) {

	for _, key := range []string{"requireAllowedNamespaces", "requireExternalSecretAllowlist"} {
		for _, value := range []any{"yes", 1} {

			assertRejected(t, tenancy(map[string]any{key: value}), "controller.tenancy."+key,
				"controller.tenancy."+key+" must be true or false")
		}
	}
}

// 오타 난 키는 아무것도 렌더링하지 않아 경계가 꺼진 채로 남으므로 렌더링을 실패시킨다.
func TestTenancy_RejectsUnknownKey(t *testing.T) {

	for _, key := range []string{"requireAllowedNamespace", "requireExternalSecretsAllowlist"} {

		assertRejected(t, tenancy(map[string]any{key: true}), "controller.tenancy",
			"controller.tenancy has the unknown key \""+key+"\"")
	}
}
