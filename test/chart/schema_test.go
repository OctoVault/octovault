package chart

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// values.schema.json 은 타입과 범위가 틀린 값을 helm install/upgrade/template/lint 단계에서 거부한다.
// 키를 요구하지는 않는다. --reuse-values 로 키가 없는 이전 릴리스 값이 와도 기본값으로 렌더링돼야 한다.

func TestSchema_RejectsInvalidValues(t *testing.T) {

	cases := []struct {
		name   string
		values map[string]any
		field  string
	}{
		{"replicaCount string", map[string]any{"replicaCount": "2"}, "replicaCount"},
		{"replicaCount negative", map[string]any{"replicaCount": -1}, "replicaCount"},
		{"replicaCount fraction", map[string]any{"replicaCount": 1.5}, "replicaCount"},
		{"bool as string", map[string]any{"rbac": map[string]any{"create": "false"}}, "rbac.create"},
		{"leader election string", map[string]any{"leaderElection": map[string]any{"enabled": "no"}},
			"leaderElection.enabled"},
		{"metrics port zero", ctrl(map[string]any{"metrics": map[string]any{"port": 0}}), "controller.metrics.port"},
		{"metrics port too large", ctrl(map[string]any{"metrics": map[string]any{"port": 70000}}), "controller.metrics.port"},
		{"MAX_WORKERS negative", ctrlEnv("MAX_WORKERS", -1), "controller.env.MAX_WORKERS"},
		{"MAX_WORKERS word", ctrlEnv("MAX_WORKERS", "four"), "controller.env.MAX_WORKERS"},
		{"MAX_WORKERS bool", ctrlEnv("MAX_WORKERS", true), "controller.env.MAX_WORKERS"},
		{"AWS cache zero", ctrlEnv("AWS_CACHE_MAX_ENTRIES", 0), "controller.env.AWS_CACHE_MAX_ENTRIES"},
		{"AWS cache zero string", ctrlEnv("AWS_CACHE_MAX_ENTRIES", "0"), "controller.env.AWS_CACHE_MAX_ENTRIES"},
		{"env object", ctrlEnv("GIT_REF", map[string]any{"a": 1}), "controller.env.GIT_REF"},
		{"ncp flag word", ctrl(map[string]any{"ncp": map[string]any{"enabled": "yes"}}), "controller.ncp.enabled"},
		{"ncp cache zero", ctrl(map[string]any{"ncp": map[string]any{"cacheMaxEntries": 0}}),
			"controller.ncp.cacheMaxEntries"},
		{"extraArgs not strings", ctrl(map[string]any{"extraArgs": []any{1}}), "controller.extraArgs"},
		{"extraArgs not a list", ctrl(map[string]any{"extraArgs": "--x"}), "controller.extraArgs"},
		{"extraEnv value object", ctrl(map[string]any{"extraEnv": []any{
			map[string]any{"name": "A", "value": map[string]any{"b": 1}},
		}}), "controller.extraEnv.0.value"},
		{"securityContext string", map[string]any{"securityContext": "restricted"}, "securityContext"},
		{"pullPolicy", map[string]any{"image": map[string]any{"pullPolicy": "always"}}, "image.pullPolicy"},
		{"serviceMonitor scheme", map[string]any{"prometheus": map[string]any{
			"serviceMonitor": map[string]any{"scheme": "tcp"},
		}}, "prometheus.serviceMonitor.scheme"},
	}
	for _, tc := range cases {

		out, err := render(t, tc.values)
		require.Error(t, err, tc.name)
		assert.Contains(t, out, "don't meet the specifications of the schema", tc.name)
		assert.Contains(t, out, tc.field, tc.name)
	}
}

func TestSchema_AcceptsDocumentedValues(t *testing.T) {

	cases := []struct {
		name   string
		values map[string]any
	}{
		{"MAX_WORKERS zero defers to --max-workers", ctrlEnv("MAX_WORKERS", 0)},
		{"MAX_WORKERS empty defers to --max-workers", ctrlEnv("MAX_WORKERS", "")},
		{"MAX_WORKERS string", ctrlEnv("MAX_WORKERS", "4")},
		{"AWS cache empty uses the default", ctrlEnv("AWS_CACHE_MAX_ENTRIES", "")},
		{"GIT_REVISION_FROM_COMMIT bool", ctrlEnv("GIT_REVISION_FROM_COMMIT", true)},
		{"ncp flags as strings", ctrl(map[string]any{"ncp": map[string]any{
			"enabled": "TRUE", "useServerRole": "true", "podIdentity": "false",
		}})},
		{"replicaCount zero", map[string]any{"replicaCount": 0}},
		{"security context removed", map[string]any{"podSecurityContext": nil, "securityContext": nil}},
		{"unknown key from an older chart", map[string]any{"legacySetting": 1}},
	}
	for _, tc := range cases {

		out, err := render(t, tc.values)
		assert.NoError(t, err, "%s: %s", tc.name, out)
	}
}

func TestSchema_MissingKeysRenderDefaults(t *testing.T) {

	// --reuse-values 로 이 설정들이 없던 릴리스에서 올라온 경우와 같다(null 은 키를 지운다).
	d := deployment(t, map[string]any{
		"controller":         map[string]any{"env": nil, "ncp": nil, "extraEnv": nil, "extraArgs": nil},
		"podSecurityContext": nil,
		"securityContext":    nil,
	})
	c := manager(t, d)
	env := envOf(t, c)

	assert.Equal(t, "1", env["MAX_WORKERS"].Value)
	assert.Equal(t, "1024", env["AWS_CACHE_MAX_ENTRIES"].Value)
	assert.Empty(t, env["GIT_REF"].Value)
	require.NotNil(t, d.Spec.Template.Spec.SecurityContext)
	require.NotNil(t, d.Spec.Template.Spec.SecurityContext.RunAsNonRoot)
	assert.True(t, *d.Spec.Template.Spec.SecurityContext.RunAsNonRoot)
	require.NotNil(t, c.SecurityContext)
	require.NotNil(t, c.SecurityContext.ReadOnlyRootFilesystem)
	assert.True(t, *c.SecurityContext.ReadOnlyRootFilesystem)
}

func ctrl(v map[string]any) map[string]any {

	return map[string]any{"controller": v}
}

func ctrlEnv(key string, v any) map[string]any {

	return ctrl(map[string]any{"env": map[string]any{key: v}})
}
