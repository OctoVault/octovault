package chart

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/yaml"
)

// 기본값은 restricted Pod Security Standard 를 만족한다.
func TestSecurityContext_Defaults(t *testing.T) {

	d := deployment(t, nil)

	pod := d.Spec.Template.Spec.SecurityContext
	require.NotNil(t, pod)
	assert.Equal(t, ptrTo(true), pod.RunAsNonRoot)
	require.NotNil(t, pod.SeccompProfile)
	assert.Equal(t, corev1.SeccompProfileTypeRuntimeDefault, pod.SeccompProfile.Type)

	c := manager(t, d).SecurityContext
	require.NotNil(t, c)
	assert.Equal(t, ptrTo(false), c.AllowPrivilegeEscalation)
	assert.Equal(t, ptrTo(true), c.ReadOnlyRootFilesystem)
	require.NotNil(t, c.Capabilities)
	assert.Equal(t, []corev1.Capability{"ALL"}, c.Capabilities.Drop)
}

// null 이나 누락된 블록(--reuse-values)은 _helpers.tpl 의 기본값으로 렌더링된다. values.yaml 의 기본값과 같아야 한다.
func TestSecurityContext_NullFallsBackToSameDefaults(t *testing.T) {

	want := deployment(t, nil)
	got := deployment(t, map[string]any{"podSecurityContext": nil, "securityContext": nil})

	assert.Equal(t, want.Spec.Template.Spec.SecurityContext, got.Spec.Template.Spec.SecurityContext)
	assert.Equal(t, manager(t, want).SecurityContext, manager(t, got).SecurityContext)
}

func TestSecurityContext_RemoveSingleField(t *testing.T) {

	c := manager(t, deployment(t, map[string]any{
		"securityContext": map[string]any{"readOnlyRootFilesystem": nil},
	})).SecurityContext

	require.NotNil(t, c)
	assert.Nil(t, c.ReadOnlyRootFilesystem)
	assert.Equal(t, ptrTo(false), c.AllowPrivilegeEscalation)
}

// enabled: false 는 securityContext 를 렌더링하지 않는다. enabled 자체는 어디에도 렌더링되지 않는다.
func TestSecurityContext_Disabled(t *testing.T) {

	d := deployment(t, map[string]any{
		"podSecurityContext": map[string]any{"enabled": false},
		"securityContext":    map[string]any{"enabled": false},
	})

	assert.Nil(t, d.Spec.Template.Spec.SecurityContext)
	assert.Nil(t, manager(t, d).SecurityContext)
}

// 맵이 아닌 값은 하드닝 없이 렌더링되지 않고 실패한다.
func TestSecurityContext_RejectsNonMap(t *testing.T) {

	for _, tc := range []struct {
		name   string
		values map[string]any
		path   string
		want   string
	}{
		{"pod string", map[string]any{"podSecurityContext": "foo"}, "podSecurityContext",
			"podSecurityContext must be a map"},
		{"container list", map[string]any{"securityContext": []any{1}}, "securityContext",
			"securityContext must be a map"},
		{"enabled string", map[string]any{"securityContext": map[string]any{"enabled": "no"}}, "securityContext.enabled",
			"securityContext.enabled must be true or false"},
	} {
		t.Run(tc.name, func(t *testing.T) {

			assertRejected(t, tc.values, tc.path, tc.want)
		})
	}
}

// umbrella 차트가 null 을 넘겨도(Helm 버전에 따라 서브차트에 null 이 남는다) 기본값으로 렌더링된다.
func TestSecurityContext_UmbrellaNull(t *testing.T) {

	parent := t.TempDir()
	require.NoError(t, os.CopyFS(filepath.Join(parent, "charts", "octovault"), os.DirFS(chartDir)))
	require.NoError(t, os.WriteFile(filepath.Join(parent, "Chart.yaml"), []byte(
		"apiVersion: v2\nname: umbrella\nversion: 0.1.0\ndependencies:\n  - name: octovault\n    version: \">0.0.0-0\"\n",
	), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(parent, "values.yaml"), []byte(
		"octovault:\n  podSecurityContext: null\n  securityContext: null\n",
	), 0o600))

	out := renderChart(t, parent)
	var d appsv1.Deployment
	require.NoError(t, yaml.UnmarshalStrict(document(t, out, "Deployment"), &d))

	pod := d.Spec.Template.Spec.SecurityContext
	require.NotNil(t, pod)
	assert.Equal(t, ptrTo(true), pod.RunAsNonRoot)
	c := manager(t, &d).SecurityContext
	require.NotNil(t, c)
	assert.Equal(t, ptrTo(true), c.ReadOnlyRootFilesystem)
}

func ptrTo[T any](v T) *T {
	return &v
}
