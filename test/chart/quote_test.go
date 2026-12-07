package chart

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/yaml"
)

// 사용자 값은 쓴 그대로 컨테이너에 도착해야 한다. "..." 안에 이스케이프 없이 넣으면 " 가 든 값이 YAML 을
// 깨거나(렌더링 실패) 구조를 바꾼다.

// tricky YAML 따옴표, 이스케이프, 주석, 키-값 구분자를 모두 담은 값.
const tricky = `a"b\\c: d # e'f`

func TestUserValuesAreQuoted(t *testing.T) {

	values := map[string]any{
		"controller": map[string]any{
			"env": map[string]any{
				"GIT_CRED_TTL":             tricky,
				"GIT_API_URL":              tricky,
				"GIT_REF":                  tricky,
				"GIT_REVISION_FROM_COMMIT": tricky,
				"AWS_REGION":               tricky,
				"AWS_SM_TTL":               tricky,
				"AWS_PS_TTL":               tricky,
			},
			"extraArgs": []string{"--zap-log-level=" + tricky},
			"probes":    map[string]any{"healthz": tricky},
		},
		"metrics": map[string]any{"existingSecret": "certs", "certPath": tricky},
	}
	c := manager(t, deployment(t, values))

	env := envOf(t, c)
	for _, name := range []string{
		"GIT_CRED_TTL", "GIT_API_URL", "GIT_REF", "GIT_REVISION_FROM_COMMIT", "AWS_REGION", "AWS_SM_TTL", "AWS_PS_TTL",
	} {

		assert.Equal(t, tricky, env[name].Value, name)
	}
	assert.Contains(t, c.Args, "--zap-log-level="+tricky)
	assert.Contains(t, c.Args, "--health-probe-bind-address="+tricky)
	assert.Contains(t, c.Args, "--metrics-cert-path="+tricky)
}

func TestExtraArgsCannotAddStructure(t *testing.T) {

	// 닫는 따옴표로 시작하는 값이 인자 목록 밖에 새 키를 만들면 안 된다.
	arg := `--x", "--leader-elect=false`
	c := manager(t, deployment(t, map[string]any{
		"controller": map[string]any{"extraArgs": []string{arg}},
	}))

	require.Contains(t, c.Args, arg)
	assert.Contains(t, c.Args, "--leader-elect=true")
	assert.NotContains(t, c.Args, "--leader-elect=false")
}

func TestServiceMonitorValuesAreQuoted(t *testing.T) {

	out := mustRender(t, map[string]any{
		"prometheus": map[string]any{"serviceMonitor": map[string]any{
			"enabled": true, "interval": "30s # x", "scrapeTimeout": "10s", "scheme": "https",
		}},
	})

	var sm struct {
		Spec struct {
			Endpoints []map[string]any `json:"endpoints"`
		} `json:"spec"`
	}
	require.NoError(t, yaml.Unmarshal(document(t, out, "ServiceMonitor"), &sm))
	require.Len(t, sm.Spec.Endpoints, 1)
	assert.Equal(t, "30s # x", sm.Spec.Endpoints[0]["interval"])
}
