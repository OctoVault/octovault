package chart

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/yaml"
)

// 사용자 값은 쓴 그대로 컨테이너에 도착해야 한다. 템플릿의 quote 를 보는 테스트이므로, schema 가 거부하는
// 값(enum 밖의 pullPolicy/scheme, 문자열 bool)은 schema 검증 없이 렌더링한다(renderNoSchema).
// "..." 안에 이스케이프 없이 넣으면 " 가 든 값이 YAML 을
// 깨거나(렌더링 실패) 구조를 바꾼다.

// tricky YAML 따옴표, 이스케이프, 주석, 키-값 구분자를 모두 담은 값.
const tricky = `a"b\\c: d # e'f`

func TestUserValuesAreQuoted(t *testing.T) {

	values := map[string]any{
		"controller": map[string]any{
			"env": map[string]any{
				"GIT_CRED_TTL": tricky,
				"GIT_API_URL":  tricky,
				"GIT_REF":      tricky,
				"AWS_REGION":   tricky,
				"AWS_SM_TTL":   tricky,
				"AWS_PS_TTL":   tricky,
			},
			"extraArgs": []string{"--zap-log-level=" + tricky},
			"probes":    map[string]any{"healthz": tricky},
		},
		"metrics": map[string]any{"existingSecret": tricky, "certPath": tricky},
		"image":   map[string]any{"repository": tricky, "tag": tricky, "pullPolicy": tricky},
	}
	d := deploymentNoSchema(t, values)
	c := manager(t, d)

	assert.Equal(t, tricky+":"+tricky, c.Image)
	assert.Equal(t, tricky, string(c.ImagePullPolicy))
	assert.Equal(t, tricky, c.VolumeMounts[0].MountPath)
	assert.Equal(t, tricky, d.Spec.Template.Spec.Volumes[0].Secret.SecretName)

	env := envOf(t, c)
	for _, name := range []string{
		"GIT_CRED_TTL", "GIT_API_URL", "GIT_REF", "AWS_REGION", "AWS_SM_TTL", "AWS_PS_TTL",
	} {

		assert.Equal(t, tricky, env[name].Value, name)
	}
	assert.Contains(t, c.Args, "--zap-log-level="+tricky)
	assert.Contains(t, c.Args, "--health-probe-bind-address="+tricky)
	assert.Contains(t, c.Args, "--metrics-cert-path="+tricky)
}

// 사용자가 정하는 이름(extraEnv 이름, nameOverride, fullnameOverride, serviceAccount.name)도 잘리지 않아야 한다.
func TestNamesAreQuoted(t *testing.T) {

	d := deployment(t, map[string]any{
		"nameOverride":     tricky,
		"fullnameOverride": tricky,
		"serviceAccount":   map[string]any{"name": tricky},
		"controller": map[string]any{
			"extraEnv": []map[string]any{{"name": tricky, "value": "x"}},
		},
	})

	assert.Equal(t, tricky, d.Name)
	assert.Equal(t, tricky, d.Labels["app.kubernetes.io/name"])
	assert.Equal(t, tricky, d.Spec.Selector.MatchLabels["app.kubernetes.io/name"])
	assert.Equal(t, tricky, d.Spec.Template.Spec.ServiceAccountName)
	assert.Equal(t, "x", envOf(t, manager(t, d))[tricky].Value)
}

// bool 인자도 quote 된다. 문자열을 넣어 확인한다. metrics.secure 와 port 는 다른 템플릿(ternary, containerPort)이
// bool/숫자를 요구해 문자열을 넣을 수 없으므로 기본값으로 렌더링 결과만 확인한다.
func TestFlagArgsAreQuoted(t *testing.T) {

	c := manager(t, deploymentNoSchema(t, map[string]any{
		"leaderElection": map[string]any{"enabled": tricky},
		"controller":     map[string]any{"enableHTTP2": tricky},
	}))

	assert.Contains(t, c.Args, "--leader-elect="+tricky)
	assert.Contains(t, c.Args, "--enable-http2="+tricky)
	assert.Contains(t, c.Args, "--metrics-secure=true")
	assert.Contains(t, c.Args, "--metrics-bind-address=:8443")
}

func TestNCPValuesAreQuoted(t *testing.T) {

	d := deployment(t, map[string]any{
		"controller": map[string]any{"ncp": map[string]any{
			"enabled":     true,
			"credentials": map[string]any{"existingSecret": tricky, "mountPath": tricky},
		}},
	})

	var mounted bool
	for _, m := range manager(t, d).VolumeMounts {

		if m.Name == "ncp-keys" {

			mounted = true
			assert.Equal(t, tricky, m.MountPath)
		}
	}
	assert.True(t, mounted, "ncp-keys is not mounted")
	for _, v := range d.Spec.Template.Spec.Volumes {

		if v.Name == "ncp-keys" {

			assert.Equal(t, tricky, v.Secret.SecretName)
		}
	}
}

// null 로 지운 인자 값은 "--flag=<nil>" 로 컨트롤러에 가지 않고 렌더링을 실패시킨다.
func TestNullFlagValueFails(t *testing.T) {

	for _, tc := range []struct {
		path   string
		values map[string]any
	}{
		{"leaderElection.enabled", map[string]any{"leaderElection": map[string]any{"enabled": nil}}},
		{"controller.probes.healthz", map[string]any{"controller": map[string]any{"probes": map[string]any{"healthz": nil}}}},
		{"controller.enableHTTP2", map[string]any{"controller": map[string]any{"enableHTTP2": nil}}},
		{"controller.metrics.secure", map[string]any{"controller": map[string]any{"metrics": map[string]any{"secure": nil}}}},
		{"controller.metrics.port", map[string]any{"controller": map[string]any{"metrics": map[string]any{"port": nil}}}},
		{"image.repository", map[string]any{"image": map[string]any{"repository": nil}}},
	} {
		t.Run(tc.path, func(t *testing.T) {

			out, err := render(t, tc.values)
			require.Error(t, err, out)
			assert.Contains(t, out, tc.path)
			assert.NotContains(t, out, "<nil>")
		})
	}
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

	out, err := renderNoSchema(t, map[string]any{
		"prometheus": map[string]any{"serviceMonitor": map[string]any{
			"enabled": true, "interval": "30s # x", "scrapeTimeout": tricky, "scheme": tricky,
		}},
	})
	require.NoError(t, err, out)

	var sm struct {
		Spec struct {
			Endpoints []map[string]any `json:"endpoints"`
		} `json:"spec"`
	}
	require.NoError(t, yaml.Unmarshal(document(t, out, "ServiceMonitor"), &sm))
	require.Len(t, sm.Spec.Endpoints, 1)
	assert.Equal(t, "30s # x", sm.Spec.Endpoints[0]["interval"])
	assert.Equal(t, tricky, sm.Spec.Endpoints[0]["scrapeTimeout"])
	assert.Equal(t, tricky, sm.Spec.Endpoints[0]["scheme"])
}

// 빈 interval/scrapeTimeout/scheme 은 렌더링하지 않는다. scheme: "" 는 prometheus-operator CRD 가 거부한다.
func TestServiceMonitorOmitsEmptyValues(t *testing.T) {

	out := mustRender(t, map[string]any{
		"prometheus": map[string]any{"serviceMonitor": map[string]any{
			"enabled": true, "interval": "", "scrapeTimeout": "", "scheme": "",
		}},
	})

	var sm struct {
		Spec struct {
			Endpoints []map[string]any `json:"endpoints"`
		} `json:"spec"`
	}
	require.NoError(t, yaml.Unmarshal(document(t, out, "ServiceMonitor"), &sm))
	require.Len(t, sm.Spec.Endpoints, 1)
	for _, key := range []string{"interval", "scrapeTimeout", "scheme"} {

		assert.NotContains(t, sm.Spec.Endpoints[0], key)
	}
}
