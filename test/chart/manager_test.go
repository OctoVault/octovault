package chart

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"sigs.k8s.io/yaml"
)

// flags 컨테이너 인자를 이름 → 값으로. 값 없는 플래그(--leader-elect)는 "true" 다.
func flags(args []string) map[string]string {

	out := map[string]string{}
	for _, a := range args {
		name, value, found := strings.Cut(a, "=")
		if !found {

			value = "true"
		}
		out[name] = value
	}

	return out
}

func probes(v map[string]any) map[string]any {

	return map[string]any{"controller": map[string]any{"probes": v}}
}

func TestProbePort(t *testing.T) {

	c := manager(t, deployment(t, nil))
	assert.Equal(t, ":8081", flags(c.Args)["--health-probe-bind-address"])
	require.Len(t, c.Ports, 2)
	assert.Equal(t, int32(8081), c.Ports[0].ContainerPort)

	c = manager(t, deployment(t, probes(map[string]any{"port": 9090})))
	assert.Equal(t, ":9090", flags(c.Args)["--health-probe-bind-address"])
	assert.Equal(t, int32(9090), c.Ports[0].ContainerPort)
}

// helm upgrade --reuse-values 는 예전 차트의 값(healthz: ":8081", port 없음)을 그대로 쓴다.
func TestProbePort_LegacyHealthz(t *testing.T) {

	c := manager(t, deployment(t, probes(map[string]any{"port": nil, "healthz": ":9091"})))
	assert.Equal(t, ":9091", flags(c.Args)["--health-probe-bind-address"])
	assert.Equal(t, int32(9091), c.Ports[0].ContainerPort)

	c = manager(t, deployment(t, probes(map[string]any{"healthz": ":8081"})))
	assert.Equal(t, int32(8081), c.Ports[0].ContainerPort, "the old default agrees with the new one")
}

// 예전에는 ":" 만 떼어 숫자로 바꿔, "0.0.0.0:8081" 같은 값이 containerPort 0 이 됐다.
func TestProbePort_RejectsWhatItCannotRender(t *testing.T) {

	for name, v := range map[string]map[string]any{
		"bind address":           {"port": nil, "healthz": "0.0.0.0:8081"},
		"healthz disagrees":      {"healthz": ":9090"},
		"port out of range":      {"port": 70000},
		"port is not an integer": {"port": "8081"},
		"port is a fraction":     {"port": 80.5},
	} {
		t.Run(name, func(t *testing.T) {

			out, err := renderNoSchema(t, probes(v))
			require.Error(t, err, out)
			assert.Contains(t, out, "controller.probes")
		})
	}
}

func TestLogging(t *testing.T) {

	f := flags(manager(t, deployment(t, nil)).Args)
	assert.Equal(t, "info", f["--zap-log-level"])
	assert.Equal(t, "json", f["--zap-encoder"])

	logging := map[string]any{"level": "debug", "format": "console"}
	f = flags(manager(t, deployment(t, map[string]any{"controller": map[string]any{"logging": logging}})).Args)
	assert.Equal(t, "debug", f["--zap-log-level"])
	assert.Equal(t, "console", f["--zap-encoder"])

	for _, v := range []map[string]any{{"level": "warn"}, {"format": "text"}} {
		out, err := renderNoSchema(t, map[string]any{"controller": map[string]any{"logging": v}})
		require.Error(t, err, out)
		assert.Contains(t, out, "controller.logging")
	}
}

// 리더 선출 없이 둘 이상 띄우면 모든 replica 가 같은 객체를 동시에 reconcile 한다.
func TestReplicasNeedLeaderElection(t *testing.T) {

	out, err := render(t, map[string]any{"replicaCount": 2, "leaderElection": map[string]any{"enabled": false}})
	require.Error(t, err, out)
	assert.Contains(t, out, "leaderElection.enabled")

	d := deployment(t, map[string]any{"replicaCount": 2})
	assert.Equal(t, int32(2), *d.Spec.Replicas)
	_ = deployment(t, map[string]any{"replicaCount": 1, "leaderElection": map[string]any{"enabled": false}})
}

// 차트와 config/manager(kustomize) 는 같은 컨트롤러를 배포한다. 한쪽만 고치면 설치 방법에 따라 동작이 달라진다.
func TestDeploymentMatchesKustomize(t *testing.T) {

	b, err := os.ReadFile("../../config/manager/manager.yaml")
	require.NoError(t, err)

	var k *appsv1.Deployment
	for _, doc := range strings.Split(string(b), "\n---") {

		var d appsv1.Deployment
		require.NoError(t, yaml.Unmarshal([]byte(doc), &d))
		if d.Kind == "Deployment" {

			k = &d
		}
	}
	require.NotNil(t, k, "config/manager/manager.yaml has no Deployment")

	h := deployment(t, nil)
	hc, kc := manager(t, h), k.Spec.Template.Spec.Containers[0]
	hp, kp := h.Spec.Template.Spec, k.Spec.Template.Spec

	assert.Equal(t, *kp.TerminationGracePeriodSeconds, *hp.TerminationGracePeriodSeconds, "terminationGracePeriodSeconds")
	assert.Equal(t, kc.SecurityContext.ReadOnlyRootFilesystem, hc.SecurityContext.ReadOnlyRootFilesystem)
	assert.Equal(t, kc.SecurityContext.AllowPrivilegeEscalation, hc.SecurityContext.AllowPrivilegeEscalation)
	assert.Equal(t, kc.SecurityContext.Capabilities.Drop, hc.SecurityContext.Capabilities.Drop)
	assert.Equal(t, kp.SecurityContext.RunAsNonRoot, hp.SecurityContext.RunAsNonRoot)
	assert.Equal(t, kp.SecurityContext.SeccompProfile, hp.SecurityContext.SeccompProfile)

	assert.Equal(t, kc.Resources, hc.Resources, "resources")

	kf, hf := flags(kc.Args), flags(hc.Args)
	for _, name := range []string{"--leader-elect", "--health-probe-bind-address"} {

		assert.Equal(t, kf[name], hf[name], name)
	}

	for _, p := range []struct {
		name string
		k, h *corev1.Probe
	}{{"liveness", kc.LivenessProbe, hc.LivenessProbe}, {"readiness", kc.ReadinessProbe, hc.ReadinessProbe}} {

		assert.Equal(t, p.k.HTTPGet.Path, p.h.HTTPGet.Path, p.name)
		// 경로와 포트를 뺀 나머지(지연, 주기, 실패 기준)도 같아야 한다. 다르면 같은 멈춤에도 설치 방법에 따라 재시작
		// 시점이 달라진다.
		kh, hh := p.k.DeepCopy(), p.h.DeepCopy()
		kh.HTTPGet.Port, hh.HTTPGet.Port = intstr.IntOrString{}, intstr.IntOrString{}
		assert.Equal(t, kh, hh, p.name+" timing")
		bound := strings.TrimPrefix(kf["--health-probe-bind-address"], ":")
		assert.Equal(t, bound, p.k.HTTPGet.Port.String(), p.name+": kustomize probes the bound port")
	}
}
