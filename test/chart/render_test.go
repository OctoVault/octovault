package chart

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/yaml"
)

// 차트를 helm template 으로 렌더링해 결과를 확인한다. helm 이 없으면 건너뛰지만, CI(CI 환경 변수가 있을 때)에서는
// 실패한다. helm 이 빠진 CI 가 테스트를 하나도 돌리지 않고 통과하지 않도록.

const (
	chartDir    = "../../charts/octovault"
	releaseName = "octovault"
	namespace   = "octovault-system"
)

// render values 를 파일로 써서 helm template 에 넘기고, 출력과 에러를 돌려준다.
func render(t *testing.T, values map[string]any) (string, error) {

	t.Helper()

	return renderDir(t, chartDir, values)
}

// renderNoSchema values.schema.json 검증 없이(helm --skip-schema-validation, Helm 3.16+) 렌더링한다. schema 는
// 조기 보고용이고 템플릿 검증이 최종 방어선이므로, 템플릿 자체 검증은 이것으로 확인한다.
func renderNoSchema(t *testing.T, values map[string]any) (string, error) {

	t.Helper()

	return renderDir(t, chartDir, values, "--skip-schema-validation")
}

// renderChart dir 의 차트를 기본 values 로 렌더링하고, 실패하면 테스트를 멈춘다.
func renderChart(t *testing.T, dir string) string {

	t.Helper()
	out, err := renderDir(t, dir, nil)
	require.NoError(t, err, out)

	return out
}

// renderDir dir 의 차트를 helm template 으로 렌더링한다.
func renderDir(t *testing.T, dir string, values map[string]any, flags ...string) (string, error) {

	t.Helper()
	helm, err := exec.LookPath("helm")
	if err != nil {
		if os.Getenv("CI") != "" {

			t.Fatal("helm not found in PATH; the chart tests must run in CI")
		}
		t.Skip("helm not found in PATH")
	}

	cmdArgs := []string{"template", releaseName, dir, "--namespace", namespace}
	if values != nil {

		b, err := yaml.Marshal(values)
		require.NoError(t, err)
		path := filepath.Join(t.TempDir(), "values.yaml")
		require.NoError(t, os.WriteFile(path, b, 0o600))
		cmdArgs = append(cmdArgs, "--values", path)
	}
	cmdArgs = append(cmdArgs, flags...)

	out, err := exec.Command(helm, cmdArgs...).CombinedOutput()

	return string(out), err
}

// mustRender 렌더링이 실패하면 테스트를 멈춘다.
func mustRender(t *testing.T, values map[string]any) string {

	t.Helper()
	out, err := render(t, values)
	require.NoError(t, err, out)

	return out
}

// document 렌더링 결과에서 kind 가 맞는 첫 문서.
func document(t *testing.T, out, kind string) []byte {

	t.Helper()
	for _, doc := range strings.Split(out, "\n---\n") {

		var meta struct {
			Kind string `json:"kind"`
		}
		require.NoError(t, yaml.Unmarshal([]byte(doc), &meta), doc)
		if meta.Kind == kind {

			return []byte(doc)
		}
	}
	t.Fatalf("no %s in the rendered chart:\n%s", kind, out)

	return nil
}

// deployment 렌더링 결과에서 컨트롤러 Deployment 를 엄격하게 디코딩한다. 모르는 필드나 타입이 맞지 않는 값은
// API 서버가 거부하므로 여기서도 실패로 본다.
func deployment(t *testing.T, values map[string]any) *appsv1.Deployment {

	t.Helper()

	return decodeDeployment(t, mustRender(t, values))
}

// deploymentNoSchema deployment 와 같지만 values.schema.json 검증 없이 렌더링한다(renderNoSchema).
func deploymentNoSchema(t *testing.T, values map[string]any) *appsv1.Deployment {

	t.Helper()
	out, err := renderNoSchema(t, values)
	require.NoError(t, err, out)

	return decodeDeployment(t, out)
}

// decodeDeployment 렌더링 결과의 Deployment 를 엄격하게 디코딩한다.
func decodeDeployment(t *testing.T, out string) *appsv1.Deployment {

	t.Helper()
	doc := document(t, out, "Deployment")

	var d appsv1.Deployment
	require.NoError(t, yaml.UnmarshalStrict(doc, &d), string(doc))

	return &d
}

// manager 컨트롤러 컨테이너.
func manager(t *testing.T, d *appsv1.Deployment) corev1.Container {

	t.Helper()
	for _, c := range d.Spec.Template.Spec.Containers {

		if c.Name == "manager" {

			return c
		}
	}
	t.Fatal("no manager container")

	return corev1.Container{}
}

// envOf 이름별 env 값. 같은 이름이 두 번 나오면 실패한다.
func envOf(t *testing.T, c corev1.Container) map[string]corev1.EnvVar {

	t.Helper()
	m := map[string]corev1.EnvVar{}
	for _, e := range c.Env {

		_, dup := m[e.Name]
		require.Falsef(t, dup, "env %s is rendered more than once", e.Name)
		m[e.Name] = e
	}

	return m
}
