package chart

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/yaml"
)

// 기본 이미지는 차트와 같은 릴리스에서 만든 이미지(v<appVersion>)여야 한다. values.yaml 에 태그를 적어 두면
// appVersion 을 올려도 이전 컨트롤러가 배포되고, 그 컨트롤러는 새 차트 값을 모르고 무시한다.
func TestDefaultImageIsTheChartRelease(t *testing.T) {

	b, err := os.ReadFile(filepath.Join(chartDir, "Chart.yaml"))
	require.NoError(t, err)

	var chart struct {
		AppVersion string `json:"appVersion"`
	}
	require.NoError(t, yaml.Unmarshal(b, &chart))
	require.NotEmpty(t, chart.AppVersion)

	assert.Equal(t, "ghcr.io/octovault/octovault-operator:v"+chart.AppVersion, manager(t, deployment(t, nil)).Image)

	explicit := manager(t, deployment(t, map[string]any{"image": map[string]any{"tag": "dev-123"}}))
	assert.Equal(t, "ghcr.io/octovault/octovault-operator:dev-123", explicit.Image)
}

// 이미지는 한 이름으로 낸다. 사용자가 받는 두 배포 방법, 차트와 config/manager(kustomize)는 release.yml 이 올리는 저장소를
// 기본으로 가리켜야 한다. 다르면 helm install 이나 kubectl apply -k 가 릴리스에 없는(또는 남의) 이미지를 쓴다. Makefile 의
// IMG 는 개발자가 빌드해 올리는 이미지라 일부러 다르다(test/ci TestPushTargetsDoNotDefaultToTheReleaseImage).
func TestImageMatchesKustomizeAndRelease(t *testing.T) {

	b, err := os.ReadFile(filepath.Join(chartDir, "..", "..", ".github", "workflows", "release.yml"))
	require.NoError(t, err)

	var release struct {
		Env map[string]string `json:"env"`
	}
	require.NoError(t, yaml.Unmarshal(b, &release))
	repo := release.Env["IMAGE_REPO"]
	require.NotEmpty(t, repo, "release.yml env.IMAGE_REPO")

	chartRepo, _, _ := strings.Cut(manager(t, deployment(t, nil)).Image, ":")
	assert.Equal(t, repo, chartRepo, "chart default image")

	b, err = os.ReadFile(filepath.Join(configDir, "manager", "kustomization.yaml"))
	require.NoError(t, err)

	var k struct {
		Images []struct {
			Name    string `json:"name"`
			NewName string `json:"newName"`
		} `json:"images"`
	}
	require.NoError(t, yaml.Unmarshal(b, &k))
	require.Len(t, k.Images, 1)
	assert.Equal(t, "controller", k.Images[0].Name, "config/manager/manager.yaml uses the controller placeholder")
	assert.Equal(t, repo, k.Images[0].NewName, "config/manager/kustomization.yaml image")
}
