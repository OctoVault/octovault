package chart

import (
	"os"
	"path/filepath"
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
