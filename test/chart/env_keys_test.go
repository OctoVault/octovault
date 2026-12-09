package chart

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/octovault/octovault/internal/config"
)

// 차트가 controller.env, controller.ncp, controller.tenancy 로 렌더링하는 변수는 컨트롤러가 읽는 변수
// (config.Keys, config.Load 가 읽는 것)와 같은 집합이다. 컨트롤러가 새 설정을 읽게 됐는데 차트에 넣을 곳이
// 없거나, 차트가 컨트롤러가 읽지 않는 변수를 렌더링하면(이름 오타 등) 실패한다.
func TestEnv_ChartRendersExactlyTheControllerKeys(t *testing.T) {

	var rendered []string
	for _, values := range []map[string]any{
		ctrl(map[string]any{
			"ncp":     ncpWithSecret(),
			"tenancy": map[string]any{"requireAllowedNamespaces": true, "requireExternalSecretAllowlist": true},
		}),
		ctrl(map[string]any{"ncp": map[string]any{"enabled": true, "useServerRole": true}}),
	} {
		for name := range envOf(t, manager(t, deployment(t, values))) {
			if !slices.Contains(rendered, name) {

				rendered = append(rendered, name)
			}
		}
	}
	slices.Sort(rendered)

	assert.Equal(t, config.Keys(), rendered)
}
