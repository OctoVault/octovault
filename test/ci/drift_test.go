package ci

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"sigs.k8s.io/yaml"
)

// 같은 사실을 두 곳에 적은 설정은 한쪽만 바뀌기 쉽다. 생성물이나 실제로 쓰이는 쪽을 기준으로 다른 쪽이 따라오는지
// 확인한다.

// make docker-buildx 의 기본 플랫폼은 릴리스 이미지의 플랫폼과 같다. Makefile 이 더 많은 플랫폼을 빌드하면 릴리스가
// 검증하지 않은 이미지를 사용자가 만들어 쓰고, 더 적으면 직접 빌드한 이미지가 릴리스와 다른 노드에서 돌지 못한다.
func TestMakefilePlatformsMatchTheRelease(t *testing.T) {

	mk, err := os.ReadFile(filepath.Join(repoRoot, "Makefile"))
	require.NoError(t, err)
	var makefile string
	for _, line := range strings.Split(string(mk), "\n") {
		if v, ok := strings.CutPrefix(line, "PLATFORMS ?="); ok {

			makefile = strings.TrimSpace(v)
		}
	}
	require.NotEmpty(t, makefile, "Makefile has no PLATFORMS ?= line")

	b, err := os.ReadFile(filepath.Join(repoRoot, ".github/workflows/release.yml"))
	require.NoError(t, err)
	var wf struct {
		Env map[string]string `json:"env"`
	}
	require.NoError(t, yaml.Unmarshal(b, &wf))
	require.NotEmpty(t, wf.Env["PLATFORMS"], "release.yml has no env.PLATFORMS")

	assert.ElementsMatch(t, strings.Split(wf.Env["PLATFORMS"], ","), strings.Split(makefile, ","))
}

// PROJECT 의 namespaced 는 생성된 CRD 의 scope 와 같다. kubebuilder 는 PROJECT 를 보고 webhook 과 다시 만드는
// 스캐폴드(kubebuilder alpha generate)를 만든다. 틀리면 cluster 범위 리소스에 namespace 범위 코드가 생긴다.
func TestProjectScopesMatchTheCRDs(t *testing.T) {

	b, err := os.ReadFile(filepath.Join(repoRoot, "PROJECT"))
	require.NoError(t, err)
	var project struct {
		Resources []struct {
			Kind string `json:"kind"`
			API  struct {
				Namespaced bool `json:"namespaced"`
			} `json:"api"`
		} `json:"resources"`
	}
	require.NoError(t, yaml.Unmarshal(b, &project))

	crds, err := filepath.Glob(filepath.Join(repoRoot, "config/crd/bases/*.yaml"))
	require.NoError(t, err)
	scope := map[string]apiextensionsv1.ResourceScope{}
	for _, f := range crds {

		raw, err := os.ReadFile(f)
		require.NoError(t, err)
		var crd apiextensionsv1.CustomResourceDefinition
		require.NoError(t, yaml.Unmarshal(raw, &crd))
		scope[crd.Spec.Names.Kind] = crd.Spec.Scope
	}

	require.Len(t, project.Resources, len(scope), "PROJECT lists every CRD")
	for _, r := range project.Resources {

		want := apiextensionsv1.ClusterScoped
		if r.API.Namespaced {

			want = apiextensionsv1.NamespaceScoped
		}
		assert.Equal(t, scope[r.Kind], want, r.Kind)
	}
}
