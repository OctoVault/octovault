package chart

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	rbacv1 "k8s.io/api/rbac/v1"
	"sigs.k8s.io/yaml"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
)

// 차트와 config/(kustomize)는 같은 컨트롤러를 배포하는 두 경로다. 생성물(config/)을 기준으로, 차트가 손으로
// 옮긴 사본이 같은 내용인지 확인한다. 한쪽만 고치면 배포 방법에 따라 권한이나 CRD 가 달라진다.

const configDir = "../../config"

// grant 규칙 하나를 (그룹, 리소스, 이름, 동사) 단위로 펼친 권한 하나.
type grant struct{ group, resource, name, verb string }

// grants 규칙 목록이 주는 권한 집합. 같은 권한을 여러 규칙으로 나눠 적어도 같은 집합이 된다.
func grants(rules []rbacv1.PolicyRule) []grant {

	var out []grant
	for _, r := range rules {

		names := r.ResourceNames
		if len(names) == 0 {

			names = []string{""}
		}

		for _, g := range r.APIGroups {
			for _, res := range r.Resources {
				for _, n := range names {
					for _, v := range r.Verbs {

						out = append(out, grant{g, res, n, v})
					}
				}
			}
		}
	}

	slices.SortFunc(out, func(a, b grant) int {

		return strings.Compare(a.group+"/"+a.resource+"/"+a.name+"/"+a.verb, b.group+"/"+b.resource+"/"+b.name+"/"+b.verb)
	})

	return slices.Compact(out)
}

// readRules config/ 의 Role 이나 ClusterRole 파일의 규칙.
func readRules(t *testing.T, rel string) []rbacv1.PolicyRule {

	t.Helper()
	b, err := os.ReadFile(filepath.Join(configDir, rel))
	require.NoError(t, err)

	var role rbacv1.ClusterRole
	require.NoError(t, yaml.Unmarshal(b, &role), rel)

	return role.Rules
}

// renderedRules 렌더링 결과에서 kind 와 이름이 맞는 Role/ClusterRole 의 규칙.
func renderedRules(t *testing.T, out, kind, name string) []rbacv1.PolicyRule {

	t.Helper()
	for _, doc := range strings.Split(out, "\n---\n") {

		var role rbacv1.ClusterRole
		require.NoError(t, yaml.Unmarshal([]byte(doc), &role), doc)
		if role.Kind == kind && role.Name == name {

			return role.Rules
		}
	}
	t.Fatalf("no %s %q in the rendered chart", kind, name)

	return nil
}

func TestChartRBACMatchesConfig(t *testing.T) {

	// 보안 metrics 의 tokenreviews/subjectaccessreviews 는 config/ 에서 metrics_auth_role.yaml 로 따로 있다.
	out := mustRender(t, map[string]any{"controller": map[string]any{"metrics": map[string]any{"enabled": false}}})

	manager := renderedRules(t, out, "ClusterRole", "octovault")
	assert.Equal(t, grants(readRules(t, "rbac/role.yaml")), grants(manager),
		"the chart ClusterRole must grant what config/rbac/role.yaml (the +kubebuilder:rbac markers) grants")

	leader := renderedRules(t, out, "Role", "octovault-leader-election")
	assert.Equal(t, grants(readRules(t, "rbac/leader_election_role.yaml")), grants(leader),
		"charts/octovault/templates/leader-election-role.yaml must match config/rbac/leader_election_role.yaml")
}

// 리더 선출 Role 은 client-go 의 LeaseLock(controller-runtime 의 기본 lock)이 쓰는 동사만 준다. LeaseLock 은 Lease 를
// Get, Create, Update 로만 다루고(watch, list, patch, delete 없음, ReleaseOnCancel 도 Update), 리더 이벤트는
// core/v1 이벤트로 남긴다(record.EventRecorder: create, patch). 남는 동사는 이 네임스페이스의 다른 Lease 를 지우거나
// 고칠 수 있게 한다.
func TestLeaderElectionRoleGrantsWhatLeaseLockUses(t *testing.T) {

	want := grants([]rbacv1.PolicyRule{
		{
			APIGroups: []string{"coordination.k8s.io"}, Resources: []string{"leases"},
			Verbs: []string{"get", "create", "update"},
		},
		{APIGroups: []string{""}, Resources: []string{"events"}, Verbs: []string{"create", "patch"}},
	})
	assert.Equal(t, want, grants(readRules(t, "rbac/leader_election_role.yaml")))
}

// config/rbac 의 사용자용 역할(admin/editor/viewer)이 이 프로젝트의 리소스를 실제 API 그룹으로 가리키는지.
// 처음 스캐폴드의 octovault.octovault.it 가 남아 있어, 바인딩해도 아무 권한이 생기지 않은 적이 있다.
func TestConfigRolesUseTheAPIGroup(t *testing.T) {

	files, err := filepath.Glob(filepath.Join(configDir, "rbac", "*.yaml"))
	require.NoError(t, err)

	for _, f := range files {

		b, err := os.ReadFile(f)
		require.NoError(t, err)

		var role rbacv1.ClusterRole
		if yaml.Unmarshal(b, &role) != nil || (role.Kind != "ClusterRole" && role.Kind != "Role") {

			continue
		}

		for _, r := range role.Rules {
			for _, res := range r.Resources {
				if base, _, _ := strings.Cut(res, "/"); base == "octovaults" || base == "octorepositories" {

					assert.Equal(t, []string{octovaultv1alpha1.GroupVersion.Group}, r.APIGroups, "%s: %s", filepath.Base(f), res)
				}
			}
		}
	}
}

// 차트의 crds/ 는 config/crd/bases 의 사본이어야 한다(make helm-sync-crds).
func TestChartCRDsMatchConfig(t *testing.T) {

	generated, err := filepath.Glob(filepath.Join(configDir, "crd", "bases", "*.yaml"))
	require.NoError(t, err)
	require.NotEmpty(t, generated)

	copies, err := filepath.Glob(filepath.Join(chartDir, "crds", "*.yaml"))
	require.NoError(t, err)
	require.Len(t, copies, len(generated), "chart crds/ must hold exactly the generated CRDs")

	for _, g := range generated {

		want, err := os.ReadFile(g)
		require.NoError(t, err)

		got, err := os.ReadFile(filepath.Join(chartDir, "crds", filepath.Base(g)))
		require.NoError(t, err, "run make helm-sync-crds")

		assert.True(t, bytes.Equal(want, got),
			"charts/octovault/crds/%s differs from config/crd/bases; run make helm-sync-crds", filepath.Base(g))
	}
}
