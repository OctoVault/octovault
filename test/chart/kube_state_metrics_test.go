package chart

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"sigs.k8s.io/yaml"
)

// 객체의 상태(Ready, reason, phase)는 컨트롤러가 지표로 내보내지 않고, kube-state-metrics 의 CustomResourceState
// 가 API 서버에서 읽어 내보낸다(Flux 가 gotk_reconcile_condition 대신 gotk_resource_info 로 옮겨 간 방식). 차트는
// 그 설정(ConfigMap)과 kube-state-metrics 가 두 리소스를 읽을 권한(ClusterRole)을 metrics.kubeStateMetrics 로 켤 때만
// 만든다. 설정은 kube-state-metrics 가 쓰는 형식(pkg/customresourcestate 의 Metrics)이고, kube-state-metrics 는
// 맞는 CRD 가 없는 GVK 와 값이 없는 경로를 오류 없이 건너뛰므로 여기서 CRD 와 맞춰 본다.

const ksmConfigMapName = "octovault-kube-state-metrics"

// ksmConfig kube-state-metrics 의 CustomResourceStateMetrics 중 차트가 쓰는 필드. 엄격하게 디코딩해 필드 이름이
// 틀리면(kube-state-metrics 는 모르는 필드를 무시한다) 실패한다.
type ksmConfig struct {
	Kind string `json:"kind"`
	Spec struct {
		Resources []ksmResource `json:"resources"`
	} `json:"spec"`
}

type ksmResource struct {
	GroupVersionKind struct {
		Group   string `json:"group"`
		Version string `json:"version"`
		Kind    string `json:"kind"`
	} `json:"groupVersionKind"`
	ResourcePlural   string `json:"resourcePlural"`
	MetricNamePrefix string `json:"metricNamePrefix"`
	Metrics          []struct {
		Name string `json:"name"`
		Help string `json:"help"`
		Each struct {
			Type string `json:"type"`
			Info struct {
				LabelsFromPath map[string][]string `json:"labelsFromPath"`
			} `json:"info"`
		} `json:"each"`
		LabelsFromPath map[string][]string `json:"labelsFromPath"`
	} `json:"metrics"`
}

// ksmValues metrics.kubeStateMetrics 에 kv 를 넣은 values.
func ksmValues(kv map[string]any) map[string]any {

	return map[string]any{"metrics": map[string]any{"kubeStateMetrics": kv}}
}

// ksmDoc 렌더링 결과에서 kind 가 맞고 이름이 ksmConfigMapName 인 문서. 없으면 nil.
func ksmDoc(t *testing.T, out, kind string) []byte {

	t.Helper()
	for _, doc := range strings.Split(out, "\n---\n") {

		var meta struct {
			Kind     string `json:"kind"`
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
		}
		require.NoError(t, yaml.Unmarshal([]byte(doc), &meta), doc)
		if meta.Kind == kind && meta.Metadata.Name == ksmConfigMapName {

			return []byte(doc)
		}
	}

	return nil
}

// readCRDs config/crd/bases 의 CRD 를 kind 별로 읽는다.
func readCRDs(t *testing.T) map[string]apiextensionsv1.CustomResourceDefinition {

	t.Helper()
	files, err := filepath.Glob(filepath.Join(configDir, "crd", "bases", "*.yaml"))
	require.NoError(t, err)
	require.NotEmpty(t, files)

	crds := map[string]apiextensionsv1.CustomResourceDefinition{}
	for _, f := range files {

		b, err := os.ReadFile(f)
		require.NoError(t, err)

		var crd apiextensionsv1.CustomResourceDefinition
		require.NoError(t, yaml.Unmarshal(b, &crd), f)
		crds[crd.Spec.Names.Kind] = crd
	}

	return crds
}

// ksmSelector kube-state-metrics 경로의 목록 선택자("[type=Ready]": 배열에서 type 이 Ready 인 항목).
var ksmSelector = regexp.MustCompile(`^\[(\w+)=[^\]]+\]$`)

// schemaHasPath CRD 스키마에 kube-state-metrics 경로(path)가 있는지. 필드 이름은 properties 로, 선택자와 숫자
// 인덱스는 배열의 items 로 따라간다. 선택자의 키는 items 의 필드여야 한다. metadata 는 CRD 스키마가 필드를 적지
// 않으므로(ObjectMeta) 이름과 네임스페이스만 받는다.
func schemaHasPath(s *apiextensionsv1.JSONSchemaProps, path []string) bool {

	if len(path) > 0 && path[0] == "metadata" {

		return slices.Equal(path, []string{"metadata", "name"}) || slices.Equal(path, []string{"metadata", "namespace"})
	}

	for _, seg := range path {
		if s == nil {

			return false
		}

		if m := ksmSelector.FindStringSubmatch(seg); m != nil || isIndex(seg) {
			if s.Type != "array" || s.Items == nil || s.Items.Schema == nil {

				return false
			}

			s = s.Items.Schema
			if m != nil {
				if _, ok := s.Properties[m[1]]; !ok {

					return false
				}
			}

			continue
		}

		p, ok := s.Properties[seg]
		if !ok {

			return false
		}

		s = &p
	}

	return s != nil
}

func isIndex(seg string) bool {

	return seg != "" && strings.Trim(seg, "0123456789") == ""
}

// schemaHasPath 가 없는 경로를 거부하는지. 받기만 하면 TestKubeStateMetrics_ConfigMatchesTheCRDs 가 아무것도 확인하지
// 않는다.
func TestSchemaHasPath(t *testing.T) {

	ov := readCRDs(t)["OctoVault"].Spec.Versions[0].Schema.OpenAPIV3Schema
	assert.True(t, schemaHasPath(ov, []string{"status", "conditions", "[type=Ready]", "reason"}))
	assert.True(t, schemaHasPath(ov, []string{"status", "externalRefs", "0"}))
	assert.True(t, schemaHasPath(ov, []string{"metadata", "namespace"}))
	assert.False(t, schemaHasPath(ov, []string{"status", "resolvedKind"}))
	assert.False(t, schemaHasPath(ov, []string{"status", "conditions", "[kind=Ready]", "status"}))
	assert.False(t, schemaHasPath(ov, []string{"status", "phase", "0"}))
	assert.False(t, schemaHasPath(ov, []string{"metadata", "labels", "team"}))
}

func TestKubeStateMetrics_OffByDefault(t *testing.T) {

	out := mustRender(t, nil)
	assert.Nil(t, ksmDoc(t, out, "ConfigMap"))
	assert.Nil(t, ksmDoc(t, out, "ClusterRole"))
	assert.Nil(t, ksmDoc(t, out, "ClusterRoleBinding"))
}

// 설정은 두 CRD 를 하나씩, 제공되는 버전과 복수형으로 가리키고, 모든 라벨 경로가 CRD 스키마에 있다. 라벨은
// 객체마다 하나의 시리즈를 이루는 값만 쓴다(아래 wantLabels 의 이유 참고).
func TestKubeStateMetrics_ConfigMatchesTheCRDs(t *testing.T) {

	out := mustRender(t, ksmValues(map[string]any{"enabled": true, "namespace": "monitoring"}))

	doc := ksmDoc(t, out, "ConfigMap")
	require.NotNil(t, doc, out)

	var cm corev1.ConfigMap
	require.NoError(t, yaml.UnmarshalStrict(doc, &cm), string(doc))
	assert.Equal(t, "monitoring", cm.Namespace,
		"the ConfigMap is mounted by kube-state-metrics, so it lives in its namespace")
	require.Contains(t, cm.Data, "config.yaml",
		"the key kube-state-metrics' chart mounts by default (customResourceState.key)")

	var cfg ksmConfig
	require.NoError(t, yaml.UnmarshalStrict([]byte(cm.Data["config.yaml"]), &cfg), cm.Data["config.yaml"])
	assert.Equal(t, "CustomResourceStateMetrics", cfg.Kind)

	// observedRevision(커밋마다 새 값), message(자유 문장), lastSyncedTime 은 객체마다 시리즈가 끝없이 늘어나므로 넣지
	// 않는다. reason 과 phase 는 api/v1alpha1 의 고정된 값, resolved_type 은 ConfigMap/Secret 뿐이고,
	// octorepository 는 객체마다 하나다.
	wantLabels := map[string][]string{
		"OctoVault":      {"name", "namespace", "octorepository", "phase", "ready", "reason", "resolved_type"},
		"OctoRepository": {"name", "phase", "ready", "reason"},
	}

	crds := readCRDs(t)
	kinds := make([]string, 0, len(cfg.Spec.Resources))
	for _, r := range cfg.Spec.Resources {

		gvk := r.GroupVersionKind
		kinds = append(kinds, gvk.Kind)

		crd, ok := crds[gvk.Kind]
		require.True(t, ok, "%s: no such CRD", gvk.Kind)
		assert.Equal(t, crd.Spec.Group, gvk.Group, gvk.Kind)
		assert.Equal(t, crd.Spec.Names.Plural, r.ResourcePlural, gvk.Kind)
		assert.Equal(t, "octovault", r.MetricNamePrefix, gvk.Kind)

		var version *apiextensionsv1.CustomResourceDefinitionVersion
		for i := range crd.Spec.Versions {
			if crd.Spec.Versions[i].Name == gvk.Version && crd.Spec.Versions[i].Served {

				version = &crd.Spec.Versions[i]
			}
		}
		require.NotNil(t, version,
			"%s: version %s is not served; kube-state-metrics would skip it silently", gvk.Kind, gvk.Version)

		require.Len(t, r.Metrics, 1, gvk.Kind)
		m := r.Metrics[0]
		assert.Equal(t, "resource_info", m.Name, gvk.Kind)
		assert.Equal(t, "Info", m.Each.Type, gvk.Kind)
		assert.NotEmpty(t, m.Help, gvk.Kind)

		labels := make([]string, 0, len(m.LabelsFromPath)+len(m.Each.Info.LabelsFromPath))
		for name, path := range m.LabelsFromPath {

			labels = append(labels, name)
			assert.True(t, schemaHasPath(version.Schema.OpenAPIV3Schema, path),
				"%s: label %s: %v is not in the CRD schema", gvk.Kind, name, path)
		}
		for name, path := range m.Each.Info.LabelsFromPath {

			labels = append(labels, name)
			assert.Equal(t, []string{"metadata", "name"}, path, "%s: label %s", gvk.Kind, name)
		}
		slices.Sort(labels)
		assert.Equal(t, wantLabels[gvk.Kind], labels, gvk.Kind)
		ready := []string{"status", "conditions", "[type=Ready]"}
		assert.Equal(t, append(slices.Clone(ready), "status"), m.LabelsFromPath["ready"], gvk.Kind)
		assert.Equal(t, append(slices.Clone(ready), "reason"), m.LabelsFromPath["reason"], gvk.Kind)
	}

	slices.Sort(kinds)
	assert.Equal(t, []string{"OctoRepository", "OctoVault"}, kinds,
		"each CRD exactly once (kube-state-metrics exits on a duplicate GVK)")
}

// ClusterRole 은 kube-state-metrics 가 두 리소스를 읽는 데 필요한 list, watch 만 준다. 바인딩은 subjects 를 줄 때만
// 만든다(kube-prometheus-stack 처럼 kube-state-metrics 의 rbac.extraRules 로 줄 수도 있다).
func TestKubeStateMetrics_RBAC(t *testing.T) {

	crds := readCRDs(t)
	want := grants([]rbacv1.PolicyRule{{
		APIGroups: []string{crds["OctoVault"].Spec.Group},
		Resources: []string{crds["OctoVault"].Spec.Names.Plural, crds["OctoRepository"].Spec.Names.Plural},
		Verbs:     []string{"list", "watch"},
	}})

	out := mustRender(t, ksmValues(map[string]any{"enabled": true}))
	assert.Equal(t, want, grants(renderedRules(t, out, "ClusterRole", ksmConfigMapName)))
	assert.Nil(t, ksmDoc(t, out, "ClusterRoleBinding"), "no binding without subjects")

	doc := ksmDoc(t, out, "ConfigMap")
	require.NotNil(t, doc)

	var cm corev1.ConfigMap
	require.NoError(t, yaml.UnmarshalStrict(doc, &cm), string(doc))
	assert.Equal(t, namespace, cm.Namespace, "an empty namespace means the release namespace")

	subject := map[string]any{"kind": "ServiceAccount", "name": "kube-state-metrics", "namespace": "monitoring"}
	out = mustRender(t, ksmValues(map[string]any{"enabled": true, "subjects": []any{subject}}))

	doc = ksmDoc(t, out, "ClusterRoleBinding")
	require.NotNil(t, doc, out)

	var b rbacv1.ClusterRoleBinding
	require.NoError(t, yaml.UnmarshalStrict(doc, &b), string(doc))
	assert.Equal(t, rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: ksmConfigMapName}, b.RoleRef)
	assert.Equal(t, []rbacv1.Subject{
		{Kind: "ServiceAccount", Name: "kube-state-metrics", Namespace: "monitoring"},
	}, b.Subjects)

	// rbac.create=false 면 차트는 RBAC 를 만들지 않는다. 설정은 그대로 만든다.
	out = mustRender(t, map[string]any{
		"rbac":    map[string]any{"create": false},
		"metrics": map[string]any{"kubeStateMetrics": map[string]any{"enabled": true, "subjects": []any{subject}}},
	})
	assert.Nil(t, ksmDoc(t, out, "ClusterRole"))
	assert.Nil(t, ksmDoc(t, out, "ClusterRoleBinding"))
	assert.NotNil(t, ksmDoc(t, out, "ConfigMap"))
}
