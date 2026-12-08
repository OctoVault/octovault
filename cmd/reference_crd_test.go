package main

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
	"github.com/octovault/octovault/internal/github/reftest"
)

// CRD 의 organization, repository, path 패턴은 컨트롤러의 ghclient.ParseContentRef 와 같은 입력을 받고
// 거부해야 한다. 컨트롤러만 거부하면 잘못된 값이 admission 을 통과해 실패 상태로 남고, CRD 만 거부하면
// CRD 가 오래된 클러스터에서 그대로 통과한다.
func TestReferenceCRDValidationMatchesParser(t *testing.T) {

	env := &envtest.Environment{
		BinaryAssetsDirectory: firstEnvtestBinaryDir(),
		CRDDirectoryPaths:     []string{filepath.Join("..", "config", "crd", "bases")},
		ErrorIfCRDPathMissing: true,
	}
	cfg, err := env.Start()
	if err != nil {

		skipOrFailEnvtest(t, err)
	}
	t.Cleanup(func() { _ = env.Stop() })

	c, err := client.New(cfg, client.Options{Scheme: scheme})
	require.NoError(t, err)

	ctx := context.Background()
	for i, tc := range reftest.ReferenceCases {
		orepo := &octovaultv1alpha1.OctoRepository{
			ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("orepo-%d", i)},
			Spec: octovaultv1alpha1.OctoRepositorySpec{
				Organization:   tc.Spec.Organization,
				CredentialsRef: octovaultv1alpha1.NamespacedObjectRef{Name: "cred", Namespace: "default"},
			},
		}
		orepoErr := c.Create(ctx, orepo)

		ov := &octovaultv1alpha1.OctoVault{
			ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("ov-%d", i), Namespace: "default"},
			Spec: octovaultv1alpha1.OctoVaultSpec{
				OctoRepositoryRef: octovaultv1alpha1.LocalObjectRef{Name: orepo.Name},
				Repository:        tc.Spec.Repository,
				Path:              tc.Spec.Path,
				TargetName:        "out",
			},
		}
		ovErr := c.Create(ctx, ov)

		// owner 불일치는 형식 문제가 아니라 두 객체 사이의 관계라 CRD 로는 확인할 수 없다. 표에는 없다.
		assert.Equal(t, tc.OK, orepoErr == nil && ovErr == nil, "%+v: orepo err=%v, ov err=%v", tc.Spec, orepoErr, ovErr)
	}
}

// startCRDEnv config/crd/bases 의 CRD 만 설치한 API 서버에 붙은 클라이언트.
func startCRDEnv(t *testing.T) client.Client {

	t.Helper()
	env := &envtest.Environment{
		BinaryAssetsDirectory: firstEnvtestBinaryDir(),
		CRDDirectoryPaths:     []string{filepath.Join("..", "config", "crd", "bases")},
		ErrorIfCRDPathMissing: true,
	}
	cfg, err := env.Start()
	if err != nil {

		skipOrFailEnvtest(t, err)
	}
	t.Cleanup(func() { _ = env.Stop() })

	c, err := client.New(cfg, client.Options{Scheme: scheme})
	require.NoError(t, err)

	return c
}

// 참조 필드는 가리키는 객체의 이름 규칙을 따른다. credentialsRef.namespace 는 네임스페이스 이름(DNS-1123 label),
// credentialsRef.name 과 octoRepositoryRef.name 은 Secret 과 OctoRepository 의 이름(DNS-1123 subdomain)이다.
// 다른 값은 가리킬 수 있는 객체가 없으므로 admission 에서 거부한다.
func TestReferenceNameCRDValidation(t *testing.T) {

	c := startCRDEnv(t)
	ctx := context.Background()

	for i, tc := range []struct {
		ref octovaultv1alpha1.NamespacedObjectRef
		ok  bool
	}{
		{octovaultv1alpha1.NamespacedObjectRef{Namespace: "team-a", Name: "github.pat-1"}, true},
		{octovaultv1alpha1.NamespacedObjectRef{Namespace: strings.Repeat("a", 63), Name: strings.Repeat("a", 253)}, true},
		{octovaultv1alpha1.NamespacedObjectRef{Namespace: "team-a ", Name: "pat"}, false},
		{octovaultv1alpha1.NamespacedObjectRef{Namespace: "Team-a", Name: "pat"}, false},
		{octovaultv1alpha1.NamespacedObjectRef{Namespace: "team.a", Name: "pat"}, false},
		{octovaultv1alpha1.NamespacedObjectRef{Namespace: strings.Repeat("a", 64), Name: "pat"}, false},
		{octovaultv1alpha1.NamespacedObjectRef{Namespace: "team-a", Name: " pat"}, false},
		{octovaultv1alpha1.NamespacedObjectRef{Namespace: "team-a", Name: "Pat"}, false},
		{octovaultv1alpha1.NamespacedObjectRef{Namespace: "team-a", Name: "pat_1"}, false},
		{octovaultv1alpha1.NamespacedObjectRef{Namespace: "team-a", Name: strings.Repeat("a", 254)}, false},
	} {
		err := c.Create(ctx, &octovaultv1alpha1.OctoRepository{
			ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("cred-%d", i)},
			Spec:       octovaultv1alpha1.OctoRepositorySpec{Organization: "github.com/acme", CredentialsRef: tc.ref},
		})
		assert.Equal(t, tc.ok, err == nil, "credentialsRef %+v: err=%v", tc.ref, err)
	}

	for i, tc := range []struct {
		name string
		ok   bool
	}{
		{"org", true}, {"org.example-1", true}, {strings.Repeat("a", 253), true},
		{"Org", false}, {"org ", false}, {"org_1", false}, {strings.Repeat("a", 254), false},
	} {
		err := c.Create(ctx, &octovaultv1alpha1.OctoVault{
			ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("ref-%d", i), Namespace: "default"},
			Spec: octovaultv1alpha1.OctoVaultSpec{
				OctoRepositoryRef: octovaultv1alpha1.LocalObjectRef{Name: tc.name},
				Repository:        "repo",
				Path:              "values.yaml",
				TargetName:        "out",
			},
		})
		assert.Equal(t, tc.ok, err == nil, "octoRepositoryRef.name %q: err=%v", tc.name, err)
	}
}

// 목록 필드에는 상한이 있다(API conventions: 모든 목록에 maxItems). 상한까지는 받는다.
func TestOctoRepositoryListBoundsCRDValidation(t *testing.T) {

	c := startCRDEnv(t)
	ctx := context.Background()

	names := func(n int) []string {

		out := make([]string, n)
		for i := range out {

			out[i] = fmt.Sprintf("ns-%d", i)
		}

		return out
	}
	rules := func(n, namespaces int) []octovaultv1alpha1.ExternalSecretRule {

		out := make([]octovaultv1alpha1.ExternalSecretRule, n)
		for i := range out {

			out[i] = octovaultv1alpha1.ExternalSecretRule{Pattern: fmt.Sprintf("app-%d/**", i), Namespaces: names(namespaces)}
		}

		return out
	}

	type allowlist = octovaultv1alpha1.ExternalSecretsAllowlist
	external := func(l allowlist) octovaultv1alpha1.OctoRepositorySpec {

		return octovaultv1alpha1.OctoRepositorySpec{ExternalSecrets: &l}
	}

	for i, tc := range []struct {
		name string
		spec octovaultv1alpha1.OctoRepositorySpec
		ok   bool
	}{
		{"allowedNamespaces at the limit", octovaultv1alpha1.OctoRepositorySpec{AllowedNamespaces: names(1024)}, true},
		{"allowedNamespaces over the limit", octovaultv1alpha1.OctoRepositorySpec{AllowedNamespaces: names(1025)}, false},
		{"rules at the limit", external(allowlist{
			AwsSecretsManager: rules(256, 1), AwsParameterStore: rules(256, 1), NcpSecretManager: rules(256, 1),
		}), true},
		{"awsSecretsManager over the limit", external(allowlist{AwsSecretsManager: rules(257, 1)}), false},
		{"awsParameterStore over the limit", external(allowlist{AwsParameterStore: rules(257, 1)}), false},
		{"ncpSecretManager over the limit", external(allowlist{NcpSecretManager: rules(257, 1)}), false},
		{"rule namespaces at the limit", external(allowlist{AwsSecretsManager: rules(1, 1024)}), true},
		{"rule namespaces over the limit", external(allowlist{AwsSecretsManager: rules(1, 1025)}), false},
	} {
		tc.spec.Organization = "github.com/acme"
		tc.spec.CredentialsRef = octovaultv1alpha1.NamespacedObjectRef{Name: "cred", Namespace: "default"}
		err := c.Create(ctx, &octovaultv1alpha1.OctoRepository{
			ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("bounds-%d", i)},
			Spec:       tc.spec,
		})
		assert.Equal(t, tc.ok, err == nil, "%s: err=%v", tc.name, err)
	}
}
