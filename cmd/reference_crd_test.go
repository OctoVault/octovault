package main

import (
	"context"
	"fmt"
	"path/filepath"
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
