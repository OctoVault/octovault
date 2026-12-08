package main

import (
	"context"
	"errors"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
)

// 설치된 CRD 의 스키마 리비전이 이 컨트롤러가 기대하는 값보다 낮거나 없으면 시작하지 않아야 한다.
// 옛 CRD 에서는 모르는 필드가 조용히 지워지고(allowedNamespaces 가 사라지면 제한이 풀린다) 새 검증 규칙이 없다.
func TestVerifyCRDs(t *testing.T) {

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

	ctx := context.Background()
	c, err := client.New(cfg, client.Options{Scheme: scheme})
	require.NoError(t, err)

	require.NoError(t, verifyCRDs(ctx, c), "the CRDs from this repository are current")

	setRevision := func(name string, revision *string) {

		crd := &unstructured.Unstructured{}
		crd.SetGroupVersionKind(crdGVK)
		require.NoError(t, c.Get(ctx, client.ObjectKey{Name: name}, crd))

		annotations := crd.GetAnnotations()
		if revision == nil {

			delete(annotations, octovaultv1alpha1.SchemaRevisionAnnotation)
		} else {

			annotations[octovaultv1alpha1.SchemaRevisionAnnotation] = *revision
		}
		crd.SetAnnotations(annotations)
		require.NoError(t, c.Update(ctx, crd))
	}
	revision := func(n int) *string {

		s := strconv.Itoa(n)

		return &s
	}

	// 컨트롤러만 이전 버전으로 되돌린 경우: CRD 가 더 새로워도 시작한다.
	setRevision(octoVaultCRD, revision(octovaultv1alpha1.SchemaRevision+1))
	require.NoError(t, verifyCRDs(ctx, c))

	// OctoVault CRD 만 오래돼도 막는다. 필드 존재만 보던 이전 확인은 OctoRepository CRD 만 봤다.
	setRevision(octoVaultCRD, revision(octovaultv1alpha1.SchemaRevision-1))
	err = verifyCRDs(ctx, c)
	require.True(t, errors.Is(err, errStaleCRD), "an older OctoVault CRD must be reported: %v", err)
	require.ErrorContains(t, err, octoVaultCRD)

	// 리비전 annotation 이 없는 CRD(이 확인이 생기기 전 릴리스)도 오래된 것으로 본다.
	setRevision(octoVaultCRD, revision(octovaultv1alpha1.SchemaRevision))
	setRevision(octoRepositoryCRD, nil)
	err = verifyCRDs(ctx, c)
	require.True(t, errors.Is(err, errStaleCRD), "a CRD without a revision must be reported: %v", err)

	// 실행 중에 옛 CRD 가 다시 적용되면 주기 확인이 매니저를 멈춘다.
	watchCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	err = watchCRDs(c, 10*time.Millisecond)(watchCtx)
	require.True(t, errors.Is(err, errStaleCRD), "the periodic re-check must stop the manager: %v", err)
}
