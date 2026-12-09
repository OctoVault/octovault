package main

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
)

// RBAC(두 CRD 에 대한 get)는 internal/controller/octorepository_controller.go 의 마커에 있다.

// errStaleCRD 설치된 CRD 가 이 컨트롤러가 기대하는 스키마보다 오래됐다.
var errStaleCRD = errors.New("installed CRDs are older than this controller")

const (
	octoRepositoryCRD = "octorepositories.octovault.it"
	octoVaultCRD      = "octovaults.octovault.it"
)

// checkedCRDs 시작할 때와 실행 중에 스키마 리비전을 확인하는 CRD.
var checkedCRDs = []string{octoRepositoryCRD, octoVaultCRD}

var crdGVK = schema.GroupVersionKind{Group: "apiextensions.k8s.io", Version: "v1", Kind: "CustomResourceDefinition"}

// verifyCRDs 설치된 두 CRD 의 스키마 리비전(octovault.it/schema-revision)이 이 컨트롤러가 기대하는
// octovaultv1alpha1.SchemaRevision 이상인지 확인한다.
//
// helm upgrade 는 차트의 crds/ 를 갱신하지 않는다. 옛 CRD 에서는 API 서버가 모르는 필드를 지워 버리고(예:
// allowedNamespaces, externalSecrets 가 사라지면 "모두 허용"이 된다) 새 검증 규칙 없이 값을 받는다(예: 경로의
// ".."). 필드 몇 개가 있는지만 보면 OctoVault CRD 나 필드 형태가 바뀐 것을 놓치므로, 스키마가 바뀔 때마다
// 올리는 리비전 하나로 판단한다. 리비전이 더 높은 CRD(컨트롤러만 되돌린 경우)는 받아들인다.
//
// 오래됐으면 errStaleCRD 를 돌려 시작을 막는다(fail-closed). CRD 를 읽지 못하면(권한 등) 판단할 수 없으므로
// 그 오류를 그대로 돌려준다. 호출자는 이때도 시작하지 않는다.
func verifyCRDs(ctx context.Context, c client.Reader) error {
	for _, name := range checkedCRDs {

		crd := &unstructured.Unstructured{}
		crd.SetGroupVersionKind(crdGVK)
		if err := c.Get(ctx, client.ObjectKey{Name: name}, crd); err != nil {

			return fmt.Errorf("read CRD %s: %w", name, err)
		}

		raw := crd.GetAnnotations()[octovaultv1alpha1.SchemaRevisionAnnotation]
		installed, err := strconv.Atoi(raw)
		if err != nil || installed < octovaultv1alpha1.SchemaRevision {

			return fmt.Errorf("%w: %s has schema revision %q, this controller needs %d or later; apply the CRDs "+
				"of this release before starting it (kubectl apply -f charts/octovault/crds/)",
				errStaleCRD, name, raw, octovaultv1alpha1.SchemaRevision)
		}
	}

	return nil
}

// crdRecheckInterval 실행 중에 CRD 를 다시 확인하는 주기.
const crdRecheckInterval = time.Minute

// watchCRDs 실행 중에도 CRD 를 주기적으로 다시 확인한다. 옛 CRD 가 다시 적용되면(예: 옛 차트로 crds/ 를
// 손으로 apply) errStaleCRD 를 돌려 매니저를 멈춘다. 재시작하면 시작 시 확인에서 막힌다. 그 사이(최대
// interval) 열리는 틈은 남는다.
//
// CRD 를 읽지 못한 것(일시적인 API 오류 등)으로는 멈추지 않는다. 시작할 때 한 번 확인했고, API 서버가
// 잠깐 흔들릴 때마다 재시작하면 그쪽이 더 큰 장애가 된다.
func watchCRDs(c client.Reader, interval time.Duration) func(context.Context) error {

	return func(ctx context.Context) error {

		t := time.NewTicker(interval)
		defer t.Stop()

		for {
			select {
			case <-ctx.Done():

				return nil
			case <-t.C:
			}

			err := verifyCRDs(ctx, c)
			if errors.Is(err, errStaleCRD) {

				return err
			}

			if err != nil && ctx.Err() == nil {

				logf.FromContext(ctx).Error(err, "failed to re-check the installed CRDs; will retry")
			}
		}
	}
}
