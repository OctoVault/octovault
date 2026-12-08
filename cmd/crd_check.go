package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

// RBAC(이 CRD 하나에 대한 get)는 internal/controller/octorepository_controller.go 의 마커에 있다.

// errStaleCRD 설치된 CRD 가 이 컨트롤러가 기대하는 필드를 모른다.
var errStaleCRD = errors.New("installed CRDs are older than this controller")

const octoRepositoryCRD = "octorepositories.octovault.it"

var (
	crdGVK = schema.GroupVersionKind{Group: "apiextensions.k8s.io", Version: "v1", Kind: "CustomResourceDefinition"}

	// allowedNamespacesSchemaPath CRD 버전 안에서 spec.allowedNamespaces 스키마의 위치.
	allowedNamespacesSchemaPath = specFieldSchemaPath("allowedNamespaces")

	// externalSecretsSchemaPath CRD 버전 안에서 spec.externalSecrets 스키마의 위치.
	externalSecretsSchemaPath = specFieldSchemaPath("externalSecrets")

	// requiredSpecFields 옛 CRD 가 조용히 지우면 제한이 풀리는 필드들. 하나라도 없으면 시작하지 않는다.
	requiredSpecFields = []struct {
		name string
		path []string
	}{
		{"spec.allowedNamespaces", allowedNamespacesSchemaPath},
		{"spec.externalSecrets", externalSecretsSchemaPath},
	}
)

func specFieldSchemaPath(field string) []string {
	return []string{"schema", "openAPIV3Schema", "properties", "spec", "properties", field}
}

// verifyCRDs 설치된 OctoRepository CRD 가 spec.allowedNamespaces 와 spec.externalSecrets 를 아는지 확인한다.
//
// helm upgrade 는 차트의 crds/ 를 갱신하지 않는다. 옛 CRD 에서는 API 서버가 모르는 필드를 지워 버리므로
// allowedNamespaces 나 externalSecrets 가 조용히 사라지고, 빈 목록은 "모두 허용"이라 제한이 풀린 채 동작한다.
// 그래서 필드가 없는 것을 확인하면 errStaleCRD 를 돌려 시작을 막는다(fail-closed).
// CRD 를 읽지 못하면(권한 등) 판단할 수 없으므로 그 오류를 그대로 돌려준다. 호출자는 이때도 시작하지 않는다.
func verifyCRDs(ctx context.Context, c client.Reader) error {

	crd := &unstructured.Unstructured{}
	crd.SetGroupVersionKind(crdGVK)
	if err := c.Get(ctx, client.ObjectKey{Name: octoRepositoryCRD}, crd); err != nil {

		return fmt.Errorf("read CRD %s: %w", octoRepositoryCRD, err)
	}

	var version map[string]interface{}
	versions, _, _ := unstructured.NestedSlice(crd.Object, "spec", "versions")
	for _, v := range versions {

		if m, ok := v.(map[string]interface{}); ok && m["name"] == "v1alpha1" {

			version = m
			break
		}
	}

	for _, f := range requiredSpecFields {
		if _, found, _ := unstructured.NestedMap(version, f.path...); !found {

			return fmt.Errorf("%w: %s has no %s, so the API server would silently drop it and "+
				"its restriction would not apply; apply the CRDs before starting this version "+
				"(kubectl apply -f charts/octovault/crds/)", errStaleCRD, octoRepositoryCRD, f.name)
		}
	}

	return nil
}

// crdRecheckInterval 실행 중에 CRD 를 다시 확인하는 주기.
const crdRecheckInterval = time.Minute

// watchCRDs 실행 중에도 CRD 를 주기적으로 다시 확인한다. 옛 CRD 가 다시 적용되면(예: 옛 차트로 crds/ 를
// 손으로 apply) API 서버가 allowedNamespaces 를 지워 돌려주므로, errStaleCRD 를 돌려 매니저를 멈춘다.
// 재시작하면 시작 시 확인에서 막힌다. 그 사이(최대 interval) 열리는 틈은 남는다.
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
