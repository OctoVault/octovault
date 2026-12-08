package controller

import (
	"context"
	"encoding/json"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/managedfields"
	"k8s.io/client-go/applyconfigurations"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// fakeFieldManagerName 가짜 클라이언트에서 field manager 를 주지 않은 쓰기의 manager. API 서버는 User-Agent 로 정한다.
const fakeFieldManagerName = "test"

// fieldManagement controller-runtime v0.21 의 가짜 클라이언트는 Server-Side Apply 를 지원하지 않는다.
// 대상(ConfigMap/Secret)의 Create/Update/Apply 를 가로채 API 서버와 같은 managedfields.FieldManager 로
// managedFields 를 기록하고 apply 를 계산한다. 소유한 키만 지우는(prune) 규칙, ForceOwnership, Update 와
// Apply 소유의 구분이 실제와 같게 동작한다. 바뀐 것이 없는 apply 는 쓰지 않는다(resourceVersion 유지).
//
// 실제 API 서버의 동작은 ssa_envtest_test.go 가 envtest 로 확인한다.
func fieldManagement(scheme *runtime.Scheme) interceptor.Funcs {

	typeConverter := applyconfigurations.NewTypeConverter(scheme)
	managerFor := func(gvk schema.GroupVersionKind) (*managedfields.FieldManager, error) {
		return managedfields.NewDefaultFieldManager(typeConverter, scheme, scheme, scheme, gvk, gvk.GroupVersion(), "", nil)
	}

	isTarget := func(obj runtime.Object) (schema.GroupVersionKind, bool) {
		switch obj.(type) {
		case *corev1.ConfigMap, *corev1.Secret:
			gvk, err := apiutil.GVKForObject(obj, scheme)
			return gvk, err == nil
		}

		return schema.GroupVersionKind{}, false
	}

	managerName := func(name string) string {
		if name == "" {

			return fakeFieldManagerName
		}

		return name
	}

	// stamp live 를 newObj 로 바꾸는 Update 로 보고 newObj 의 managedFields 를 채운다.
	stamp := func(gvk schema.GroupVersionKind, live, newObj client.Object, manager string) error {

		fm, err := managerFor(gvk)
		if err != nil {

			return err
		}

		in := newObj.DeepCopyObject()
		in.GetObjectKind().SetGroupVersionKind(gvk)
		live.GetObjectKind().SetGroupVersionKind(gvk)
		out, err := fm.Update(live, in, managerName(manager))
		if err != nil {

			return err
		}

		newObj.SetManagedFields(out.(client.Object).GetManagedFields())

		return nil
	}

	return interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {

			gvk, ok := isTarget(obj)
			if !ok {

				return c.Create(ctx, obj, opts...)
			}

			co := &client.CreateOptions{}
			co.ApplyOptions(opts)
			live, err := scheme.New(gvk)
			if err != nil {

				return err
			}

			if err := stamp(gvk, live.(client.Object), obj, co.FieldManager); err != nil {

				return err
			}

			return c.Create(ctx, obj, opts...)
		},

		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {

			gvk, ok := isTarget(obj)
			if !ok {

				return c.Update(ctx, obj, opts...)
			}

			uo := &client.UpdateOptions{}
			uo.ApplyOptions(opts)
			live := obj.DeepCopyObject().(client.Object)
			if err := c.Get(ctx, client.ObjectKeyFromObject(obj), live); err != nil {

				return err
			}

			if err := stamp(gvk, live, obj, uo.FieldManager); err != nil {

				return err
			}

			return c.Update(ctx, obj, opts...)
		},

		Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
			if patch.Type() != types.ApplyPatchType {

				return c.Patch(ctx, obj, patch, opts...)
			}

			po := &client.PatchOptions{}
			po.ApplyOptions(opts)

			data, err := patch.Data(obj)
			if err != nil {

				return err
			}

			applied := &unstructured.Unstructured{}
			if err := json.Unmarshal(data, &applied.Object); err != nil {

				return err
			}

			gvk := applied.GroupVersionKind()
			newLive, err := scheme.New(gvk)
			if err != nil {

				return err
			}

			live := newLive.(client.Object)
			exists := true
			if err := c.Get(ctx, client.ObjectKeyFromObject(applied), live); apierrors.IsNotFound(err) {

				exists = false
				live.SetName(applied.GetName())
				live.SetNamespace(applied.GetNamespace())
			} else if err != nil {

				return err
			}

			live.GetObjectKind().SetGroupVersionKind(gvk)
			fm, err := managerFor(gvk)
			if err != nil {

				return err
			}

			force := po.Force != nil && *po.Force
			out, err := fm.Apply(live.DeepCopyObject(), applied, managerName(po.FieldManager), force)
			if err != nil {

				return err
			}

			result := out.(client.Object)
			switch {
			case !exists:
				if err := c.Create(ctx, result); err != nil {

					return err
				}
			case !equality.Semantic.DeepEqual(live, result):
				if err := c.Update(ctx, result); err != nil {

					return err
				}
			}

			u, err := runtime.DefaultUnstructuredConverter.ToUnstructured(result)
			if err != nil {

				return err
			}

			uo, ok := obj.(*unstructured.Unstructured)
			if !ok {

				return runtime.DefaultUnstructuredConverter.FromUnstructured(u, obj)
			}

			uo.Object = u
			uo.SetGroupVersionKind(gvk)

			return nil
		},
	}
}
