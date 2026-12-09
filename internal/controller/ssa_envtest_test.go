package controller

import (
	"context"
	"fmt"
	"sync/atomic"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
)

// 대상(ConfigMap/Secret)을 Server-Side Apply 로 쓰는 동작을 실제 API 서버(envtest)에서 확인한다.
var _ = Describe("target Server-Side Apply", func() {

	const valuesPath = "values/ssa.yaml"
	var nsSeq atomic.Int32

	var (
		rec       *OctoVaultReconciler
		fetcher   *staticFetcher
		ov        *octovaultv1alpha1.OctoVault
		targetKey client.ObjectKey
	)

	setValues := func(rev, values string) {
		fetcher.files = map[string][]byte{valuesPath: []byte(values)}
		fetcher.rev = rev
	}

	reconcileOK := func() {
		GinkgoHelper()
		_, err := rec.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(ov)})
		Expect(err).NotTo(HaveOccurred())

		var got octovaultv1alpha1.OctoVault
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(ov), &got)).To(Succeed())
		Expect(got.Status.Phase).To(Equal(octovaultv1alpha1.OVPhaseSynced), got.Status.Message)
	}

	getConfigMap := func() *corev1.ConfigMap {
		GinkgoHelper()
		var cm corev1.ConfigMap
		Expect(k8sClient.Get(ctx, targetKey, &cm)).To(Succeed())

		return &cm
	}

	managers := func(obj client.Object) []string {
		out := make([]string, 0, len(obj.GetManagedFields()))
		for _, e := range obj.GetManagedFields() {
			out = append(out, e.Manager+"/"+string(e.Operation))
		}

		return out
	}

	watchClient := func() client.WithWatch {
		GinkgoHelper()
		c, err := client.NewWithWatch(cfg, client.Options{Scheme: scheme.Scheme})
		Expect(err).NotTo(HaveOccurred())

		return c
	}

	BeforeEach(func() {
		ns := fmt.Sprintf("ssa-%d", nsSeq.Add(1))
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}})).To(Succeed())
		cred := credentialsSecret(ns, "cred")
		Expect(k8sClient.Create(ctx, cred)).To(Succeed())
		orepo := octoRepository("orepo-"+ns, cred)
		Expect(k8sClient.Create(ctx, orepo)).To(Succeed())

		ov = octoVault(ns, orepo.Name, valuesPath, "target")
		Expect(k8sClient.Create(ctx, ov)).To(Succeed())
		targetKey = client.ObjectKey{Namespace: ns, Name: "target"}

		fetcher = &staticFetcher{}
		rec = &OctoVaultReconciler{Client: k8sClient, Recorder: events.NewFakeRecorder(100), Git: fetcher}
	})

	It("keeps labels and annotations added by other field managers", func() {
		setValues("rev1", "metadata:\n  type: ConfigMap\n  labels:\n    team: alpha\nspec:\n  data:\n    - key: "+
			"foo\n      value: bar\n")
		reconcileOK()

		cm := getConfigMap()
		patched := cm.DeepCopy()
		patched.Labels["example.com/injected"] = "injected"
		patched.Annotations = map[string]string{"example.com/note": "kept"}
		Expect(k8sClient.Patch(ctx, patched, client.MergeFrom(cm), client.FieldOwner("kubectl-label"))).To(Succeed())

		setValues("rev2", "metadata:\n  type: ConfigMap\n  labels:\n    team: beta\nspec:\n  data:\n    - key: foo\n "+
			"     value: baz\n")
		reconcileOK()

		cm = getConfigMap()
		Expect(cm.Labels).To(HaveKeyWithValue("example.com/injected", "injected"))
		Expect(cm.Annotations).To(HaveKeyWithValue("example.com/note", "kept"))
		Expect(cm.Labels).To(HaveKeyWithValue("team", "beta"))
		Expect(cm.Data).To(Equal(map[string]string{"foo": "baz"}))
	})

	It("prunes keys it no longer declares, including on the first apply after Create", func() {
		setValues("rev1", "metadata:\n  type: ConfigMap\n  labels:\n    version: v1\n  annotations:\n    release: "+
			"first\nspec:\n  data:\n    - key: a\n      value: \"1\"\n    - key: b\n      value: \"2\"\n")
		reconcileOK()

		setValues("rev2", "metadata:\n  type: ConfigMap\nspec:\n  data:\n    - key: a\n      value: \"1\"\n")
		reconcileOK()

		cm := getConfigMap()
		Expect(cm.Labels).NotTo(HaveKey("version"))
		Expect(cm.Annotations).NotTo(HaveKey("release"))
		Expect(cm.Data).To(Equal(map[string]string{"a": "1"}))
		Expect(cm.Labels).To(HaveKeyWithValue(LabelManagedBy, "octovault"))
		Expect(managers(cm)).To(ContainElement(FieldOwner + "/Apply"))
		Expect(managers(cm)).NotTo(ContainElement(FieldOwner+"/Update"), "the Update ownership from Create is moved to Apply")
	})

	It("takes over a target that a previous version wrote with Update", func() {
		var live octovaultv1alpha1.OctoVault
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(ov), &live)).To(Succeed())

		// 이전 버전: Get → 라벨/어노테이션/data 통째로 Update. field manager 는 바이너리 이름(manager).
		legacy := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Name:        targetKey.Name,
				Namespace:   targetKey.Namespace,
				Labels:      mergeMetadata(buildSysLabels(&live, "rev0"), map[string]string{"legacy": "yes"}),
				Annotations: buildSysAnnotations(&live, "oldhash"),
			},
			Data: map[string]string{"foo": "old", "stale": "x"},
		}
		Expect(k8sClient.Create(ctx, legacy, client.FieldOwner("manager"))).To(Succeed())
		Expect(managers(legacy)).To(ConsistOf("manager/Update"))

		setValues("rev1", "metadata:\n  type: ConfigMap\nspec:\n  data:\n    - key: foo\n      value: bar\n")
		reconcileOK()

		cm := getConfigMap()
		Expect(cm.UID).To(Equal(legacy.UID), "the existing object is updated, not replaced")
		Expect(managers(cm)).NotTo(ContainElement("manager/Update"))
		Expect(managers(cm)).To(ContainElement(FieldOwner + "/Apply"))
		Expect(cm.Labels).NotTo(HaveKey("legacy"),
			"keys the old version wrote and values.yaml no longer declares are removed")
		Expect(cm.Data).To(Equal(map[string]string{"foo": "bar"}))
		Expect(cm.Annotations).To(HaveKeyWithValue(AnnoOVOwnerUID, string(live.UID)))
	})

	// 대상을 이미 Apply 로 쓴 뒤에 생긴 "manager" Update 항목은 이전 버전의 것이 아니다. kubebuilder 로 만든 다른
	// 컨트롤러의 기본 field manager 이름도 manager 다. 그 항목은 선언한 필드만 옮기고, 나머지(그 컨트롤러의 라벨)는
	// apply 가 지우지 않는다.
	It("moves only declared fields from a manager entry once OctoVault applies the target", func() {
		var live octovaultv1alpha1.OctoVault
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(ov), &live)).To(Succeed())

		Expect(k8sClient.Create(ctx, &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Name:        targetKey.Name,
				Namespace:   targetKey.Namespace,
				Labels:      mergeMetadata(buildSysLabels(&live, "rev0"), map[string]string{"other-controller": "yes"}),
				Annotations: buildSysAnnotations(&live, "oldhash"),
			},
			Data: map[string]string{"foo": "old"},
		}, client.FieldOwner(legacyFieldManager))).To(Succeed())

		applied := &unstructured.Unstructured{}
		applied.SetAPIVersion("v1")
		applied.SetKind("ConfigMap")
		applied.SetName(targetKey.Name)
		applied.SetNamespace(targetKey.Namespace)
		applied.SetAnnotations(map[string]string{AnnoOVOwnerUID: string(live.UID)})
		Expect(k8sClient.Apply(ctx, client.ApplyConfigurationFromUnstructured(applied), client.FieldOwner(FieldOwner),
			client.ForceOwnership)).To(Succeed())
		Expect(managers(getConfigMap())).To(ConsistOf(legacyFieldManager+"/Update", FieldOwner+"/Apply"))

		setValues("rev1", "metadata:\n  type: ConfigMap\nspec:\n  data:\n    - key: foo\n      value: bar\n")
		reconcileOK()

		cm := getConfigMap()
		Expect(cm.Data).To(Equal(map[string]string{"foo": "bar"}))
		Expect(cm.Labels).To(HaveKeyWithValue("other-controller", "yes"),
			"fields of another manager named manager are not pruned")
		Expect(managers(cm)).To(ContainElement(legacyFieldManager + "/Update"))
	})

	It("takes over fields owned by another manager without a conflict", func() {
		setValues("rev1", "metadata:\n  type: ConfigMap\nspec:\n  data:\n    - key: foo\n      value: bar\n")
		reconcileOK()

		other := &unstructured.Unstructured{}
		other.SetAPIVersion("v1")
		other.SetKind("ConfigMap")
		other.SetName(targetKey.Name)
		other.SetNamespace(targetKey.Namespace)
		Expect(unstructured.SetNestedStringMap(other.Object, map[string]string{"foo": "other"}, "data")).To(Succeed())

		err := k8sClient.Apply(ctx, client.ApplyConfigurationFromUnstructured(other.DeepCopy()), client.FieldOwner("other"))
		Expect(apierrors.IsConflict(err)).To(BeTrue(), "OctoVault owns data.foo: %v", err)
		Expect(k8sClient.Apply(ctx, client.ApplyConfigurationFromUnstructured(other.DeepCopy()),
			client.FieldOwner("other"), client.ForceOwnership)).To(Succeed())
		Expect(getConfigMap().Data).To(HaveKeyWithValue("foo", "other"))

		reconcileOK()
		Expect(getConfigMap().Data).To(HaveKeyWithValue("foo", "bar"))
	})

	It("does not write a target that did not change", func() {
		setValues("rev1", "metadata:\n  type: ConfigMap\nspec:\n  data: []\n")
		reconcileOK()
		reconcileOK()

		rv := getConfigMap().ResourceVersion
		reconcileOK()
		reconcileOK()
		Expect(getConfigMap().ResourceVersion).To(Equal(rv))
	})

	It("removes data keys added by other field managers", func() {
		setValues("rev1", "metadata:\n  type: ConfigMap\nspec:\n  data:\n    - key: foo\n      value: bar\n")
		reconcileOK()

		cm := getConfigMap()
		patched := cm.DeepCopy()
		patched.Data["extra"] = "x"
		patched.BinaryData = map[string][]byte{"bin": {1}}
		Expect(k8sClient.Patch(ctx, patched, client.MergeFrom(cm), client.FieldOwner("kubectl-edit"))).To(Succeed())

		reconcileOK()

		cm = getConfigMap()
		Expect(cm.Data).To(Equal(map[string]string{"foo": "bar"}))
		Expect(cm.BinaryData).To(BeEmpty())
	})

	// watch 는 메타데이터만 받는다. 키를 지우기만 한 쓰기는 쓴 주체의 managedFields 항목을 만들지 않고 컨트롤러의 항목에서
	// 그 키를 뺀다. 그래도 대상 watch 필터가 반응해야 poll 주기를 기다리지 않고 되돌린다.
	DescribeTable("sees a managed data key removed by hand", func(owned metav1.ManagedFieldsOperationType,
		remove func(map[string]string)) {
		// 만든 직후에는 Create 가 남긴 Update 항목이, 선언이 한 번 바뀐 뒤에는 Apply 항목이 값을 소유한다.
		if owned == metav1.ManagedFieldsOperationApply {

			setValues("rev0", "metadata:\n  type: ConfigMap\nspec:\n  data:\n    - key: a\n      value: \"1\"\n")
			reconcileOK()
		}
		setValues("rev1", "metadata:\n  type: ConfigMap\nspec:\n  data:\n    - key: a\n      value: \"1\"\n"+
			"    - key: b\n      value: \"2\"\n")
		reconcileOK()

		before := getConfigMap()
		Expect(managers(before)).To(ContainElement(FieldOwner + "/" + string(owned)))

		edited := before.DeepCopy()
		remove(edited.Data)
		Expect(k8sClient.Update(ctx, edited, client.FieldOwner("kubectl-edit"))).To(Succeed())

		after := getConfigMap()
		Expect(after.Data).NotTo(HaveKey("a"))
		Expect(managers(after)).NotTo(ContainElement("kubectl-edit/Update"), "a removal leaves no entry for the writer")
		Expect(targetChanged(before, after)).To(BeTrue(), "the target watch must wake the OctoVault")

		reconcileOK()
		Expect(getConfigMap().Data).To(Equal(map[string]string{"a": "1", "b": "2"}))
	},
		Entry("one key owned through Create's Update entry", metav1.ManagedFieldsOperationUpdate,
			func(d map[string]string) { delete(d, "a") }),
		Entry("one key owned through the Apply entry", metav1.ManagedFieldsOperationApply,
			func(d map[string]string) { delete(d, "a") }),
		Entry("every key owned through the Apply entry", metav1.ManagedFieldsOperationApply,
			func(d map[string]string) { clear(d) }),
	)

	It("adopts a Secret without changing its type and drops the adopt annotation", func() {
		Expect(k8sClient.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:        targetKey.Name,
				Namespace:   targetKey.Namespace,
				Labels:      map[string]string{"keep": "me"},
				Annotations: map[string]string{AnnoOVAdopt: "true", AnnoOVRetainedBy: "old/ov"},
			},
			Type: "example.com/custom",
			Data: map[string][]byte{"old": []byte("x")},
		}, client.FieldOwner("helm"))).To(Succeed())

		setValues("rev1", "metadata:\n  type: Secret\nspec:\n  data:\n    - key: token\n      value: s3cr3t\n")
		reconcileOK()

		var live octovaultv1alpha1.OctoVault
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(ov), &live)).To(Succeed())

		var sec corev1.Secret
		Expect(k8sClient.Get(ctx, targetKey, &sec)).To(Succeed())
		Expect(sec.Type).To(Equal(corev1.SecretType("example.com/custom")))
		Expect(sec.Annotations).NotTo(HaveKey(AnnoOVAdopt))
		Expect(sec.Annotations).NotTo(HaveKey(AnnoOVRetainedBy))
		Expect(sec.Annotations).To(HaveKeyWithValue(AnnoOVOwnerUID, string(live.UID)))
		Expect(sec.Labels).To(HaveKeyWithValue("keep", "me"), "labels of other field managers are no longer pruned")
		Expect(sec.Data).To(Equal(map[string][]byte{"token": []byte("s3cr3t")}))
	})

	It("does not send a write for a target that did not change", func() {
		setValues("rev1", "metadata:\n  type: Secret\n  labels:\n    team: alpha\nspec:\n  data:\n    - key: token\n "+
			"     value: s3cr3t\n")
		reconcileOK()
		reconcileOK()

		var writes atomic.Int32
		rec.Client = interceptor.NewClient(watchClient(), interceptor.Funcs{
			Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch,
				opts ...client.PatchOption) error {
				switch obj.(type) {
				case *octovaultv1alpha1.OctoVault:
				default:
					writes.Add(1)
				}

				return c.Patch(ctx, obj, patch, opts...)
			},
		})
		reconcileOK()
		reconcileOK()
		Expect(writes.Load()).To(BeZero(), "an unchanged target needs no apply request (webhooks, audit)")
	})

	// Create 가 남긴 Update 소유는 선언이 바뀔 때 옮긴다. 바뀐 것이 없는 다음 reconcile 은 쓰지 않는다.
	It("does not write a target right after creating it", func() {
		setValues("rev1", "metadata:\n  type: Secret\n  labels:\n    team: alpha\nspec:\n  data:\n    - key: token\n "+
			"     value: s3cr3t\n")
		reconcileOK()

		var writes atomic.Int32
		count := func(obj client.Object) {
			if _, ok := obj.(*octovaultv1alpha1.OctoVault); !ok {

				writes.Add(1)
			}
		}
		rec.Client = interceptor.NewClient(watchClient(), interceptor.Funcs{
			Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch,
				opts ...client.PatchOption) error {
				count(obj)
				return c.Patch(ctx, obj, patch, opts...)
			},
			Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
				count(obj)
				return c.Update(ctx, obj, opts...)
			},
			Apply: func(ctx context.Context, c client.WithWatch, obj runtime.ApplyConfiguration,
				opts ...client.ApplyOption) error {
				writes.Add(1)
				return c.Apply(ctx, obj, opts...)
			},
		})
		reconcileOK()
		Expect(writes.Load()).To(BeZero())

		var sec corev1.Secret
		Expect(k8sClient.Get(ctx, targetKey, &sec)).To(Succeed())
		Expect(managers(&sec)).To(ContainElement(FieldOwner+"/Update"), "the ownership from Create is still there")
	})

	DescribeTable("does not overwrite a target that changed after the ownership check", func(syncs int) {
		setValues("rev1", "metadata:\n  type: ConfigMap\nspec:\n  data:\n    - key: foo\n      value: bar\n")
		for range syncs {
			reconcileOK()
		}

		// 캐시에 남은 낡은 사본: 아직 이 OctoVault 의 것이다.
		stale := getConfigMap()

		// 그사이 사용자가 지우고 자기 ConfigMap 을 같은 이름으로 만들었다.
		Expect(k8sClient.Delete(ctx, stale.DeepCopy())).To(Succeed())
		Expect(k8sClient.Create(ctx, &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: targetKey.Name, Namespace: targetKey.Namespace},
			Data:       map[string]string{"mine": "yes"},
		}, client.FieldOwner("user"))).To(Succeed())

		setValues("rev2", "metadata:\n  type: ConfigMap\nspec:\n  data:\n    - key: foo\n      value: baz\n")
		rec.Client = interceptor.NewClient(watchClient(), interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object,
				opts ...client.GetOption) error {
				if cm, ok := obj.(*corev1.ConfigMap); ok && key == targetKey {

					stale.DeepCopyInto(cm)
					return nil
				}

				return c.Get(ctx, key, obj, opts...)
			},
		})
		_, err := rec.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(ov)})
		Expect(apierrors.IsConflict(err)).To(BeTrue(),
			"the apply carries the resourceVersion the ownership was decided on: %v", err)

		cm := getConfigMap()
		Expect(cm.Data).To(Equal(map[string]string{"mine": "yes"}))
		Expect(cm.Annotations).NotTo(HaveKey(AnnoOVOwnerUID))
	},
		// 1 회: 생성 직후라 Create 의 Update 소유를 옮기는 patch 가 먼저 나간다.
		Entry("before the managedFields upgrade", 1),
		// 2 회: 이미 Apply 소유라 apply 만 나간다.
		Entry("on the apply", 2),
	)

	It("keeps labels of another manager that rewrote the whole target", func() {
		setValues("rev1", "metadata:\n  type: ConfigMap\nspec:\n  data:\n    - key: foo\n      value: bar\n")
		reconcileOK()

		// Velero 복원처럼 다른 주체가 data-hash 가 붙은 대상을 통째로 다시 썼다.
		cm := getConfigMap()
		Expect(k8sClient.Delete(ctx, cm.DeepCopy())).To(Succeed())
		restored := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Name: cm.Name, Namespace: cm.Namespace,
				Labels:      mergeMetadata(cm.Labels, map[string]string{"velero.io/restore-name": "r1"}),
				Annotations: cm.Annotations,
			},
			Data: cm.Data,
		}
		Expect(k8sClient.Create(ctx, restored, client.FieldOwner("velero-server"))).To(Succeed())

		setValues("rev2", "metadata:\n  type: ConfigMap\nspec:\n  data:\n    - key: foo\n      value: baz\n")
		reconcileOK()

		cm = getConfigMap()
		Expect(cm.Labels).To(HaveKeyWithValue("velero.io/restore-name", "r1"),
			"only fields OctoVault declares are taken over")
		Expect(cm.Data).To(Equal(map[string]string{"foo": "baz"}))
	})
})
