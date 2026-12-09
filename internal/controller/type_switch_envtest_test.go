package controller

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
	"github.com/octovault/octovault/internal/apierr"
)

// metadata.type 전환 뒤 남은 이전 대상 정리를 실제 API 서버(envtest)와 실제 대상 메타데이터 캐시(managed-by 라벨로
// 범위를 좁힌 캐시, cmd/main.go 의 newTargetMetadataCache 와 같은 설정)로 확인한다.
var _ = Describe("stale target cleanup after a type switch", func() {

	const valuesPath = "values/switch.yaml"
	var seq atomic.Int32

	It("deletes the previous ConfigMap after its managed-by label is removed and another failure overwrote Ready", func() {
		ns := fmt.Sprintf("stale-target-%d", seq.Add(1))
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}})).To(Succeed())
		cred := credentialsSecret(ns, "cred")
		Expect(k8sClient.Create(ctx, cred)).To(Succeed())
		Expect(k8sClient.Create(ctx, octoRepository("orepo-"+ns, cred))).To(Succeed())
		ov := &octovaultv1alpha1.OctoVault{
			ObjectMeta: metav1.ObjectMeta{Name: "ov", Namespace: ns},
			Spec: octovaultv1alpha1.OctoVaultSpec{
				OctoRepositoryRef: octovaultv1alpha1.LocalObjectRef{Name: "orepo-" + ns},
				Repository:        "test-org/test-repo",
				Path:              valuesPath,
				TargetName:        "target",
			},
		}
		Expect(k8sClient.Create(ctx, ov)).To(Succeed())
		key := client.ObjectKeyFromObject(ov)
		target := client.ObjectKey{Namespace: ns, Name: "target"}

		metadata, err := cache.New(cfg, cache.Options{
			Scheme:               scheme.Scheme,
			DefaultLabelSelector: labels.SelectorFromSet(labels.Set{LabelManagedBy: ManagedByValue}),
			DefaultNamespaces:    map[string]cache.Config{ns: {}},
		})
		Expect(err).NotTo(HaveOccurred())
		cacheCtx, stop := context.WithCancel(ctx)
		DeferCleanup(stop)
		go func() {
			defer GinkgoRecover()
			Expect(metadata.Start(cacheCtx)).To(Succeed())
		}()
		Expect(metadata.WaitForCacheSync(cacheCtx)).To(BeTrue())

		watchClient, err := client.NewWithWatch(cfg, client.Options{Scheme: scheme.Scheme})
		Expect(err).NotTo(HaveOccurred())
		failDelete := false
		fetcher := &staticFetcher{files: map[string][]byte{valuesPath: sampleConfigMapYAML}, rev: "rev1"}
		rec := &OctoVaultReconciler{
			Client: interceptor.NewClient(watchClient, interceptor.Funcs{
				Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
					if _, ok := obj.(*corev1.ConfigMap); ok && failDelete {

						return apierrors.NewServiceUnavailable("etcd is busy")
					}

					return c.Delete(ctx, obj, opts...)
				},
			}),
			Recorder:       events.NewFakeRecorder(100),
			Git:            fetcher,
			TargetMetadata: metadata,
		}
		reconcileOnce := func() octovaultv1alpha1.OctoVault {
			GinkgoHelper()
			_, _ = rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})

			var got octovaultv1alpha1.OctoVault
			Expect(k8sClient.Get(ctx, key, &got)).To(Succeed())

			return got
		}
		readyReason := func(o octovaultv1alpha1.OctoVault) string {
			for _, c := range o.Status.Conditions {
				if c.Type == CondReady {
					return c.Reason
				}
			}

			return ""
		}

		By("syncing a ConfigMap")
		Expect(reconcileOnce().Status.ResolvedType).To(Equal("ConfigMap"))

		By("switching to Secret while deleting the old ConfigMap fails transiently")
		failDelete = true
		fetcher.files[valuesPath] = sampleSecretYAML
		fetcher.rev = "rev2"
		switched := reconcileOnce()
		Expect(switched.Status.ResolvedType).To(Equal("Secret"))
		Expect(readyReason(switched)).To(Equal(octovaultv1alpha1.ReasonStaleTargetCleanupFailed))

		By("removing the managed-by label from the old ConfigMap, so the metadata cache no longer sees it")
		var cm corev1.ConfigMap
		Expect(k8sClient.Get(ctx, target, &cm)).To(Succeed())
		Expect(cm.Annotations).To(HaveKeyWithValue(AnnoOVOwnerUID, string(switched.UID)))
		patched := cm.DeepCopy()
		delete(patched.Labels, LabelManagedBy)
		Expect(k8sClient.Patch(ctx, patched, client.MergeFrom(&cm), client.FieldOwner("kubectl-label"))).To(Succeed())
		Eventually(func() bool {
			return apierrors.IsNotFound(metadata.Get(ctx, target, newMetadata(configMapKind{})))
		}).Should(BeTrue())

		By("a fetch failure overwriting the Ready reason")
		rec.Git = failingFetcher{err: apierr.Temporary(apierr.StatusMessage(503), errors.New("upstream"))}
		Expect(readyReason(reconcileOnce())).NotTo(Equal(octovaultv1alpha1.ReasonStaleTargetCleanupFailed))

		By("syncing successfully again")
		failDelete = false
		rec.Git = fetcher
		Expect(reconcileOnce().Status.Phase).To(Equal(octovaultv1alpha1.OVPhaseSynced))

		err = k8sClient.Get(ctx, target, &corev1.ConfigMap{})
		Expect(apierrors.IsNotFound(err)).To(BeTrue(),
			"the old ConfigMap is still owned by this OctoVault (owner-uid) and must not be left behind: %v", err)
	})
})
