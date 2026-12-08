package controller

import (
	"fmt"
	"sync/atomic"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
)

// allowedNamespaces 정책을 실제 API 서버(envtest)에서 확인한다. CRD 검증("*" 와 네임스페이스 이름만 받음)과,
// 컨트롤러의 --require-allowed-namespaces 에 따른 빈 목록 처리.
var _ = Describe("OctoRepository allowedNamespaces", func() {

	const valuesPath = "values/allowed.yaml"
	var seq atomic.Int32

	// run allowed 를 가진 OctoRepository 와 새 네임스페이스의 OctoVault 를 만들고 한 번 reconcile 한 결과.
	run := func(allowed []string, requireList bool, allowOwnNamespace bool) octovaultv1alpha1.OctoVault {
		GinkgoHelper()

		ns := fmt.Sprintf("allowed-ns-%d", seq.Add(1))
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}})).To(Succeed())
		Expect(k8sClient.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{LabelRepo: LabelRepoTrue}, Name: "cred", Namespace: ns},
			Data:       map[string][]byte{"password": []byte("dummy")},
		})).To(Succeed())
		if allowOwnNamespace {
			allowed = append(allowed, ns)
		}
		Expect(k8sClient.Create(ctx, &octovaultv1alpha1.OctoRepository{
			ObjectMeta: metav1.ObjectMeta{Name: "orepo-" + ns},
			Spec: octovaultv1alpha1.OctoRepositorySpec{
				Organization:      "github.com/test-org",
				CredentialsRef:    octovaultv1alpha1.NamespacedObjectRef{Name: "cred", Namespace: ns},
				AllowedNamespaces: allowed,
			},
		})).To(Succeed())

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

		rec := &OctoVaultReconciler{
			Client:   k8sClient,
			Scheme:   scheme.Scheme,
			Recorder: events.NewFakeRecorder(100),
			Git:      &staticFetcher{files: map[string][]byte{valuesPath: sampleConfigMapYAML}, rev: "rev1"},

			RequireAllowedNamespaces: requireList,
		}
		_, err := rec.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(ov)})
		Expect(err).NotTo(HaveOccurred())

		var got octovaultv1alpha1.OctoVault
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(ov), &got)).To(Succeed())

		return got
	}

	expectSynced := func(ov octovaultv1alpha1.OctoVault) {
		GinkgoHelper()
		Expect(ov.Status.Phase).To(Equal(octovaultv1alpha1.OVPhaseSynced), ov.Status.Message)
	}

	expectDenied := func(ov octovaultv1alpha1.OctoVault) {
		GinkgoHelper()
		Expect(ov.Status.Phase).To(Equal(octovaultv1alpha1.OVPhaseFailed))
		Expect(ov.Status.Conditions).NotTo(BeEmpty())
		Expect(ov.Status.Conditions[0].Reason).To(Equal(octovaultv1alpha1.ReasonNamespaceNotAllowed))

		var cm corev1.ConfigMap
		err := k8sClient.Get(ctx, client.ObjectKey{Namespace: ov.Namespace, Name: "target"}, &cm)
		Expect(apierrors.IsNotFound(err)).To(BeTrue(), "no target may be written for a denied namespace")
	}

	It("keeps the default: an empty list allows every namespace", func() {
		expectSynced(run(nil, false, false))
	})

	It("denies every namespace for an empty list when the controller requires one", func() {
		ov := run(nil, true, false)
		expectDenied(ov)
		Expect(ov.Status.Message).To(ContainSubstring("--require-allowed-namespaces"))
	})

	It("allows every namespace with \"*\" in both modes", func() {
		expectSynced(run([]string{"*"}, false, false))
		expectSynced(run([]string{"*"}, true, false))
	})

	It("allows only listed namespaces in both modes", func() {
		expectSynced(run([]string{"team-a"}, true, true))
		expectDenied(run([]string{"team-a"}, true, false))
		expectDenied(run([]string{"team-a"}, false, false))
	})

	It("accepts only namespace names and \"*\" in the CRD", func() {
		for i, tc := range []struct {
			entry string
			ok    bool
		}{
			{"*", true}, {"team-a", true}, {"a", true},
			{"team-*", false}, {"**", false}, {"Team-A", false}, {"-team", false}, {"team_a", false},
		} {
			err := k8sClient.Create(ctx, &octovaultv1alpha1.OctoRepository{
				ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("orepo-validation-%d", i)},
				Spec: octovaultv1alpha1.OctoRepositorySpec{
					Organization:      "github.com/test-org",
					CredentialsRef:    octovaultv1alpha1.NamespacedObjectRef{Name: "cred", Namespace: "default"},
					AllowedNamespaces: []string{tc.entry},
				},
			})
			if tc.ok {
				Expect(err).NotTo(HaveOccurred(), tc.entry)
			} else {
				Expect(apierrors.IsInvalid(err)).To(BeTrue(), "%q: %v", tc.entry, err)
			}
		}
	})
})
