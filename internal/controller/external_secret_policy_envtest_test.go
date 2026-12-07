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
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
)

// spec.externalSecrets 를 실제 API 서버(envtest)에서 확인한다. CRD 가 패턴 형식을 검증하고, API 서버를
// 거쳐 저장된 허용 목록으로 동기화가 걸러져야 한다(옛 CRD 처럼 필드가 지워지면 허용 목록이 사라진다).
var _ = Describe("OctoRepository externalSecrets allowlist", func() {

	const valuesPath = "values/allowlist.yaml"
	var seq atomic.Int32

	It("accepts globs and trailing ** prefixes, and rejects ** elsewhere", func() {
		for i, tc := range []struct {
			pattern string
			ok      bool
		}{
			{"prod/db", true}, {"prod/*", true}, {"/team-a/*", true}, {"prod/**", true}, {"**", true}, {"*", true},
			{"db-[ab]", true}, {"db-?", true},
			{"prod/**/db", false}, {"***", false}, {"a*/**", false}, {"pre[fix/**", false}, {"", false},
		} {
			err := k8sClient.Create(ctx, &octovaultv1alpha1.OctoRepository{
				ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("orepo-pattern-%d", i)},
				Spec: octovaultv1alpha1.OctoRepositorySpec{
					Organization:    "github.com/test-org",
					CredentialsRef:  octovaultv1alpha1.NamespacedObjectRef{Name: "cred", Namespace: "default"},
					ExternalSecrets: &octovaultv1alpha1.ExternalSecretsAllowlist{AwsParameterStore: []string{tc.pattern}},
				},
			})
			if tc.ok {
				Expect(err).NotTo(HaveOccurred(), tc.pattern)
			} else {
				Expect(apierrors.IsInvalid(err)).To(BeTrue(), "%q: %v", tc.pattern, err)
			}
		}
	})

	It("does not call the provider for a secret outside the allowlist", func() {
		ns := fmt.Sprintf("allowlist-%d", seq.Add(1))
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}})).To(Succeed())
		Expect(k8sClient.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "cred", Namespace: ns},
			Data:       map[string][]byte{"password": []byte("dummy")},
		})).To(Succeed())
		Expect(k8sClient.Create(ctx, &octovaultv1alpha1.OctoRepository{
			ObjectMeta: metav1.ObjectMeta{Name: "orepo-" + ns},
			Spec: octovaultv1alpha1.OctoRepositorySpec{
				Organization:    "github.com/test-org",
				CredentialsRef:  octovaultv1alpha1.NamespacedObjectRef{Name: "cred", Namespace: ns},
				ExternalSecrets: &octovaultv1alpha1.ExternalSecretsAllowlist{AwsSecretsManager: []string{"team-a/*"}},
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

		sm := &countingAwsSM{}
		rec := &OctoVaultReconciler{
			Client:   k8sClient,
			Scheme:   scheme.Scheme,
			Recorder: record.NewFakeRecorder(100),
			AwsSM:    sm,
			Git: &staticFetcher{rev: "rev1", files: map[string][]byte{valuesPath: []byte(
				"metadata:\n  type: Secret\nspec:\n  data:\n    - key: DB\n      type: AwsSecretManager\n      name: team-b/db\n")}},
		}
		_, err := rec.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(ov)})
		Expect(err).NotTo(HaveOccurred())

		var got octovaultv1alpha1.OctoVault
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(ov), &got)).To(Succeed())
		Expect(got.Status.Phase).To(Equal(octovaultv1alpha1.OVPhaseFailed))
		Expect(got.Status.Conditions).NotTo(BeEmpty())
		Expect(got.Status.Conditions[0].Reason).To(Equal(ReasonExternalSecretNotAllowed))
		Expect(sm.calls).To(BeEmpty())

		var secret corev1.Secret
		err = k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: "target"}, &secret)
		Expect(apierrors.IsNotFound(err)).To(BeTrue(), "no target may be written")
	})
})
