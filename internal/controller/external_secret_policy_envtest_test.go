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
					ExternalSecrets: &octovaultv1alpha1.ExternalSecretsAllowlist{AwsParameterStore: rulesFor(anyNamespace, tc.pattern)},
				},
			})
			if tc.ok {
				Expect(err).NotTo(HaveOccurred(), tc.pattern)
			} else {
				Expect(apierrors.IsInvalid(err)).To(BeTrue(), "%q: %v", tc.pattern, err)
			}
		}
	})

	It("rejects entries without a valid namespaces list, and duplicate patterns", func() {
		rule := func(pattern string, ns ...string) octovaultv1alpha1.ExternalSecretRule {
			return octovaultv1alpha1.ExternalSecretRule{Pattern: pattern, Namespaces: ns}
		}
		for i, tc := range []struct {
			name  string
			rules []octovaultv1alpha1.ExternalSecretRule
			ok    bool
		}{
			{"namespace names and *", []octovaultv1alpha1.ExternalSecretRule{rule("team-a/*", "team-a", "*"), rule("team-b/*", "team-b")}, true},
			{"namespaces missing", []octovaultv1alpha1.ExternalSecretRule{rule("team-a/*")}, false},
			{"namespaces empty", []octovaultv1alpha1.ExternalSecretRule{{Pattern: "team-a/*", Namespaces: []string{}}}, false},
			{"namespace glob", []octovaultv1alpha1.ExternalSecretRule{rule("team-a/*", "team-*")}, false},
			{"namespace in upper case", []octovaultv1alpha1.ExternalSecretRule{rule("team-a/*", "Team-A")}, false},
			{"empty namespace", []octovaultv1alpha1.ExternalSecretRule{rule("team-a/*", "")}, false},
			{"duplicate namespace", []octovaultv1alpha1.ExternalSecretRule{rule("team-a/*", "team-a", "team-a")}, false},
			{"duplicate pattern", []octovaultv1alpha1.ExternalSecretRule{rule("team-a/*", "team-a"), rule("team-a/*", "team-b")}, false},
		} {
			err := k8sClient.Create(ctx, &octovaultv1alpha1.OctoRepository{
				ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("orepo-rule-%d", i)},
				Spec: octovaultv1alpha1.OctoRepositorySpec{
					Organization:    "github.com/test-org",
					CredentialsRef:  octovaultv1alpha1.NamespacedObjectRef{Name: "cred", Namespace: "default"},
					ExternalSecrets: &octovaultv1alpha1.ExternalSecretsAllowlist{AwsSecretsManager: tc.rules},
				},
			})
			if tc.ok {
				Expect(err).NotTo(HaveOccurred(), tc.name)
			} else {
				Expect(apierrors.IsInvalid(err)).To(BeTrue(), "%s: %v", tc.name, err)
			}
		}
	})

	// OctoRepository 를 함께 쓰는 두 네임스페이스: team-a 에만 적용되는 항목으로 team-b 의 OctoVault 가
	// team-a 의 시크릿을 읽을 수 없다. provider 를 부르지 않고 대상도 쓰지 않는다.
	It("does not let another namespace use an entry written for team-a", func() {
		n := seq.Add(1)
		nsA, nsB := fmt.Sprintf("allowlist-a-%d", n), fmt.Sprintf("allowlist-b-%d", n)
		for _, ns := range []string{nsA, nsB} {
			Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}})).To(Succeed())
		}
		Expect(k8sClient.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{LabelRepo: LabelRepoTrue}, Name: "cred", Namespace: nsA},
			Data:       map[string][]byte{"password": []byte("dummy")},
		})).To(Succeed())
		orepoName := fmt.Sprintf("orepo-allowlist-%d", n)
		Expect(k8sClient.Create(ctx, &octovaultv1alpha1.OctoRepository{
			ObjectMeta: metav1.ObjectMeta{Name: orepoName},
			Spec: octovaultv1alpha1.OctoRepositorySpec{
				Organization:      "github.com/test-org",
				CredentialsRef:    octovaultv1alpha1.NamespacedObjectRef{Name: "cred", Namespace: nsA},
				AllowedNamespaces: []string{nsA, nsB},
				ExternalSecrets: &octovaultv1alpha1.ExternalSecretsAllowlist{
					AwsSecretsManager: rulesFor([]string{nsA}, "team-a/*"),
				},
			},
		})).To(Succeed())

		sm := &countingAwsSM{}
		rec := &OctoVaultReconciler{
			Client:   k8sClient,
			Scheme:   scheme.Scheme,
			Recorder: events.NewFakeRecorder(100),
			AwsSM:    sm,
			Git: &staticFetcher{rev: "rev1", files: map[string][]byte{valuesPath: []byte(
				"metadata:\n  type: Secret\nspec:\n  data:\n    - key: DB\n      type: AwsSecretManager\n      name: team-a/db\n")}},
		}
		reconcileIn := func(ns string) octovaultv1alpha1.OctoVault {
			ov := &octovaultv1alpha1.OctoVault{
				ObjectMeta: metav1.ObjectMeta{Name: "ov", Namespace: ns},
				Spec: octovaultv1alpha1.OctoVaultSpec{
					OctoRepositoryRef: octovaultv1alpha1.LocalObjectRef{Name: orepoName},
					Repository:        "test-org/test-repo",
					Path:              valuesPath,
					TargetName:        "target",
				},
			}
			Expect(k8sClient.Create(ctx, ov)).To(Succeed())
			_, err := rec.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(ov)})
			Expect(err).NotTo(HaveOccurred())

			var got octovaultv1alpha1.OctoVault
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(ov), &got)).To(Succeed())
			return got
		}

		gotB := reconcileIn(nsB)
		Expect(gotB.Status.Phase).To(Equal(octovaultv1alpha1.OVPhaseFailed))
		Expect(gotB.Status.Conditions).NotTo(BeEmpty())
		Expect(gotB.Status.Conditions[0].Reason).To(Equal(octovaultv1alpha1.ReasonExternalSecretNotAllowed))
		Expect(gotB.Status.Message).To(ContainSubstring(nsB))
		Expect(gotB.Status.Message).NotTo(ContainSubstring("team-a/"))
		Expect(sm.calls).To(BeEmpty())

		var secret corev1.Secret
		err := k8sClient.Get(ctx, client.ObjectKey{Namespace: nsB, Name: "target"}, &secret)
		Expect(apierrors.IsNotFound(err)).To(BeTrue(), "no target may be written")

		gotA := reconcileIn(nsA)
		Expect(gotA.Status.Phase).To(Equal(octovaultv1alpha1.OVPhaseSynced), gotA.Status.Message)
		Expect(sm.calls).To(Equal([]string{"team-a/db"}))
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: nsA, Name: "target"}, &secret)).To(Succeed())
	})
})
