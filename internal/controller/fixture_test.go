package controller

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/events"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

// 컨트롤러 테스트가 함께 쓰는 픽스처. 자격증명 Secret, 그것을 쓰는 OctoRepository, 그 OctoRepository 로 values.yaml 을
// 동기화하는 OctoVault 를 fake client 에 넣고 두 reconciler 를 만든다. 테스트마다 다른 부분만 옵션으로 바꾼다.

const (
	fixtureNS       = "devops"
	fixtureCredName = "creds"
	fixtureRepoName = "orepo"
	fixtureOrg      = "github.com/test-org"
	fixtureOVName   = "ov"
	fixtureOVUID    = types.UID("ov-uid")
	fixtureTarget   = "target-resource"
	fixturePath     = "values/values.yaml"
	fixtureRev      = "rev1"
)

// fixture newFixture 가 만든 객체와 reconciler. 객체는 client 에 넣기 전의 값이다(최신 상태는 cl 로 읽는다).
type fixture struct {
	cl    client.Client
	cred  *corev1.Secret
	orepo *octovaultv1alpha1.OctoRepository
	ov    *octovaultv1alpha1.OctoVault

	// rec OctoVault reconciler. repo OctoRepository reconciler. 둘은 cl 을 함께 쓰고 Recorder 는 따로 갖는다.
	rec  *OctoVaultReconciler
	repo *OctoRepositoryReconciler
}

// fixtureConfig newFixture 의 옵션이 고치는 값.
type fixtureConfig struct {
	cred    *corev1.Secret
	orepo   *octovaultv1alpha1.OctoRepository
	ov      *octovaultv1alpha1.OctoVault
	git     GitFetcher
	checker OrgAccessChecker
	objects []client.Object
	funcs   *interceptor.Funcs
}

type fixtureOption func(*fixtureConfig)

// withNamespace OctoVault 와 자격증명 Secret 을 ns 에 둔다.
func withNamespace(ns string) fixtureOption {
	return func(c *fixtureConfig) {

		c.ov.Namespace = ns
		withCredentialsNamespace(ns)(c)
	}
}

// withCredentialsNamespace 자격증명 Secret 만 ns 에 둔다(OctoRepository 의 credentialsRef 도 따라간다).
func withCredentialsNamespace(ns string) fixtureOption {
	return func(c *fixtureConfig) {

		c.cred.Namespace = ns
		c.orepo.Spec.CredentialsRef.Namespace = ns
	}
}

// withOrganization OctoRepository 의 spec.organization.
func withOrganization(org string) fixtureOption {
	return func(c *fixtureConfig) {

		c.orepo.Spec.Organization = org
	}
}

// withValues OctoVault 가 path 를 읽고, Git 은 그 경로에 yaml 을 revision fixtureRev 로 준다.
func withValues(path string, yaml []byte) fixtureOption {

	return withFetcher(path, &staticFetcher{files: map[string][]byte{path: yaml}, rev: fixtureRev})
}

// withFetcher OctoVault 가 path 를 읽고, 그 내용은 git 이 준다. 테스트가 내용이나 revision 을 바꿀 때 쓴다.
func withFetcher(path string, git GitFetcher) fixtureOption {
	return func(c *fixtureConfig) {

		c.ov.Spec.Path = path
		c.git = git
	}
}

// withTargetNamespace OctoVault 의 spec.targetNamespace.
func withTargetNamespace(ns string) fixtureOption {
	return func(c *fixtureConfig) {

		c.ov.Spec.TargetNamespace = ns
	}
}

// withChecker OctoRepository reconciler 의 접근 검증기. 기본은 모든 organization 에 접근할 수 있다(fixedChecker).
func withChecker(checker OrgAccessChecker) fixtureOption {
	return func(c *fixtureConfig) {

		c.checker = checker
	}
}

// withCredentials 자격증명 Secret 을 고친다.
func withCredentials(mutate func(*corev1.Secret)) fixtureOption {
	return func(c *fixtureConfig) {

		mutate(c.cred)
	}
}

// withRepository OctoRepository 를 고친다.
func withRepository(mutate func(*octovaultv1alpha1.OctoRepository)) fixtureOption {
	return func(c *fixtureConfig) {

		mutate(c.orepo)
	}
}

// withOctoVault OctoVault 를 고친다.
func withOctoVault(mutate func(*octovaultv1alpha1.OctoVault)) fixtureOption {
	return func(c *fixtureConfig) {

		mutate(c.ov)
	}
}

// withoutCredentials 자격증명 Secret 을 client 에 넣지 않는다.
func withoutCredentials() fixtureOption {
	return func(c *fixtureConfig) {

		c.cred = nil
	}
}

// withoutOctoVault OctoVault 를 client 에 넣지 않는다(OctoRepository 만 보는 테스트).
func withoutOctoVault() fixtureOption {
	return func(c *fixtureConfig) {

		c.ov = nil
	}
}

// withObjects client 에 더 넣을 객체(예: 이미 있는 대상 리소스).
func withObjects(objs ...client.Object) fixtureOption {
	return func(c *fixtureConfig) {

		c.objects = append(c.objects, objs...)
	}
}

// withInterceptor client 의 호출을 가로챈다(쓰기 실패, 호출 수 세기).
func withInterceptor(funcs interceptor.Funcs) fixtureOption {
	return func(c *fixtureConfig) {

		c.funcs = &funcs
	}
}

func newFixture(t *testing.T, opts ...fixtureOption) *fixture {
	t.Helper()

	cred := credentialsSecret(fixtureNS, fixtureCredName)
	orepo := octoRepository(fixtureRepoName, cred)
	ov := octoVault(fixtureNS, fixtureRepoName, fixturePath, fixtureTarget)
	ov.UID = fixtureOVUID

	c := &fixtureConfig{
		cred:    cred,
		orepo:   orepo,
		ov:      ov,
		git:     &staticFetcher{files: map[string][]byte{fixturePath: sampleConfigMapYAML}, rev: fixtureRev},
		checker: fixedChecker{},
	}
	for _, opt := range opts {
		opt(c)
	}

	objs := []client.Object{c.orepo}
	if c.cred != nil {

		objs = append(objs, c.cred)
	}

	if c.ov != nil {

		objs = append(objs, c.ov)
	}

	b := fakeClientBuilder(t).WithObjects(append(objs, c.objects...)...)
	if c.funcs != nil {

		b = b.WithInterceptorFuncs(*c.funcs)
	}
	cl := b.Build()

	return &fixture{
		cl:    cl,
		cred:  c.cred,
		orepo: c.orepo,
		ov:    c.ov,
		rec:   &OctoVaultReconciler{Client: cl, Recorder: events.NewFakeRecorder(64), Git: c.git},
		repo:  &OctoRepositoryReconciler{Client: cl, Recorder: events.NewFakeRecorder(64), Checker: c.checker},
	}
}

// reconcileOV fx.ov 를 한 번 reconcile 한다. 오류가 나면 테스트를 멈춘다.
func (fx *fixture) reconcileOV(t *testing.T) {
	t.Helper()

	_, err := fx.rec.Reconcile(context.Background(), reconcile.Request{NamespacedName: client.ObjectKeyFromObject(fx.ov)})
	require.NoError(t, err)
}

// getTarget fx.ov 가 만든 대상(spec.targetName)을 obj 로 읽는다.
func (fx *fixture) getTarget(t *testing.T, obj client.Object) {
	t.Helper()

	key := client.ObjectKey{Namespace: fx.ov.Namespace, Name: fx.ov.Spec.TargetName}
	require.NoError(t, fx.cl.Get(context.Background(), key, obj))
}

// credentialsSecret OctoRepository 가 토큰을 읽을 수 있는 자격증명 Secret(LabelRepo 레이블, password).
func credentialsSecret(ns, name string) *corev1.Secret {

	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{LabelRepo: LabelRepoTrue}, Name: name, Namespace: ns},
		Data:       map[string][]byte{"password": []byte("dummy")},
	}
}

// octoRepository cred 를 자격증명으로 쓰는 fixtureOrg 의 OctoRepository.
func octoRepository(name string, cred *corev1.Secret) *octovaultv1alpha1.OctoRepository {

	return &octovaultv1alpha1.OctoRepository{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: octovaultv1alpha1.OctoRepositorySpec{
			Organization:   fixtureOrg,
			CredentialsRef: octovaultv1alpha1.NamespacedObjectRef{Name: cred.Name, Namespace: cred.Namespace},
		},
	}
}

// octoVault 저장소 test-org/test-repo 의 path 를 ns 의 target 으로 동기화하는 OctoVault(이름 fixtureOVName).
func octoVault(ns, repoName, path, target string) *octovaultv1alpha1.OctoVault {

	return &octovaultv1alpha1.OctoVault{
		ObjectMeta: metav1.ObjectMeta{Name: fixtureOVName, Namespace: ns},
		Spec: octovaultv1alpha1.OctoVaultSpec{
			OctoRepositoryRef: octovaultv1alpha1.LocalObjectRef{Name: repoName},
			Repository:        "test-org/test-repo",
			Path:              path,
			TargetName:        target,
		},
	}
}

func newScheme(t *testing.T) *runtime.Scheme {
	t.Helper()

	s := runtime.NewScheme()
	require.NoError(t, clientgoscheme.AddToScheme(s))
	require.NoError(t, octovaultv1alpha1.AddToScheme(s))

	return s
}

// fakeClientBuilder 두 CRD 의 status subresource 를 API 서버처럼 나누고, managedFields 를 돌려주는 fake client.
func fakeClientBuilder(t *testing.T) *fake.ClientBuilder {
	t.Helper()

	return fake.NewClientBuilder().
		WithScheme(newScheme(t)).
		WithStatusSubresource(&octovaultv1alpha1.OctoVault{}, &octovaultv1alpha1.OctoRepository{}).
		WithReturnManagedFields()
}

func newFakeClient(t *testing.T, objs ...client.Object) client.Client {
	t.Helper()

	return fakeClientBuilder(t).WithObjects(objs...).Build()
}

// drainEvents 지금까지 쌓인 이벤트를 꺼낸다.
func drainEvents(rec events.EventRecorder) []string {

	fr := rec.(*events.FakeRecorder)
	var out []string
	for {
		select {
		case e := <-fr.Events:
			out = append(out, e)
		default:
			return out
		}
	}
}

// countSynced events 중 Synced 이벤트 수.
func countSynced(got []string) int {

	return countEvents(got, "Normal Synced")
}

// countEvents prefix("타입 reason")로 시작하는 이벤트 수.
func countEvents(got []string, prefix string) int {

	n := 0
	for _, e := range got {
		if strings.HasPrefix(e, prefix) {

			n++
		}
	}

	return n
}
