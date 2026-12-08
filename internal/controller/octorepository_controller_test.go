package controller

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"testing"
	"time"

	"k8s.io/client-go/tools/events"

	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
	ghclient "github.com/octovault/octovault/internal/github"

	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

// -----------------------------------------------------------------------------
// Test helpers
// -----------------------------------------------------------------------------

func schemeForRepoTests(t *testing.T) *runtime.Scheme {
	t.Helper()
	s := runtime.NewScheme()
	require.NoError(t, clientgoscheme.AddToScheme(s))
	require.NoError(t, octovaultv1alpha1.AddToScheme(s))
	return s
}

func fakeClientRepo(t *testing.T, s *runtime.Scheme, objs ...client.Object) client.Client {
	t.Helper()
	return fake.NewClientBuilder().
		WithScheme(s).
		WithStatusSubresource(&octovaultv1alpha1.OctoRepository{}).
		WithObjects(objs...).
		Build()
}

// ready condition finder
func getReady(conds []metav1.Condition) *metav1.Condition {
	for i := range conds {
		if conds[i].Type == CondReady {
			return &conds[i]
		}
	}
	return nil
}

// HTTP stub transport to intercept GitHub API calls
type stubTransport struct {
	// key: full URL (exact match) or prefix; value: status code
	rules map[string]int
}

func (s *stubTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	status := 404
	u := req.URL.String()
	// exact first
	if code, ok := s.rules[u]; ok {
		status = code
	} else {
		// prefix match (optional)
		for k, v := range s.rules {
			if len(k) > 0 && len(u) >= len(k) && u[:len(k)] == k {
				status = v
				break
			}
		}
	}
	// minimal JSON body
	body := io.NopCloser(bytes.NewBufferString(`{}`))
	return &http.Response{
		StatusCode: status,
		Body:       body,
		Header:     make(http.Header),
	}, nil
}

// testChecker withHTTPStub 이 갈아끼우는 http.DefaultClient.Transport 로 요청을 보내는 검증기.
// 테스트마다 새로 만들어 캐시가 테스트 간에 섞이지 않게 한다.
//
// 검증기는 만들 때 받은 클라이언트의 Transport 를 감싸 두므로, 검증기를 만든 뒤에 스텁을 끼워도
// 보이도록 요청 시점에 http.DefaultClient.Transport 를 읽는다.
func testChecker() *ghclient.AccessChecker {

	return ghclient.NewAccessChecker(ghclient.AccessOptions{
		BaseURL:    "https://api.github.com",
		HTTPClient: &http.Client{Transport: defaultClientTransport{}},
	})
}

type defaultClientTransport struct{}

func (defaultClientTransport) RoundTrip(r *http.Request) (*http.Response, error) {

	rt := http.DefaultClient.Transport
	if rt == nil {

		rt = http.DefaultTransport
	}

	return rt.RoundTrip(r)
}

func withHTTPStub(t *testing.T, rules map[string]int) func() {
	t.Helper()
	old := http.DefaultClient.Transport
	http.DefaultClient.Transport = &stubTransport{rules: rules}
	return func() { http.DefaultClient.Transport = old }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

func TestOctoRepository_InvalidOrganization(t *testing.T) {
	ctx := context.Background()
	scheme := schemeForRepoTests(t)

	orepo := &octovaultv1alpha1.OctoRepository{
		ObjectMeta: metav1.ObjectMeta{
			Name: "orepo",
		},
		Spec: octovaultv1alpha1.OctoRepositorySpec{
			Organization: "octovault", // invalid; must be github.com/<owner>
			CredentialsRef: octovaultv1alpha1.NamespacedObjectRef{
				Name:      "creds",
				Namespace: "devops",
			},
		},
	}

	cl := fakeClientRepo(t, scheme, orepo)
	r := &OctoRepositoryReconciler{
		Client:   cl,
		Scheme:   scheme,
		Recorder: events.NewFakeRecorder(64),
	}

	res, err := r.Reconcile(ctx, reconcile.Request{
		NamespacedName: client.ObjectKey{Name: "orepo"}, // namespace empty
	})
	require.NoError(t, err)
	require.Greater(t, int64(res.RequeueAfter), int64(0))

	var got octovaultv1alpha1.OctoRepository
	require.NoError(t, cl.Get(ctx, client.ObjectKey{Name: "orepo"}, &got))
	require.Equal(t, octovaultv1alpha1.OctoRepoPhaseFailed, got.Status.Phase)
	require.Contains(t, got.Status.Message, "organization must be in the format github.com/<owner>")
	ready := getReady(got.Status.Conditions)
	require.NotNil(t, ready)
	require.Equal(t, metav1.ConditionFalse, ready.Status)
	require.Equal(t, "InvalidOrganization", ready.Reason)
}

func TestOctoRepository_SecretNotFound(t *testing.T) {
	ctx := context.Background()
	scheme := schemeForRepoTests(t)

	orepo := &octovaultv1alpha1.OctoRepository{
		ObjectMeta: metav1.ObjectMeta{Name: "orepo"},
		Spec: octovaultv1alpha1.OctoRepositorySpec{
			Organization: "github.com/octovault",
			CredentialsRef: octovaultv1alpha1.NamespacedObjectRef{
				Name:      "no-such-secret",
				Namespace: "devops",
			},
		},
	}

	cl := fakeClientRepo(t, scheme, orepo)
	r := &OctoRepositoryReconciler{
		Client:   cl,
		Scheme:   scheme,
		Recorder: events.NewFakeRecorder(64),
	}

	res, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: "orepo"}})
	require.NoError(t, err)
	require.Greater(t, int64(res.RequeueAfter), int64(0))

	var got octovaultv1alpha1.OctoRepository
	require.NoError(t, cl.Get(ctx, client.ObjectKey{Name: "orepo"}, &got))
	require.Equal(t, octovaultv1alpha1.OctoRepoPhaseFailed, got.Status.Phase)
	// 메시지는 구현에 따라 devops/no-such-secret 포함될 수 있음 → contains 로 느슨히 확인
	require.Contains(t, got.Status.Message, "no-such-secret")
	ready := getReady(got.Status.Conditions)
	require.NotNil(t, ready)
	require.Equal(t, metav1.ConditionFalse, ready.Status)
	require.Equal(t, octovaultv1alpha1.ReasonCredentialsNotFound, ready.Reason)
}

func TestOctoRepository_SecretMissingPassword(t *testing.T) {
	ctx := context.Background()
	scheme := schemeForRepoTests(t)

	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "creds", Namespace: "devops", Labels: map[string]string{LabelRepo: LabelRepoTrue}},
	}
	orepo := &octovaultv1alpha1.OctoRepository{
		ObjectMeta: metav1.ObjectMeta{Name: "orepo"},
		Spec: octovaultv1alpha1.OctoRepositorySpec{
			Organization: "github.com/octovault",
			CredentialsRef: octovaultv1alpha1.NamespacedObjectRef{
				Name:      "creds",
				Namespace: "devops",
			},
		},
	}

	cl := fakeClientRepo(t, scheme, sec, orepo)
	r := &OctoRepositoryReconciler{
		Client:   cl,
		Scheme:   scheme,
		Recorder: events.NewFakeRecorder(64),
	}

	res, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: "orepo"}})
	// 설정 오류는 재시도해도 결과가 같으므로 백오프로 재시도하지 않고 poll 주기에 다시 본다.
	require.NoError(t, err)
	require.Greater(t, int64(res.RequeueAfter), int64(0))

	var got octovaultv1alpha1.OctoRepository
	require.NoError(t, cl.Get(ctx, client.ObjectKey{Name: "orepo"}, &got))
	require.Equal(t, octovaultv1alpha1.OctoRepoPhaseFailed, got.Status.Phase)
	require.Equal(t, `Secret devops/creds for OctoRepository "orepo": missing 'password' key`, got.Status.Message)
	ready := getReady(got.Status.Conditions)
	require.NotNil(t, ready)
	require.Equal(t, "SecretMissingPassword", ready.Reason)
	require.Equal(t, metav1.ConditionFalse, ready.Status)
}

func TestOctoRepository_SecretInvalidBase64(t *testing.T) {
	ctx := context.Background()
	scheme := schemeForRepoTests(t)

	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{LabelRepo: LabelRepoTrue}, Name: "creds", Namespace: "devops"},
		Data: map[string][]byte{
			"password":         []byte("%%%not-base64%%%"),
			"passwordEncoding": []byte("base64"),
		},
	}
	orepo := &octovaultv1alpha1.OctoRepository{
		ObjectMeta: metav1.ObjectMeta{Name: "orepo"},
		Spec: octovaultv1alpha1.OctoRepositorySpec{
			Organization: "github.com/octovault",
			CredentialsRef: octovaultv1alpha1.NamespacedObjectRef{
				Name:      "creds",
				Namespace: "devops",
			},
		},
	}

	cl := fakeClientRepo(t, scheme, sec, orepo)
	r := &OctoRepositoryReconciler{
		Client:   cl,
		Scheme:   scheme,
		Recorder: events.NewFakeRecorder(64),
	}

	res, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: "orepo"}})
	require.NoError(t, err)
	require.Greater(t, int64(res.RequeueAfter), int64(0))

	var got octovaultv1alpha1.OctoRepository
	require.NoError(t, cl.Get(ctx, client.ObjectKey{Name: "orepo"}, &got))
	require.Equal(t, octovaultv1alpha1.OctoRepoPhaseFailed, got.Status.Phase)
	require.Contains(t, got.Status.Message, "invalid base64 in 'password' key")
	ready := getReady(got.Status.Conditions)
	require.NotNil(t, ready)
	require.Equal(t, "SecretInvalidPasswordEncoding", ready.Reason)
	require.Equal(t, metav1.ConditionFalse, ready.Status)
}

func TestOctoRepository_AccessDenied(t *testing.T) {
	ctx := context.Background()
	scheme := schemeForRepoTests(t)

	// Secret with password
	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{LabelRepo: LabelRepoTrue}, Name: "creds", Namespace: "devops"},
		Data:       map[string][]byte{"password": []byte("dummy")},
	}
	orepo := &octovaultv1alpha1.OctoRepository{
		ObjectMeta: metav1.ObjectMeta{Name: "orepo"},
		Spec: octovaultv1alpha1.OctoRepositorySpec{
			Organization: "github.com/octovault",
			CredentialsRef: octovaultv1alpha1.NamespacedObjectRef{
				Name:      "creds",
				Namespace: "devops",
			},
		},
	}

	cl := fakeClientRepo(t, scheme, sec, orepo)
	r := &OctoRepositoryReconciler{
		Client:   cl,
		Scheme:   scheme,
		Recorder: events.NewFakeRecorder(64),
		Checker:  testChecker(),
	}

	// Stub: org 404, user 404 -> AccessDenied
	restore := withHTTPStub(t, map[string]int{
		"https://api.github.com/orgs/octovault/repos?per_page=1":  404,
		"https://api.github.com/users/octovault/repos?per_page=1": 404,
	})
	defer restore()

	res, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: "orepo"}})
	require.NoError(t, err)
	require.Greater(t, int64(res.RequeueAfter), int64(0))

	var got octovaultv1alpha1.OctoRepository
	require.NoError(t, cl.Get(ctx, client.ObjectKey{Name: "orepo"}, &got))
	require.Equal(t, octovaultv1alpha1.OctoRepoPhaseFailed, got.Status.Phase)
	ready := getReady(got.Status.Conditions)
	require.NotNil(t, ready)
	require.Equal(t, "AccessDenied", ready.Reason)
	require.Equal(t, metav1.ConditionFalse, ready.Status)
}

// 프로브가 5xx 로 실패하면 토큰 문제가 아니다. AccessDenied 대신 AccessCheckFailed 로 기록하고
// 재검증 주기보다 짧게 다시 시도한다.
func TestOctoRepository_TransientCheckFailure_NotAccessDenied(t *testing.T) {
	ctx := context.Background()
	scheme := schemeForRepoTests(t)

	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{LabelRepo: LabelRepoTrue}, Name: "creds", Namespace: "devops"},
		Data:       map[string][]byte{"password": []byte("dummy")},
	}
	orepo := &octovaultv1alpha1.OctoRepository{
		ObjectMeta: metav1.ObjectMeta{Name: "orepo"},
		Spec: octovaultv1alpha1.OctoRepositorySpec{
			Organization: "github.com/octovault",
			CredentialsRef: octovaultv1alpha1.NamespacedObjectRef{
				Name:      "creds",
				Namespace: "devops",
			},
		},
	}

	cl := fakeClientRepo(t, scheme, sec, orepo)
	r := &OctoRepositoryReconciler{
		Client:   cl,
		Scheme:   scheme,
		Recorder: events.NewFakeRecorder(64),
		Checker:  testChecker(),
	}

	restore := withHTTPStub(t, map[string]int{
		"https://api.github.com/orgs/octovault/repos?per_page=1":  503,
		"https://api.github.com/users/octovault/repos?per_page=1": 503,
	})
	defer restore()

	res, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: "orepo"}})
	require.NoError(t, err)
	require.Greater(t, int64(res.RequeueAfter), int64(0))
	require.LessOrEqual(t, res.RequeueAfter, ghclient.DefaultAccessTransientTTL+time.Duration(float64(ghclient.DefaultAccessTransientTTL)*PollJitterFactor))
	require.Greater(t, res.RequeueAfter, ghclient.DefaultAccessTransientTTL-5*time.Second, "Checker 가 결과를 캐시하는 기간이 끝날 때 다시 검증한다")

	var got octovaultv1alpha1.OctoRepository
	require.NoError(t, cl.Get(ctx, client.ObjectKey{Name: "orepo"}, &got))
	ready := getReady(got.Status.Conditions)
	require.NotNil(t, ready)
	require.Equal(t, "AccessCheckFailed", ready.Reason)
	require.Equal(t, metav1.ConditionUnknown, ready.Status, "a 503 says nothing about the token")
	require.Equal(t, octovaultv1alpha1.OctoRepoPhasePending, got.Status.Phase, "a temporary failure keeps the phase")
	require.Equal(t, `cannot verify organization "octovault": 503 Service Unavailable`, got.Status.Message)
}

// "." 로 시작하는 owner 는 프로브 URL 에서 경로 세그먼트로 해석된다. 접근 거부가 아니라 형식 오류로 보고한다.
func TestOctoRepository_DotOwner_InvalidOrganization(t *testing.T) {
	ctx := context.Background()
	scheme := schemeForRepoTests(t)

	for _, org := range []string{"github.com/.", "github.com/..", "github.com/.x"} {
		t.Run(org, func(t *testing.T) {
			orepo := &octovaultv1alpha1.OctoRepository{
				ObjectMeta: metav1.ObjectMeta{Name: "orepo"},
				Spec: octovaultv1alpha1.OctoRepositorySpec{
					Organization:   org,
					CredentialsRef: octovaultv1alpha1.NamespacedObjectRef{Name: "creds", Namespace: "devops"},
				},
			}

			cl := fakeClientRepo(t, scheme, orepo)
			r := &OctoRepositoryReconciler{Client: cl, Scheme: scheme, Recorder: events.NewFakeRecorder(64)}

			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: "orepo"}})
			require.NoError(t, err)

			var got octovaultv1alpha1.OctoRepository
			require.NoError(t, cl.Get(ctx, client.ObjectKey{Name: "orepo"}, &got))
			ready := getReady(got.Status.Conditions)
			require.NotNil(t, ready)
			require.Equal(t, "InvalidOrganization", ready.Reason)
		})
	}
}

func TestOctoRepository_Success_Synced(t *testing.T) {
	ctx := context.Background()
	scheme := schemeForRepoTests(t)

	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{LabelRepo: LabelRepoTrue}, Name: "creds", Namespace: "devops"},
		// use Data to mimic persisted secret
		Data: map[string][]byte{
			"password": []byte("dummy"),
		},
	}
	orepo := &octovaultv1alpha1.OctoRepository{
		ObjectMeta: metav1.ObjectMeta{Name: "orepo"},
		Spec: octovaultv1alpha1.OctoRepositorySpec{
			Organization: "github.com/octovault",
			CredentialsRef: octovaultv1alpha1.NamespacedObjectRef{
				Name:      "creds",
				Namespace: "devops",
			},
		},
	}

	cl := fakeClientRepo(t, scheme, sec, orepo)
	r := &OctoRepositoryReconciler{
		Client:   cl,
		Scheme:   scheme,
		Recorder: events.NewFakeRecorder(64),
		Checker:  testChecker(),
	}

	// Stub: org 200 OK
	restore := withHTTPStub(t, map[string]int{
		"https://api.github.com/orgs/octovault/repos?per_page=1": 200,
	})
	defer restore()

	res, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: "orepo"}})
	require.NoError(t, err)
	require.Greater(t, int64(res.RequeueAfter), int64(0))

	var got octovaultv1alpha1.OctoRepository
	require.NoError(t, cl.Get(ctx, client.ObjectKey{Name: "orepo"}, &got))
	require.Equal(t, octovaultv1alpha1.OctoRepoPhaseSynced, got.Status.Phase)
	require.Contains(t, got.Status.Message, `organization "octovault" is accessible`)
	// SyncedSecretName 구현이 "creds" 혹은 "devops/creds" 인 경우를 모두 수용
	require.Contains(t, got.Status.SyncedSecretName, "creds")
	ready := getReady(got.Status.Conditions)
	require.NotNil(t, ready)
	require.Equal(t, metav1.ConditionTrue, ready.Status)
	require.Equal(t, "Accessible", ready.Reason)
}

// Optionally, ensure poll interval env var is respected (non-critical)
// 재검증 주기는 main 이 GIT_CRED_TTL 로 넘긴다. 넘기지 않으면 기본값이다.
func TestOctoRepository_RecheckInterval(t *testing.T) {

	require.Equal(t, DefaultCredentialRecheckInterval, (&OctoRepositoryReconciler{}).recheckInterval())
	require.Equal(t, 2*time.Minute, (&OctoRepositoryReconciler{RecheckInterval: 2 * time.Minute}).recheckInterval())
}
