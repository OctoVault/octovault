package controller

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
	"github.com/octovault/octovault/internal/apierr"
	ghclient "github.com/octovault/octovault/internal/github"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

// -----------------------------------------------------------------------------
// Test helpers
// -----------------------------------------------------------------------------

// stubTransport 정해 둔 URL 에만 정해 둔 상태 코드로 답하는 GitHub API 스텁. URL 은 정확히 일치해야 한다.
// 정하지 않은 URL 로 가는 요청은 테스트를 실패시킨다(틀린 URL 을 404 로 숨기지 않는다).
type stubTransport struct {
	t     *testing.T
	rules map[string]int
}

func (s *stubTransport) RoundTrip(req *http.Request) (*http.Response, error) {

	u := req.URL.String()
	status, ok := s.rules[u]
	if !ok {

		s.t.Errorf("unexpected request %s %s", req.Method, u)
		return nil, fmt.Errorf("unexpected request %s %s", req.Method, u)
	}

	return &http.Response{
		StatusCode: status,
		Body:       io.NopCloser(bytes.NewBufferString(`{}`)),
		Header:     make(http.Header),
		Request:    req,
	}, nil
}

// testChecker rules 로 답하는 스텁에만 요청을 보내는 검증기. 테스트마다 새로 만들어 캐시와 스텁이 테스트 간에
// 섞이지 않게 한다. 프로세스 전역(http.DefaultClient)은 건드리지 않는다.
func testChecker(t *testing.T, rules map[string]int) *ghclient.AccessChecker {
	t.Helper()

	return ghclient.NewAccessChecker(ghclient.AccessOptions{
		BaseURL:    ghclient.DefaultBaseURL(),
		HTTPClient: &http.Client{Transport: &stubTransport{t: t, rules: rules}},
	})
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

func TestOctoRepository_InvalidOrganization(t *testing.T) {
	ctx := context.Background()
	fx := newFixture(t,
		withoutOctoVault(),
		withoutCredentials(),
		withOrganization("octovault"), // invalid; must be github.com/<owner>
	)
	cl, r := fx.cl, fx.repo

	res, err := r.Reconcile(ctx, reconcile.Request{
		NamespacedName: client.ObjectKey{Name: "orepo"}, // namespace empty
	})
	require.NoError(t, err)
	require.Greater(t, int64(res.RequeueAfter), int64(0))

	var got octovaultv1alpha1.OctoRepository
	require.NoError(t, cl.Get(ctx, client.ObjectKey{Name: "orepo"}, &got))
	require.Equal(t, octovaultv1alpha1.OctoRepoPhaseFailed, got.Status.Phase)
	require.Contains(t, got.Status.Message, "organization must be in the format github.com/<owner>")
	ready := meta.FindStatusCondition(got.Status.Conditions, CondReady)
	require.NotNil(t, ready)
	require.Equal(t, metav1.ConditionFalse, ready.Status)
	require.Equal(t, "InvalidOrganization", ready.Reason)
}

func TestOctoRepository_SecretNotFound(t *testing.T) {
	ctx := context.Background()
	fx := newFixture(t,
		withoutOctoVault(),
		withoutCredentials(),
		withOrganization("github.com/octovault"),
		withRepository(func(r *octovaultv1alpha1.OctoRepository) { r.Spec.CredentialsRef.Name = "no-such-secret" }),
	)
	cl, r := fx.cl, fx.repo

	res, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: "orepo"}})
	require.NoError(t, err)
	require.Greater(t, int64(res.RequeueAfter), int64(0))

	var got octovaultv1alpha1.OctoRepository
	require.NoError(t, cl.Get(ctx, client.ObjectKey{Name: "orepo"}, &got))
	require.Equal(t, octovaultv1alpha1.OctoRepoPhaseFailed, got.Status.Phase)
	// 메시지는 구현에 따라 devops/no-such-secret 포함될 수 있음 → contains 로 느슨히 확인
	require.Contains(t, got.Status.Message, "no-such-secret")
	ready := meta.FindStatusCondition(got.Status.Conditions, CondReady)
	require.NotNil(t, ready)
	require.Equal(t, metav1.ConditionFalse, ready.Status)
	require.Equal(t, octovaultv1alpha1.ReasonCredentialsNotFound, ready.Reason)
}

func TestOctoRepository_SecretMissingPassword(t *testing.T) {
	ctx := context.Background()
	fx := newFixture(t,
		withoutOctoVault(),
		withOrganization("github.com/octovault"),
		withCredentials(func(s *corev1.Secret) { s.Data = nil }),
	)
	cl, r := fx.cl, fx.repo

	res, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: "orepo"}})
	// 설정 오류는 재시도해도 결과가 같으므로 백오프로 재시도하지 않고 poll 주기에 다시 본다.
	require.NoError(t, err)
	require.Greater(t, int64(res.RequeueAfter), int64(0))

	var got octovaultv1alpha1.OctoRepository
	require.NoError(t, cl.Get(ctx, client.ObjectKey{Name: "orepo"}, &got))
	require.Equal(t, octovaultv1alpha1.OctoRepoPhaseFailed, got.Status.Phase)
	require.Equal(t, `Secret devops/creds for OctoRepository "orepo": missing 'password' key`, got.Status.Message)
	ready := meta.FindStatusCondition(got.Status.Conditions, CondReady)
	require.NotNil(t, ready)
	require.Equal(t, "SecretMissingPassword", ready.Reason)
	require.Equal(t, metav1.ConditionFalse, ready.Status)
}

func TestOctoRepository_SecretInvalidBase64(t *testing.T) {
	ctx := context.Background()
	fx := newFixture(t,
		withoutOctoVault(),
		withOrganization("github.com/octovault"),
		withCredentials(func(s *corev1.Secret) {
			s.Data = map[string][]byte{
				"password":         []byte("%%%not-base64%%%"),
				"passwordEncoding": []byte("base64"),
			}
		}),
	)
	cl, r := fx.cl, fx.repo

	res, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: "orepo"}})
	require.NoError(t, err)
	require.Greater(t, int64(res.RequeueAfter), int64(0))

	var got octovaultv1alpha1.OctoRepository
	require.NoError(t, cl.Get(ctx, client.ObjectKey{Name: "orepo"}, &got))
	require.Equal(t, octovaultv1alpha1.OctoRepoPhaseFailed, got.Status.Phase)
	require.Contains(t, got.Status.Message, "invalid base64 in 'password' key")
	ready := meta.FindStatusCondition(got.Status.Conditions, CondReady)
	require.NotNil(t, ready)
	require.Equal(t, "SecretInvalidPasswordEncoding", ready.Reason)
	require.Equal(t, metav1.ConditionFalse, ready.Status)
}

func TestOctoRepository_AccessDenied(t *testing.T) {
	ctx := context.Background()
	fx := newFixture(t,
		withoutOctoVault(),
		withOrganization("github.com/octovault"),
		// org 404, user 404 -> AccessDenied
		withChecker(testChecker(t, map[string]int{
			"https://api.github.com/orgs/octovault/repos?per_page=1":  404,
			"https://api.github.com/users/octovault/repos?per_page=1": 404,
		})),
	)
	cl, r := fx.cl, fx.repo

	res, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: "orepo"}})
	require.NoError(t, err)
	require.Greater(t, int64(res.RequeueAfter), int64(0))

	var got octovaultv1alpha1.OctoRepository
	require.NoError(t, cl.Get(ctx, client.ObjectKey{Name: "orepo"}, &got))
	require.Equal(t, octovaultv1alpha1.OctoRepoPhaseFailed, got.Status.Phase)
	ready := meta.FindStatusCondition(got.Status.Conditions, CondReady)
	require.NotNil(t, ready)
	require.Equal(t, "AccessDenied", ready.Reason)
	require.Equal(t, metav1.ConditionFalse, ready.Status)
}

// 프로브가 5xx 로 실패하면 토큰 문제가 아니다. AccessDenied 대신 AccessCheckFailed 로 기록하고
// 재검증 주기보다 짧게 다시 시도한다.
func TestOctoRepository_TransientCheckFailure_NotAccessDenied(t *testing.T) {
	ctx := context.Background()
	fx := newFixture(t,
		withoutOctoVault(),
		withOrganization("github.com/octovault"),
		withChecker(testChecker(t, map[string]int{
			"https://api.github.com/orgs/octovault/repos?per_page=1":  503,
			"https://api.github.com/users/octovault/repos?per_page=1": 503,
		})),
	)
	cl, r := fx.cl, fx.repo

	res, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: "orepo"}})
	require.NoError(t, err)
	require.Greater(t, int64(res.RequeueAfter), int64(0))
	require.LessOrEqual(t, res.RequeueAfter,
		ghclient.DefaultAccessCheckFailureTTL+time.Duration(float64(ghclient.DefaultAccessCheckFailureTTL)*PollJitterFactor))
	require.Greater(t, res.RequeueAfter, ghclient.DefaultAccessCheckFailureTTL-5*time.Second,
		"Checker 가 결과를 캐시하는 기간이 끝날 때 다시 검증한다")

	var got octovaultv1alpha1.OctoRepository
	require.NoError(t, cl.Get(ctx, client.ObjectKey{Name: "orepo"}, &got))
	ready := meta.FindStatusCondition(got.Status.Conditions, CondReady)
	require.NotNil(t, ready)
	require.Equal(t, "AccessCheckFailed", ready.Reason)
	require.Equal(t, metav1.ConditionUnknown, ready.Status, "a 503 says nothing about the token")
	require.Equal(t, octovaultv1alpha1.OctoRepoPhasePending, got.Status.Phase, "a temporary failure keeps the phase")
	require.Equal(t, `cannot verify organization "octovault": 503 Service Unavailable`, got.Status.Message)
}

// 설정을 고쳐야 풀리는 검증 실패(GitHub 인증서를 검증할 수 없음)는 접근 거부가 아니지만 일시적 실패도 아니다.
// Ready=False 로 알려 알림이 울리게 하고, Checker 가 결과를 캐시하는 기간이 끝나면 다시 검증한다.
func TestOctoRepository_PermanentCheckFailure_IsReadyFalse(t *testing.T) {
	ctx := context.Background()
	checkErr := &ghclient.AccessCheckError{Subject: "organization", Owner: "octovault",
		Cause: apierr.MsgTLSVerification, Err: apierr.New(apierr.MsgTLSVerification, nil),
		RetryAfter: ghclient.DefaultAccessCheckFailureTTL}
	fx := newFixture(t, withoutOctoVault(), withOrganization("github.com/octovault"),
		withChecker(failingChecker{err: checkErr}))
	cl, r := fx.cl, fx.repo

	res, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: "orepo"}})
	require.NoError(t, err)
	require.Greater(t, res.RequeueAfter, ghclient.DefaultAccessCheckFailureTTL-time.Second)

	var got octovaultv1alpha1.OctoRepository
	require.NoError(t, cl.Get(ctx, client.ObjectKey{Name: "orepo"}, &got))
	ready := meta.FindStatusCondition(got.Status.Conditions, CondReady)
	require.NotNil(t, ready)
	require.Equal(t, "AccessCheckFailed", ready.Reason)
	require.Equal(t, metav1.ConditionFalse, ready.Status, "the certificate does not become valid by waiting")
	require.Equal(t, octovaultv1alpha1.OctoRepoPhaseFailed, got.Status.Phase)
	require.Equal(t, `cannot verify organization "octovault": TLS certificate verification failed`, got.Status.Message)
}

// "." 로 시작하는 owner 는 프로브 URL 에서 경로 세그먼트로 해석된다. 접근 거부가 아니라 형식 오류로 보고한다.
func TestOctoRepository_DotOwner_InvalidOrganization(t *testing.T) {
	ctx := context.Background()

	for _, org := range []string{"github.com/.", "github.com/..", "github.com/.x"} {
		t.Run(org, func(t *testing.T) {
			fx := newFixture(t, withoutOctoVault(), withoutCredentials(), withOrganization(org))
			cl, r := fx.cl, fx.repo

			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: "orepo"}})
			require.NoError(t, err)

			var got octovaultv1alpha1.OctoRepository
			require.NoError(t, cl.Get(ctx, client.ObjectKey{Name: "orepo"}, &got))
			ready := meta.FindStatusCondition(got.Status.Conditions, CondReady)
			require.NotNil(t, ready)
			require.Equal(t, "InvalidOrganization", ready.Reason)
		})
	}
}

func TestOctoRepository_Success_Synced(t *testing.T) {
	ctx := context.Background()
	fx := newFixture(t,
		withoutOctoVault(),
		withOrganization("github.com/octovault"),
		// org 200 OK
		withChecker(testChecker(t, map[string]int{
			"https://api.github.com/orgs/octovault/repos?per_page=1": 200,
		})),
	)
	cl, r := fx.cl, fx.repo

	res, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: "orepo"}})
	require.NoError(t, err)
	require.Greater(t, int64(res.RequeueAfter), int64(0))

	var got octovaultv1alpha1.OctoRepository
	require.NoError(t, cl.Get(ctx, client.ObjectKey{Name: "orepo"}, &got))
	require.Equal(t, octovaultv1alpha1.OctoRepoPhaseSynced, got.Status.Phase)
	require.Contains(t, got.Status.Message, `organization "octovault" is accessible`)
	// SyncedSecretName 은 Secret 이름만 담는다(네임스페이스는 spec.credentialsRef.namespace).
	require.Equal(t, "creds", got.Status.SyncedSecretName)
	ready := meta.FindStatusCondition(got.Status.Conditions, CondReady)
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
