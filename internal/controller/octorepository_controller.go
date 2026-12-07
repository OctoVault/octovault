/*
Copyright 2025 octovault.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controller

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	ghclient "github.com/octovault/octovault/internal/github"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	// LabelRepo 이 라벨이 붙은 Secret 이 바뀌면 그 Secret 을 참조하는 OctoRepository 를 다시 검증한다.
	LabelRepo     = "octovault.it/repository"
	LabelRepoTrue = "true"
)

// +kubebuilder:rbac:groups=octovault.it,resources=octorepositories,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=apiextensions.k8s.io,resources=customresourcedefinitions,verbs=get,resourceNames=octorepositories.octovault.it
// +kubebuilder:rbac:groups=octovault.it,resources=octorepositories/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=octovault.it,resources=octorepositories/finalizers,verbs=update
// +kubebuilder:rbac:groups="",resources=secrets,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=events,verbs=create;patch

// OctoRepositoryReconciler reconciles a OctoRepository object
type OctoRepositoryReconciler struct {
	client.Client
	Scheme   *runtime.Scheme
	Recorder record.EventRecorder
	Workers  int

	Checker OrgAccessChecker

	// statusBackoff conflict 가 아닌 status 기록 실패가 이어질 때 재시도 간격을 늘린다.
	statusBackoff statusBackoff

	// SecretCache 라벨로 범위를 좁힌 Secret 캐시. 자격증명 Secret 을 여기서 먼저 찾는다. nil 이면 API 서버만 쓴다.
	SecretCache client.Reader
}

// DefaultCredentialRecheckInterval 자격증명 재검증 주기.
//
// Checker 가 같은 TTL 로 결과를 캐시하므로 이 주기당 GitHub 요청은 최대 1회다.
// 1분이던 이전 기본값은 OctoRepository 하나당 시간당 60~120 요청을 소모했다.
const DefaultCredentialRecheckInterval = 10 * time.Minute

var (
	// owner 는 "." 로 시작할 수 없다. "." 와 ".." 는 프로브 URL 에서 경로 세그먼트로 해석돼 다른 엔드포인트를 가리킨다.
	orgURLPattern = regexp.MustCompile(`^github\.com/([A-Za-z0-9_-][A-Za-z0-9_.-]*)$`)

	// pollInterval GIT_CRED_TTL 로 조정한다. Checker 의 캐시 TTL 과 같은 값을 쓴다.
	pollInterval = ParseDurationOr(os.Getenv("GIT_CRED_TTL"), DefaultCredentialRecheckInterval)
)

// Reconcile is part of the main kubernetes reconciliation loop which aims to
// move the current state of the cluster closer to the desired state.
// the OctoRepository object against the actual cluster state, and then
// perform operations to make the cluster state reflect the state specified by
// the user.
//
// For more details, check Reconcile and its Result here:
// - https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.21.0/pkg/reconcile
func (r *OctoRepositoryReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {

	ctx, writes := trackStatusWrites(ctx, &r.statusBackoff, req.String())

	return writes.apply(r.reconcile(ctx, req))
}

func (r *OctoRepositoryReconciler) reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {

	logger := logf.FromContext(ctx)

	var orepo octovaultv1alpha1.OctoRepository
	if err := r.Get(ctx, req.NamespacedName, &orepo); err != nil {

		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	if res, done := r.validateOrganizationAndMaybeFail(ctx, &orepo); done {

		logger.Info("invalid organization", "organization", orepo.Spec.Organization)
		return res, nil
	}

	// 아래 헬퍼들은 "상태에 기록하고 다음 주기에 다시 본다"(res) 와
	// "재시도가 의미 있는 일시적 오류"(err) 를 구분해 반환한다.
	// 두 값을 함께 반환하면 controller-runtime 이 res 를 버리고 5ms 백오프로
	// 재시도하기 때문에, 반드시 하나만 채워야 한다.
	sec, res, err := r.loadCredentialsSecret(ctx, &orepo)
	if err != nil {

		logger.Error(err, "failed to load credentials secret "+orepo.Spec.CredentialsRef.Name)
		return ctrl.Result{}, err
	}

	if res.RequeueAfter > 0 {

		return res, nil
	}

	if sec == nil {

		logger.Error(errors.New("secret is nil"), "credentials secret is nil")
		return ctrl.Result{RequeueAfter: pollInterval}, nil
	}

	pwd, res := r.extractAndDecodePassword(ctx, &orepo, sec)
	if res.RequeueAfter > 0 {

		return res, nil
	}

	access, res, done := r.checkAccessAndMaybeFail(ctx, &orepo, pwd)
	if done {

		return res, nil
	}

	return r.setSynced(ctx, &orepo, syncedAccess{secretName: sec.Name, result: access})
}

// ---- Helpers (same file) ----------------------------------------------------

func (r *OctoRepositoryReconciler) validateOrganizationAndMaybeFail(ctx context.Context, o *octovaultv1alpha1.OctoRepository) (ctrl.Result, bool) {

	prev := o.Status
	orgField := strings.TrimSpace(o.Spec.Organization)
	if orgField == "" || !orgURLPattern.MatchString(orgField) {
		msg := statusMessage(fmt.Sprintf("organization must be in the format github.com/<org>, got %s", orgField))
		desired := prev
		desired.Phase = octovaultv1alpha1.OctoRepoPhaseFailed
		desired.Message = msg
		desired.SyncedSecretName = ""
		desired.Conditions = upsertReadyCondition(prev.Conditions, metav1.ConditionFalse, "InvalidOrganization", msg)

		if !statusEqual(prev, desired) {
			o.Status = desired

			if r.writeStatus(ctx, o) {

				r.Recorder.Eventf(o, corev1.EventTypeWarning, "InvalidOrganization", "%s", msg)
			}
		}

		return ctrl.Result{RequeueAfter: pollInterval}, true
	}

	return ctrl.Result{}, false
}

func (r *OctoRepositoryReconciler) loadCredentialsSecret(ctx context.Context, o *octovaultv1alpha1.OctoRepository) (*corev1.Secret, ctrl.Result, error) {

	var sec corev1.Secret
	secKey := types.NamespacedName{
		Name:      o.Spec.CredentialsRef.Name,
		Namespace: o.Spec.CredentialsRef.Namespace,
	}

	if err := getCredentialSecret(ctx, r.SecretCache, r.Client, secKey, &sec); err != nil {
		if apierrors.IsNotFound(err) {

			msg := fmt.Sprintf("secret %s not found", secKey.Name)
			r.setFailed(ctx, o, "SecretNotFound", msg)

			return nil, ctrl.Result{RequeueAfter: pollInterval}, nil
		}

		return nil, ctrl.Result{}, err
	}

	return &sec, ctrl.Result{}, nil
}

// extractAndDecodePassword 실패는 모두 "상태에 기록하고 다음 주기를 기다린다" 로 처리되므로
// error 를 반환하지 않는다. RequeueAfter 가 설정되면 호출자는 그대로 물러나야 한다.
func (r *OctoRepositoryReconciler) extractAndDecodePassword(ctx context.Context, o *octovaultv1alpha1.OctoRepository, sec *corev1.Secret) (string, ctrl.Result) {

	// 실패는 즉시 재시도해도 결과가 같다.
	pwd, err := tokenFromSecret(sec)
	if err != nil {

		msg := "secret missing password" + legacyAnnotationHint(sec)
		if !errors.Is(err, errMissingPassword) {

			// err 가 이미 "invalid base64 in 'password' key: <원인>" 이므로 같은 말을 덧붙이지 않는다.
			msg = fmt.Sprintf("secret %s: %v", sec.Name, err)
		}

		r.setFailed(ctx, o, tokenFailureReason(err), msg)
		return "", ctrl.Result{RequeueAfter: pollInterval}
	}

	return pwd, ctrl.Result{}
}

func (r *OctoRepositoryReconciler) checkAccessAndMaybeFail(ctx context.Context, o *octovaultv1alpha1.OctoRepository, pwd string) (ghclient.AccessResult, ctrl.Result, bool) {

	logger := logf.FromContext(ctx)

	if r.Checker == nil {

		r.setFailed(ctx, o, "CheckerNotConfigured", "controller was started without an org access checker")
		return ghclient.AccessResult{}, ctrl.Result{RequeueAfter: pollInterval}, true
	}

	access, err := r.Checker.CheckAccess(ctx, o.Spec.Organization, pwd)
	if err == nil {

		return access, ctrl.Result{}, false
	}

	// rate limit 은 권한 문제가 아니다. 같은 이유로 계속 찔러봐야 한도만 더 소모하므로
	// GitHub 이 알려준 리셋 시각까지 기다린다.
	if retryAfter, limited := ghclient.RetryAfterFor(err); limited {

		logger.Info("github rate limit hit while verifying credentials; backing off",
			"organization", o.Spec.Organization, "retryAfter", retryAfter)

		r.setFailed(ctx, o, "RateLimited", err.Error())

		return access, ctrl.Result{RequeueAfter: retryAfter}, true
	}

	if ghclient.IsAccessDenied(err) {

		r.setFailed(ctx, o, "AccessDenied", err.Error())

		return access, ctrl.Result{RequeueAfter: pollInterval}, true
	}

	// 네트워크 오류, 타임아웃, 5xx 처럼 토큰과 무관한 일시적 실패. 접근 거부로 보고하지 않고, Checker 가
	// 결과를 캐시하는 기간이 끝나면 다시 검증한다. 에러를 반환해 controller-runtime 의 지수 백오프(5ms 부터)에
	// 맡기면 GitHub 장애 중에 프로브가 몰린다.
	//
	// status 에는 시도마다 같은 요약만 쓴다. 원본 에러에는 접속한 IP 와 포트가 들어 있어, 그대로 쓰면
	// 재시도할 때마다 status 를 다시 쓰고 Warning 이벤트를 새로 남긴다.
	if te, ok := ghclient.AsTransientAccessError(err); ok {

		logger.Info("credential check failed transiently; retrying",
			"organization", o.Spec.Organization, "error", err.Error(), "retryAfter", te.RetryAfter)

		r.setFailed(ctx, o, "AccessCheckFailed", te.Summary())

		return access, ctrl.Result{RequeueAfter: min(pollInterval, te.RetryAfter)}, true
	}

	// 분류되지 않은 실패(검증 요청을 만들지 못함). 다시 물어도 결과가 같다.
	r.setFailed(ctx, o, "AccessCheckFailed", err.Error())

	return access, ctrl.Result{RequeueAfter: pollInterval}, true
}

// syncedAccess 검증에 성공했을 때 상태에 반영할 내용.
type syncedAccess struct {
	secretName string
	result     ghclient.AccessResult
}

func (r *OctoRepositoryReconciler) setSynced(ctx context.Context, o *octovaultv1alpha1.OctoRepository, access syncedAccess) (ctrl.Result, error) {

	prev := o.Status
	org := strings.TrimPrefix(strings.TrimSpace(o.Spec.Organization), "github.com/")
	desired := prev
	desired.Phase = octovaultv1alpha1.OctoRepoPhaseSynced

	// 검증에 성공한 Secret 이름은 여기서 함께 기록한다. 따로 쓰면 reconcile 마다
	// 상태를 두 번 갱신하고 그 사이 충돌 가능성도 생긴다.
	desired.SyncedSecretName = access.secretName

	// 프로브는 토큰이 유효하고 owner 가 보인다는 것까지만 확인한다. 개별 저장소 접근은
	// 각 OctoVault 의 fetch 에서 드러나므로, 메시지가 그 이상을 약속하지 않게 한다.
	reason := "Accessible"
	desired.Message = fmt.Sprintf("organization %q is accessible (token is valid; repository access is checked by each OctoVault)", org)
	if access.result.LimitedToPublic {

		reason = "AccessibleLimitedToPublic"
		desired.Message = fmt.Sprintf("organization %q is accessible, but the token lacks the \"repo\" scope: only public repositories can be read", org)
	}

	desired.Conditions = upsertReadyCondition(prev.Conditions, metav1.ConditionTrue, reason, desired.Message)

	if !statusEqual(prev, desired) {

		o.Status = desired
		if !r.writeStatus(ctx, o) {

			// 기록하지 못한 상태를 이벤트로 알리면 상태와 이벤트가 어긋난다. 재시도는 statusWrites 가 정한다.
			return ctrl.Result{RequeueAfter: pollInterval}, nil
		}

		r.Recorder.Eventf(o, corev1.EventTypeNormal, "Accessible", "organization %s is accessible; secret=%s", org, access.secretName)
		r.Recorder.Eventf(o, corev1.EventTypeNormal, "Synced", "organization %s is accessible; secret=%s", org, access.secretName)

		if access.result.LimitedToPublic {

			r.Recorder.Eventf(o, corev1.EventTypeWarning, reason, "%s", desired.Message)
		}
	}

	return ctrl.Result{RequeueAfter: pollInterval}, nil
}

// setFailed 실패 상태를 기록한다. 기록에 실패하면 이벤트를 남기지 않고, 재시도는 statusWrites 가 정한다.
func (r *OctoRepositoryReconciler) setFailed(ctx context.Context, o *octovaultv1alpha1.OctoRepository, reason, msg string) {

	msg = statusMessage(msg)
	prev := o.Status
	desired := prev
	desired.Phase = octovaultv1alpha1.OctoRepoPhaseFailed
	desired.Message = msg
	desired.SyncedSecretName = prev.SyncedSecretName
	desired.Conditions = upsertReadyCondition(prev.Conditions, metav1.ConditionFalse, reason, msg)

	if !statusEqual(prev, desired) {

		o.Status = desired
		if r.writeStatus(ctx, o) {

			r.Recorder.Eventf(o, corev1.EventTypeWarning, reason, "%s", msg)
		}
	}
}

// writeStatus 상태를 기록하고 성공 여부를 반환한다. 실패하면 로그를 남기고 statusWrites 에 알린다.
// 호출자는 실패했을 때 이벤트를 남기지 않아야 한다. 상태와 이벤트가 서로 다른 말을 하게 된다.
func (r *OctoRepositoryReconciler) writeStatus(ctx context.Context, o *octovaultv1alpha1.OctoRepository) bool {
	if err := r.Status().Update(ctx, o); err != nil {

		logf.FromContext(ctx).Error(err, "failed to update OctoRepository status", "name", o.Name)
		noteStatusWriteError(ctx, err)
		return false
	}

	return true
}

// SetupWithManager sets up the controller with the Manager.
func (r *OctoRepositoryReconciler) SetupWithManager(mgr ctrl.Manager) error {

	mapSecretToOrepo := handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, obj client.Object) []reconcile.Request {
		s, ok := obj.(*corev1.Secret)
		if !ok {

			return nil
		}

		// 인덱서 키: spec.credentialsRef.index == "<ns>/<name>"
		idx := s.Namespace + "/" + s.Name

		var list octovaultv1alpha1.OctoRepositoryList
		if err := r.List(ctx, &list,
			client.MatchingFields{"spec.credentialsRef.index": idx}); err != nil {

			return nil
		}

		reqs := make([]reconcile.Request, 0, len(list.Items))
		for i := range list.Items {

			reqs = append(reqs,
				reconcile.Request{
					NamespacedName: types.NamespacedName{
						Name: list.Items[i].Name,
					},
				},
			)
		}

		return reqs
	})

	return ctrl.NewControllerManagedBy(mgr).
		WithOptions(controller.Options{
			MaxConcurrentReconciles: r.maxWorkers(),
		}).
		For(&octovaultv1alpha1.OctoRepository{}, builder.WithPredicates(
			predicate.GenerationChangedPredicate{})).
		Watches(&corev1.Secret{}, mapSecretToOrepo,
			builder.WithPredicates(predicate.NewPredicateFuncs(func(obj client.Object) bool {

				return obj.GetLabels()[LabelRepo] == LabelRepoTrue
			}))).
		Named("octorepository").
		Complete(r)
}

func (r *OctoRepositoryReconciler) maxWorkers() int {
	if r.Workers > 0 {

		return r.Workers
	}

	return 1
}

func statusEqual(a, b octovaultv1alpha1.OctoRepositoryStatus) bool {
	if a.Phase != b.Phase || a.Message != b.Message || a.SyncedSecretName != b.SyncedSecretName {

		return false
	}

	return readyConditionEqual(a.Conditions, b.Conditions)
}
