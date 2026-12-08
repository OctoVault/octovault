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
	"time"

	ghclient "github.com/octovault/octovault/internal/github"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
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

// +kubebuilder:rbac:groups=octovault.it,resources=octorepositories,verbs=get;list;watch
// +kubebuilder:rbac:groups=apiextensions.k8s.io,resources=customresourcedefinitions,verbs=get,resourceNames=octorepositories.octovault.it;octovaults.octovault.it
// +kubebuilder:rbac:groups=octovault.it,resources=octorepositories/status,verbs=get;update;patch
// +kubebuilder:rbac:groups="",resources=secrets,verbs=get;list;watch
// +kubebuilder:rbac:groups=events.k8s.io,resources=events,verbs=create;patch

// OctoRepositoryReconciler reconciles a OctoRepository object
type OctoRepositoryReconciler struct {
	client.Client
	Scheme   *runtime.Scheme
	Recorder events.EventRecorder
	Workers  int

	Checker OrgAccessChecker

	// SecretCache 라벨로 범위를 좁힌 Secret 캐시. 자격증명 Secret 을 여기서 먼저 찾는다. nil 이면 API 서버만 쓴다.
	SecretCache client.Reader

	// RecheckInterval 자격증명 재검증 주기(GIT_CRED_TTL). Checker 의 캐시 TTL 과 같은 값을 준다. 0 이면
	// DefaultCredentialRecheckInterval.
	RecheckInterval time.Duration
}

// DefaultCredentialRecheckInterval 자격증명 재검증 주기.
//
// Checker 가 같은 TTL 로 결과를 캐시하므로 이 주기당 GitHub 요청은 최대 1회다.
// 1분이던 이전 기본값은 OctoRepository 하나당 시간당 60~120 요청을 소모했다.
const DefaultCredentialRecheckInterval = 10 * time.Minute

// recheckInterval 자격증명 재검증 주기.
func (r *OctoRepositoryReconciler) recheckInterval() time.Duration {
	if r.RecheckInterval > 0 {

		return r.RecheckInterval
	}

	return DefaultCredentialRecheckInterval
}

// Reconcile is part of the main kubernetes reconciliation loop which aims to
// move the current state of the cluster closer to the desired state.
// the OctoRepository object against the actual cluster state, and then
// perform operations to make the cluster state reflect the state specified by
// the user.
//
// For more details, check Reconcile and its Result here:
// - https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.21.0/pkg/reconcile
func (r *OctoRepositoryReconciler) Reconcile(ctx context.Context, req ctrl.Request) (res ctrl.Result, retErr error) {

	var orepo octovaultv1alpha1.OctoRepository
	if err := r.Get(ctx, req.NamespacedName, &orepo); err != nil {

		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	// status 는 reconcile 동안 메모리에서만 고치고, 끝날 때 바뀐 것이 있으면 한 번 쓴다(writeStatus).
	before := orepo.DeepCopy()
	defer func() {
		if err := r.writeStatus(ctx, before, &orepo); err != nil {

			res, retErr = ctrl.Result{}, errors.Join(retErr, err)
		}
	}()

	// 수동 요청으로 시작된 reconcile 이면 처리했다고 남긴다(결과와 함께 기록된다).
	if v := reconcileRequestOf(&orepo); v != "" {

		orepo.Status.LastHandledReconcileAt = v
	}

	// 아직 결과가 없다. 첫 검증이 일시적으로 실패하면(phase 를 바꾸지 않는다) 이 값이 남는다.
	if orepo.Status.Phase == "" {

		orepo.Status.Phase = octovaultv1alpha1.OctoRepoPhasePending
	}

	res, err := r.sync(ctx, &orepo)

	return settle(ctx, res, err, r.recheckInterval(), func(f *syncFailure) {
		r.setFailed(&orepo, f)
	})
}

// sync 자격증명을 검증하고 orepo.Status 를 고친다(기록은 Reconcile 이 한다). 실패는 에러로 알린다(settle).
func (r *OctoRepositoryReconciler) sync(ctx context.Context, orepo *octovaultv1alpha1.OctoRepository) (ctrl.Result, error) {

	if err := validateOrganization(orepo); err != nil {

		return ctrl.Result{}, err
	}

	pwd, err := repositoryToken(ctx, credentialReader(r.SecretCache, r.Client), orepo)
	if err != nil {

		return ctrl.Result{}, err
	}

	access, err := r.checkAccess(ctx, orepo, pwd)
	if err != nil {

		return ctrl.Result{}, err
	}

	r.setSynced(orepo, syncedAccess{secretName: orepo.Spec.CredentialsRef.Name, result: access})

	return ctrl.Result{RequeueAfter: r.recheckInterval()}, nil
}

// ---- Helpers (same file) ----------------------------------------------------

// validateOrganization organization 이 github.com/<owner> 형식이 아니면 실패. 검증한 Secret 기록도 지운다.
func validateOrganization(o *octovaultv1alpha1.OctoRepository) error {
	if _, err := ghclient.ParseOwner(o.Spec.Organization); err != nil {

		o.Status.SyncedSecretName = ""
		return permanentFailure(octovaultv1alpha1.ReasonInvalidOrganization, err.Error())
	}

	return nil
}

// ownerOf 표시용 owner. validateOrganization 을 통과한 뒤에만 부른다.
func ownerOf(o *octovaultv1alpha1.OctoRepository) string {

	owner, _ := ghclient.ParseOwner(o.Spec.Organization)

	return owner
}

func (r *OctoRepositoryReconciler) checkAccess(ctx context.Context, o *octovaultv1alpha1.OctoRepository, pwd string) (ghclient.AccessResult, error) {

	if r.Checker == nil {

		return ghclient.AccessResult{}, permanentFailure(octovaultv1alpha1.ReasonCheckerNotConfigured, "controller was started without an org access checker")
	}

	access, err := r.Checker.CheckAccess(ctx, o.Spec.Organization, pwd)
	if err == nil {

		return access, nil
	}

	// rate limit 은 권한 문제가 아니다. 같은 이유로 계속 찔러봐야 한도만 더 소모하므로
	// GitHub 이 알려준 리셋 시각까지 기다린다.
	if retryAfter, limited := ghclient.RetryAfterFor(err); limited {

		return access, reconcile.TerminalError(&syncFailure{reason: octovaultv1alpha1.ReasonRateLimited, msg: err.Error(), retryAfter: retryAfter, temporary: true})
	}

	if ghclient.IsAccessDenied(err) {

		return access, permanentFailure(octovaultv1alpha1.ReasonAccessDenied, err.Error())
	}

	// 네트워크 오류, 타임아웃, 5xx 처럼 토큰과 무관한 일시적 실패. 접근 거부로 보고하지 않고, Checker 가
	// 결과를 캐시하는 기간(te.RetryAfter)이 끝나면 다시 검증한다. 그 전에 다시 보면 캐시된 같은 실패를 읽을
	// 뿐이므로 백오프로 재시도하지 않는다(TerminalError).
	//
	// status 에는 시도마다 같은 요약만 쓴다. 원본 에러에는 접속한 IP 와 포트가 들어 있어, 그대로 쓰면
	// 재시도할 때마다 status 를 다시 쓰고 Warning 이벤트를 새로 남긴다. 원본 에러는 err 로 남겨 settle 의
	// 로그에 찍힌다.
	if te, ok := ghclient.AsTransientAccessError(err); ok {

		return access, reconcile.TerminalError(&syncFailure{
			reason:     octovaultv1alpha1.ReasonAccessCheckFailed,
			msg:        te.Summary(),
			retryAfter: min(r.recheckInterval(), te.RetryAfter),
			err:        err,
			temporary:  true,
		})
	}

	// 분류되지 않은 실패(검증 요청을 만들지 못함). 다시 물어도 결과가 같다.
	return access, permanentFailure(octovaultv1alpha1.ReasonAccessCheckFailed, err.Error())
}

// syncedAccess 검증에 성공했을 때 상태에 반영할 내용.
type syncedAccess struct {
	secretName string
	result     ghclient.AccessResult
}

// setSynced 검증 성공을 상태에 반영한다.
func (r *OctoRepositoryReconciler) setSynced(o *octovaultv1alpha1.OctoRepository, access syncedAccess) {

	org := ownerOf(o)
	o.Status.ObservedGeneration = o.Generation
	o.Status.Phase = octovaultv1alpha1.OctoRepoPhaseSynced

	// 검증에 성공한 Secret 이름은 여기서 함께 기록한다. 따로 쓰면 reconcile 마다
	// 상태를 두 번 갱신하고 그 사이 충돌 가능성도 생긴다.
	o.Status.SyncedSecretName = access.secretName

	// 프로브는 토큰이 유효하고 owner 가 보인다는 것까지만 확인한다. 개별 저장소 접근은
	// 각 OctoVault 의 fetch 에서 드러나므로, 메시지가 그 이상을 약속하지 않게 한다.
	reason := octovaultv1alpha1.ReasonAccessible
	o.Status.Message = fmt.Sprintf("organization %q is accessible (token is valid; repository access is checked by each OctoVault)", org)
	if access.result.LimitedToPublic {

		reason = octovaultv1alpha1.ReasonAccessibleLimitedToPublic
		o.Status.Message = fmt.Sprintf("organization %q is accessible, but the token lacks the \"repo\" scope: only public repositories can be read", org)
	}

	o.Status.Conditions = upsertReadyCondition(o.Status.Conditions, o.Generation, metav1.ConditionTrue, reason, o.Status.Message)
}

// setFailed 실패를 상태에 반영한다. 마지막으로 검증에 성공한 Secret 이름은 남긴다. 일시적 실패는 phase 를
// 바꾸지 않고 Ready=Unknown 으로 남긴다(syncFailure.temporary).
func (r *OctoRepositoryReconciler) setFailed(o *octovaultv1alpha1.OctoRepository, f *syncFailure) {

	msg := statusMessage(f.msg)
	o.Status.Message = msg

	// 일시적 실패는 새 spec 을 처리했다는 뜻이 아니므로 observedGeneration 을 올리지 않는다.
	if !f.temporary {

		o.Status.ObservedGeneration = o.Generation
		o.Status.Phase = octovaultv1alpha1.OctoRepoPhaseFailed
	}

	o.Status.Conditions = upsertReadyCondition(o.Status.Conditions, o.Status.ObservedGeneration, f.readyStatus(), f.reason, msg)
}

// writeStatus reconcile 이 계산한 상태가 before 와 다르면 한 번 기록하고, 검증 결과가 바뀌었으면 이벤트를 남긴다.
// 기록하지 못한 상태를 이벤트로 알리면 상태와 이벤트가 서로 다른 말을 하게 되므로, 기록에 실패하면
// 이벤트를 남기지 않는다.
//
// status.observedGeneration 은 상태를 계산한 곳(setSynced, setFailed)이 올린다. 일시적 에러로 상태를 계산하지
// 못했으면 올리지 않는다. observedGeneration 만 바뀐 기록(검증 결과가 같은 spec 변경, 업그레이드 뒤 첫 기록)은
// 이벤트를 남기지 않는다.
func (r *OctoRepositoryReconciler) writeStatus(ctx context.Context, before, o *octovaultv1alpha1.OctoRepository) error {
	if statusEqual(before.Status, o.Status) {

		return nil
	}

	if err := patchStatus(ctx, r.Client, before, o); err != nil {

		return err
	}

	ready := meta.FindStatusCondition(o.Status.Conditions, CondReady)
	if ready == nil || statusEqual(repoStatusWithoutGeneration(before.Status), repoStatusWithoutGeneration(o.Status)) {

		return nil
	}

	// 결과마다 이벤트 하나. 실패(Ready=False/Unknown)와 public 저장소만 읽을 수 있는 토큰은 Warning 이다.
	switch {
	case ready.Status != metav1.ConditionTrue, ready.Reason == octovaultv1alpha1.ReasonAccessibleLimitedToPublic:
		r.Recorder.Eventf(o, nil, corev1.EventTypeWarning, ready.Reason, ActionCheckAccess, "%s", eventMessage(ready.Message))
	default:
		r.Recorder.Eventf(o, nil, corev1.EventTypeNormal, octovaultv1alpha1.ReasonAccessible, ActionCheckAccess, "organization %s is accessible; secret=%s", ownerOf(o), o.Status.SyncedSecretName)
	}

	return nil
}

// SetupWithManager sets up the controller with the Manager.
func (r *OctoRepositoryReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if err := indexField(mgr, &octovaultv1alpha1.OctoRepository{}, IndexCredentialsRef, credentialsRefKey); err != nil {

		return fmt.Errorf("index %s: %w", IndexCredentialsRef, err)
	}

	mapSecretToOrepo := handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, obj client.Object) []reconcile.Request {
		s, ok := obj.(*corev1.Secret)
		if !ok {

			return nil
		}

		var list octovaultv1alpha1.OctoRepositoryList
		if err := r.List(ctx, &list, client.MatchingFields{IndexCredentialsRef: s.Namespace + "/" + s.Name}); err != nil {

			// 캐시 목록은 거의 실패하지 않지만, 실패하면 이 변경은 다음 재검증 주기에야 반영된다.
			logf.FromContext(ctx).Error(err, "failed to list OctoRepositories for a credentials Secret event; "+
				"they will see it at their next recheck", "secret", client.ObjectKeyFromObject(s))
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
		WithOptions(r.controllerOptions()).
		For(&octovaultv1alpha1.OctoRepository{}, builder.WithPredicates(specOrRequestChanged())).
		Watches(&corev1.Secret{}, mapSecretToOrepo,
			builder.WithPredicates(predicate.NewPredicateFuncs(func(obj client.Object) bool {

				return obj.GetLabels()[LabelRepo] == LabelRepoTrue
			}))).
		Named("octorepository").
		Complete(r)
}

// controllerOptions 에러로 끝난 reconcile 은 5s 부터 두 배씩, 재검증 주기를 넘지 않게 다시 시도한다(newRateLimiter).
func (r *OctoRepositoryReconciler) controllerOptions() controller.Options {

	return controller.Options{
		MaxConcurrentReconciles: r.maxWorkers(),
		RateLimiter:             newRateLimiter(func(reconcile.Request) time.Duration { return r.recheckInterval() }),
	}
}

func (r *OctoRepositoryReconciler) maxWorkers() int {
	if r.Workers > 0 {

		return r.Workers
	}

	return 1
}

// repoStatusWithoutGeneration s 에서 observedGeneration(status 와 Ready condition)을 지운 사본.
func repoStatusWithoutGeneration(s octovaultv1alpha1.OctoRepositoryStatus) octovaultv1alpha1.OctoRepositoryStatus {

	s.ObservedGeneration = 0
	s.Conditions = conditionsWithoutGeneration(s.Conditions)

	return s
}

// statusEqual 기록할 만큼 바뀌었는지 본다(sameStatus).
func statusEqual(a, b octovaultv1alpha1.OctoRepositoryStatus) bool {

	return sameStatus(a, b, func(s *octovaultv1alpha1.OctoRepositoryStatus) *[]metav1.Condition {

		return &s.Conditions
	})
}
