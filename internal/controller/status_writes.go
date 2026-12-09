package controller

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"golang.org/x/time/rate"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/workqueue"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	ctrl "sigs.k8s.io/controller-runtime"

	"github.com/octovault/octovault/internal/apierr"
	"k8s.io/apimachinery/pkg/util/wait"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
)

// ErrorRetryBaseInterval reconcile 이 에러를 돌려줬을 때 처음 다시 시도하기까지의 시간.
// 같은 객체에서 실패가 이어지면 두 배씩 늘린다(newRateLimiter).
//
// controller-runtime 기본값(5ms 부터)으로 두면 처음 몇 초 사이에 reconcile(과 그 안의 GitHub/AWS 호출)이
// 수십 번 돈다. 일시적 오류(conflict, 5xx, 타임아웃)는 대부분 몇 초 안에 풀리므로 몇 초에서 시작한다.
const ErrorRetryBaseInterval = 5 * time.Second

// newRateLimiter 에러로 끝난 reconcile 의 재시도 간격. 객체마다 ErrorRetryBaseInterval 에서 시작해 두 배씩
// 늘리되 그 객체의 poll 주기(maxDelayOf)를 넘지 않는다. 오래 가는 장애가 poll 보다 많은 외부 호출을 만들지 않게
// 한다. poll 주기는 객체마다 다르므로(spec.pollInterval) 상한도 객체마다 정한다.
// 전체 재시도 속도는 controller-runtime 기본과 같은 bucket(10 qps, burst 100)으로 함께 제한한다.
func newRateLimiter(maxDelayOf func(reconcile.Request) time.Duration) workqueue.TypedRateLimiter[reconcile.Request] {

	return workqueue.NewTypedMaxOfRateLimiter(
		&perItemCappedBackoff{base: ErrorRetryBaseInterval, maxDelayOf: maxDelayOf, failures: map[reconcile.Request]int{}},
		&workqueue.TypedBucketRateLimiter[reconcile.Request]{Limiter: rate.NewLimiter(rate.Limit(10), 100)},
	)
}

// workers 컨트롤러의 동시 reconcile 수(MaxConcurrentReconciles). 0 이하(설정하지 않음)면 1 이다.
func workers(n int) int {
	if n > 0 {

		return n
	}

	return 1
}

// perItemCappedBackoff workqueue 의 지수 백오프와 같지만 상한을 객체마다 maxDelayOf 로 정한다.
type perItemCappedBackoff struct {
	base       time.Duration
	maxDelayOf func(reconcile.Request) time.Duration

	mu       sync.Mutex
	failures map[reconcile.Request]int
}

func (b *perItemCappedBackoff) When(item reconcile.Request) time.Duration {

	b.mu.Lock()
	n := b.failures[item]
	b.failures[item] = n + 1
	b.mu.Unlock()

	limit := max(b.maxDelayOf(item), b.base)

	// base<<n 이 넘치기 전에 상한에서 멈춘다.
	d := b.base
	for range n {
		if d >= limit {

			break
		}
		d *= 2
	}

	return min(d, limit)
}

func (b *perItemCappedBackoff) Forget(item reconcile.Request) {

	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.failures, item)
}

func (b *perItemCappedBackoff) NumRequeues(item reconcile.Request) int {

	b.mu.Lock()
	defer b.mu.Unlock()

	return b.failures[item]
}

// syncFailure 상태(Ready=False)에 기록할 실패. reconcile 이 끝날 때 settle 이 상태에 반영한다.
//
// 재시도 방식은 감싸는 방법으로 정한다.
//   - reconcile.TerminalError 로 감싸면(permanentFailure): 다시 시도해도 결과가 같다. 백오프로 다시 시도하지
//     않고 poll 주기(retryAfter 가 있으면 그 시간) 뒤에 다시 본다.
//   - 그대로 돌려주면: 일시적 실패다. rate limiter 가 정한 간격으로 다시 시도한다.
//
// msg 와 err 의 규칙: msg 는 status 문구 그대로다. 원인을 알리면 status 에 써도 되는 형태(apierr 요약, API 서버의
// 거부 사유, kubeCause)로 msg 에 이미 담는다. err 는 그 원인이고, status 에서 뺀 원본(접속 주소, RequestID 등)은
// apierr.Error 로 감싸 둔다. Error() 는 msg 에 그 원본(apierr.Detail)만 한 번 덧붙인다.
type syncFailure struct {
	reason string
	msg    string

	// retryAfter 0 보다 크면 poll 주기 대신 이 시간 뒤에 다시 본다(예: GitHub rate limit 리셋 시각).
	retryAfter time.Duration

	// err 실패의 원인. errors.Is/As 로 원인을 볼 수 있게 하고, status 에서 뺀 원본(apierr.Detail)을 로그에 남긴다.
	err error

	// temporary 다시 시도하면 풀릴 수 있는 실패(rate limit, 네트워크, 5xx, 클러스터 상태). 대상은 마지막으로
	// 동기화한 그대로이고 지금 확인하지 못했을 뿐이므로 Ready=Unknown 으로 남기고 phase 는 바꾸지 않는다.
	// 그 밖의 실패는 사용자가 고쳐야 하므로 Ready=False, phase Failed 다.
	temporary bool
}

// readyStatus 이 실패를 Ready condition 에 남길 값.
func (f *syncFailure) readyStatus() metav1.ConditionStatus {
	if f.temporary {

		return metav1.ConditionUnknown
	}

	return metav1.ConditionFalse
}

// Error 로그용 문자열 "reason: msg (cause: 원본)". msg 가 원인을 이미 담으므로 err 를 다시 붙이지 않는다. status
// 문구에서 빠진 원본(접속 주소, RequestID 등, apierr.Detail)만 덧붙여 로그로 원인을 찾을 수 있게 한다.
func (f *syncFailure) Error() string {

	s := f.reason + ": " + f.msg
	if detail := apierr.Detail(f.err); detail != "" {

		s += " (cause: " + detail + ")"
	}

	return s
}

func (f *syncFailure) Unwrap() error { return f.err }

// permanentFailure 재시도해도 결과가 같은 실패. 상태에 남기고 poll 주기에 다시 본다.
func permanentFailure(reason, msg string) error {

	return reconcile.TerminalError(&syncFailure{reason: reason, msg: msg})
}

// rateLimited GitHub rate limit. 권한이나 입력의 문제가 아니고, 다시 찔러보면 한도만 더 쓰고 secondary rate limit
// 까지 부르므로 백오프로 재시도하지 않고 GitHub 이 알려준 리셋 시각(after)에 다시 본다. 대상은 마지막으로
// 동기화한 그대로이므로 일시적 실패다(Ready=Unknown).
func rateLimited(msg string, err error, after time.Duration) error {

	return reconcile.TerminalError(&syncFailure{reason: octovaultv1alpha1.ReasonRateLimited, msg: msg,
		retryAfter: after, err: err, temporary: true})
}

// tokenBusy GitHub 요청을 같은 토큰의 차례를 기다리다 보내지 않았다(github.ErrTokenBusy). 상태를 바꾸지 않고
// ErrorRetryBaseInterval 뒤에 다시 본다.
//
// RateLimited 가 아니다. rateLimited 는 GitHub 가 이 토큰을 제한했다는 판정이고 리셋 시각까지 기다리지만, 이것은
// 이 컨트롤러 안의 차례 기다림이라 GitHub 와 대상에 대해 알게 된 것이 없다. 실패로 기록하면 같은 토큰을 쓰는 객체가
// 몰릴 때마다 Ready 가 True 와 Unknown 을 오가고 Warning 이벤트가 쌓인다. 대상은 마지막으로 동기화한 그대로이므로
// 지금 status 가 여전히 맞다. 백오프로 늘리지도 않는다. 줄은 몇 초 안에 줄어들고, 기다리는 동안 GitHub 를 부르지
// 않으므로 빨리 다시 봐도 한도를 쓰지 않는다. 계속 밀리는지는 octovault_github_requests_suppressed_total
// {reason="token_busy"} 로 본다.
func tokenBusy(err error) error {

	return silentRetry{err: err, after: ErrorRetryBaseInterval}
}

// externalFailure 외부 API(GitHub, AWS, NCP) 조회의 실패. apierr 가 일시적이라고 분류한 것(네트워크, 타임아웃,
// 408, 429, 5xx, throttling)만 일시적 실패다. 그 밖의 것(없는 시크릿, 권한, 잘못된 응답)은 고쳐야 풀린다.
func externalFailure(reason, msg string, err error) *syncFailure {

	return &syncFailure{reason: reason, msg: msg, err: err, temporary: apierr.IsTemporary(err)}
}

// silentRetry 상태를 바꾸지 않고 다시 시도할 에러(tolerateTargetConflict, tokenBusy). settle 이 그 회차의 상태를
// 읽었을 때로 되돌린다(passOutcome.discard).
//
// after 가 0 이면 에러로 돌려 rate limiter 간격으로 다시 시도한다. 0 보다 크면 에러로 돌려주지 않고 그 시간 뒤에
// 다시 본다(백오프로 늘리지 않고 에러 로그도 남기지 않는다).
type silentRetry struct {
	err   error
	after time.Duration
}

func (s silentRetry) Error() string { return s.err.Error() }
func (s silentRetry) Unwrap() error { return s.err }

// unclassifiedFailure syncFailure 가 아닌 에러를 상태에 남길 실패로 바꾼다. 남기지 않으면 status 는 이전
// 결과(예: Ready=True)를 그대로 보여 주고, 실패는 로그에만 남는다.
func unclassifiedFailure(err error) *syncFailure {

	cause := kubeCause(err)

	return &syncFailure{reason: octovaultv1alpha1.ReasonReconcileError, msg: cause.Error(), temporary: true, err: cause}
}

// kubeFailure Kubernetes API 호출의 실패를 분류한다. 대상 쓰기와 이전 대상 정리가 같은 규칙을 쓴다.
// 같은 요청을 다시 보내도 API 서버가 같은 이유로 거부하는 에러(isPermanentAPIError)는 영구 실패다. 상태에 남기고
// poll 주기에 다시 본다. 그 밖의 것(conflict, 403, 429, 5xx, timeout)은 일시적 실패다. Ready=Unknown 으로 남기고
// 백오프로 다시 시도한다.
//
// msg 는 호출자가 kubeCause(err) 의 문구로 만든다. err 는 kubeCause 를 거친 원인이다(원본은 apierr.Detail 로 로그에 남는다).
func kubeFailure(reason, msg string, err error) error {

	f := &syncFailure{reason: reason, msg: msg, err: err}
	if isPermanentAPIError(err) {

		return reconcile.TerminalError(f)
	}

	f.temporary = true

	return f
}

// kubeCause Kubernetes API 에러를 status 에 써도 되는 에러로 바꾼다. 문구(Error())는 시도마다 같아야 한다(같으면
// status 를 다시 쓰지 않는다). API 서버가 돌려준 에러(APIStatus)는 객체 이름과 사유만 담으므로 그대로 둔다. 요청을
// 보내지 못한 에러는 접속 주소가 들어 있으므로 요약으로 바꾸고, 다른 외부 API 처럼 원본을 apierr.Error 에 담아
// 로그(apierr.Detail)와 errors.Is/As 에 남긴다.
func kubeCause(err error) error {

	// APIStatus 는 error 를 포함하지 않는 인터페이스라 errors.AsType 으로 꺼낼 수 없다.
	var status apierrors.APIStatus
	_, network := errors.AsType[net.Error](err)
	if !errors.As(err, &status) && (network || errors.Is(err, context.DeadlineExceeded)) {

		return apierr.Temporary("kubernetes API request failed: "+apierr.Transport(err).Error(), err)
	}

	return err
}

// passOutcome settle 이 이번 회차의 끝을 상태에 반영하는 방법(statusRules.pass).
type passOutcome struct {
	// record 결과가 있는 회차: 성공이면 nil, 실패면 그 실패.
	record func(*syncFailure)

	// discard 결과가 없는 회차(silentRetry, 취소): 이번 회차가 메모리에서 바꾼 상태를 읽었을 때로 되돌린다.
	discard func()
}

// settle reconcile 의 결과를 controller-runtime 에 돌려줄 결과로 바꾸고, 이번 회차의 끝을 상태에 반영한다(o).
// 성공이면 o.record(nil), 실패면 o.record(그 실패)다. syncFailure 가 아닌 에러도 일시적 실패
// (unclassifiedFailure)로 남긴다. 조용히 다시 시도할 에러(silentRetry)와 취소(종료 중)는 결과가 없는 회차라
// o.discard 로 상태를 읽었을 때 그대로 둔다. 그 회차가 실패 전에 상태를 계산해 두었어도(예: 대상을 적용한 뒤 정리
// 단계의 conflict) 기록하지 않는다. 기록하면 아직 끝나지 않은 동기화를 Synced 로 알리고 이벤트를 남긴다.
//
// 실패는 시도마다 한 번 로그로 남긴다. 일시적 실패는 err 로 돌려주므로 controller-runtime 이 남기고,
// TerminalError 는 err 를 돌려주지 않으므로 여기서 남긴다. 그 밖의 곳(헬퍼, sync)에서는 실패를 로그로
// 남기지 않는다. 남기면 같은 실패가 두 번 찍힌다.
//
// TerminalError 를 controller-runtime 에 그대로 돌려주지 않는다. 그러면 RequeueAfter 까지 버려져 객체가
// 바뀌기 전에는 다시 보지 않는다. 이 실패들은 대부분 Git 의 values.yaml, 외부 시크릿, RBAC 처럼 객체 밖에서
// 고쳐지므로 poll 주기로 다시 봐야 한다. 그래서 TerminalError 는 "백오프로 재시도하지 않는다"는 표시로만 쓰고
// 여기서 poll 요청으로 바꾼다.
func settle(ctx context.Context, res ctrl.Result, err error, poll time.Duration, o passOutcome) (ctrl.Result, error) {

	var f *syncFailure
	var silent silentRetry
	switch {
	case errors.As(err, &silent), errors.Is(err, context.Canceled):
		o.discard()
	case err == nil:
		o.record(nil)
	case errors.As(err, &f):
		o.record(f)
	default:
		o.record(unclassifiedFailure(err))
	}

	if silent.after > 0 {

		retryAfter := jittered(silent.after)
		logf.FromContext(ctx).V(1).Info("not synced yet; retrying shortly", "cause", silent.Error(), "retryAfter", retryAfter)

		return ctrl.Result{RequeueAfter: retryAfter}, nil
	}

	if !errors.Is(err, reconcile.TerminalError(nil)) {
		if err == nil {

			res.RequeueAfter = jittered(res.RequeueAfter)
		}

		return res, err
	}

	retryAfter := poll
	if f != nil && f.retryAfter > 0 {

		retryAfter = f.retryAfter
	}

	retryAfter = jittered(retryAfter)

	logf.FromContext(ctx).Error(err, "sync failed; retrying later", "retryAfter", retryAfter)

	return ctrl.Result{RequeueAfter: retryAfter}, nil
}

// PollJitterFactor 다음 reconcile 까지의 시간에 더하는 무작위 비율의 상한(0~10%).
//
// 재시작이나 리더 교체 직후에는 모든 객체를 몇 초 안에 한꺼번에 reconcile 한다. 그 뒤로 정확히 같은 주기로
// 다시 보면 같은 PAT 를 쓰는 OctoVault 들이 매 주기 같은 순간에 GitHub 와 외부 소스를 부르고, 그 버스트가
// GitHub 의 secondary rate limit 을 부른다. 주기마다 조금씩 어긋나게 해 호출을 퍼뜨린다(Flux 의 interval jitter 와
// 같은 방법). 더하기만 하므로 rate limit 리셋 시각보다 일찍 다시 부르지 않는다.
const PollJitterFactor = 0.1

// jittered d 에 0 이상 PollJitterFactor*d 미만의 무작위 시간을 더한다. 0 이하는 그대로 둔다(다시 보지 않음).
func jittered(d time.Duration) time.Duration {
	if d <= 0 {

		return d
	}

	return wait.Jitter(d, PollJitterFactor)
}

// patchStatus status 서브리소스에 before 와의 차이만 merge patch 로 쓴다. resourceVersion 을 함께 보내
// (optimistic lock) 그사이 객체가 바뀌었으면 conflict 로 실패한다. 오래된 캐시로 계산한 상태가 더 새 상태를
// 덮지 않게 하고, 실제로 바뀌지 않은 상태에 대해 이벤트를 남기지 않게 한다.
func patchStatus(ctx context.Context, c client.Client, before, obj client.Object) error {
	if err := c.Status().Patch(ctx, obj,
		client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})); err != nil {

		return fmt.Errorf("failed to update status: %w", err)
	}

	return nil
}
