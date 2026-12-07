package controller

import (
	"context"
	"errors"
	"fmt"
	"time"

	"golang.org/x/time/rate"
	"k8s.io/client-go/util/workqueue"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	ctrl "sigs.k8s.io/controller-runtime"
)

// ErrorRetryBaseInterval reconcile 이 에러를 돌려줬을 때 처음 다시 시도하기까지의 시간.
// 같은 객체에서 실패가 이어지면 두 배씩 늘린다(newRateLimiter).
//
// controller-runtime 기본값(5ms 부터)으로 두면 처음 몇 초 사이에 reconcile(과 그 안의 GitHub/AWS 호출)이
// 수십 번 돈다. 일시적 오류(conflict, 5xx, 타임아웃)는 대부분 몇 초 안에 풀리므로 몇 초에서 시작한다.
const ErrorRetryBaseInterval = 5 * time.Second

// newRateLimiter 에러로 끝난 reconcile 의 재시도 간격. 객체마다 ErrorRetryBaseInterval 에서 시작해 두 배씩
// 늘리되 maxDelay(poll 주기)를 넘지 않는다. 오래 가는 장애가 poll 보다 많은 외부 호출을 만들지 않게 한다.
// 전체 재시도 속도는 controller-runtime 기본과 같은 bucket(10 qps, burst 100)으로 함께 제한한다.
func newRateLimiter(maxDelay time.Duration) workqueue.TypedRateLimiter[reconcile.Request] {

	return workqueue.NewTypedMaxOfRateLimiter(
		workqueue.NewTypedItemExponentialFailureRateLimiter[reconcile.Request](ErrorRetryBaseInterval, max(maxDelay, ErrorRetryBaseInterval)),
		&workqueue.TypedBucketRateLimiter[reconcile.Request]{Limiter: rate.NewLimiter(rate.Limit(10), 100)},
	)
}

// syncFailure 상태(Ready=False)에 기록할 실패. reconcile 이 끝날 때 settle 이 상태에 반영한다.
//
// 재시도 방식은 감싸는 방법으로 정한다.
//   - reconcile.TerminalError 로 감싸면(permanentFailure): 다시 시도해도 결과가 같다. 백오프로 다시 시도하지
//     않고 poll 주기(retryAfter 가 있으면 그 시간) 뒤에 다시 본다.
//   - 그대로 돌려주면: 일시적 실패다. rate limiter 가 정한 간격으로 다시 시도한다.
type syncFailure struct {
	reason string
	msg    string

	// retryAfter 0 보다 크면 poll 주기 대신 이 시간 뒤에 다시 본다(예: GitHub rate limit 리셋 시각).
	retryAfter time.Duration

	// err 실패의 원인. 일시적 실패에서 errors.Is/As 로 원인을 볼 수 있게 한다.
	err error
}

func (f *syncFailure) Error() string {
	if f.err != nil {

		return fmt.Sprintf("%s: %s: %v", f.reason, f.msg, f.err)
	}

	return f.reason + ": " + f.msg
}

func (f *syncFailure) Unwrap() error { return f.err }

// permanentFailure 재시도해도 결과가 같은 실패. 상태에 남기고 poll 주기에 다시 본다.
func permanentFailure(reason, msg string) error {

	return reconcile.TerminalError(&syncFailure{reason: reason, msg: msg})
}

// settle reconcile 의 결과를 controller-runtime 에 돌려줄 결과로 바꾼다. err 에 syncFailure 가 있으면
// record 로 상태에 남긴다.
//
// TerminalError 를 controller-runtime 에 그대로 돌려주지 않는다. 그러면 RequeueAfter 까지 버려져 객체가
// 바뀌기 전에는 다시 보지 않는다. 이 실패들은 대부분 Git 의 values.yaml, 외부 시크릿, RBAC 처럼 객체 밖에서
// 고쳐지므로 poll 주기로 다시 봐야 한다. 그래서 TerminalError 는 "백오프로 재시도하지 않는다"는 표시로만 쓰고
// 여기서 poll 요청으로 바꾼다.
func settle(res ctrl.Result, err error, poll time.Duration, record func(reason, msg string)) (ctrl.Result, error) {

	var f *syncFailure
	if errors.As(err, &f) {

		record(f.reason, f.msg)
	}

	if !errors.Is(err, reconcile.TerminalError(nil)) {

		return res, err
	}

	if f != nil && f.retryAfter > 0 {

		return ctrl.Result{RequeueAfter: f.retryAfter}, nil
	}

	return ctrl.Result{RequeueAfter: poll}, nil
}

// patchStatus status 서브리소스에 before 와의 차이만 merge patch 로 쓴다. resourceVersion 을 함께 보내
// (optimistic lock) 그사이 객체가 바뀌었으면 conflict 로 실패한다. 오래된 캐시로 계산한 상태가 더 새 상태를
// 덮지 않게 하고, 실제로 바뀌지 않은 상태에 대해 이벤트를 남기지 않게 한다.
func patchStatus(ctx context.Context, c client.Client, before, obj client.Object) error {
	if err := c.Status().Patch(ctx, obj, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})); err != nil {

		return fmt.Errorf("failed to update status: %w", err)
	}

	return nil
}
