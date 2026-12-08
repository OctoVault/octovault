package controller

import (
	"context"
	"fmt"
	"time"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"
)

func (r *OctoVaultReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if err := indexField(mgr, &octovaultv1alpha1.OctoVault{}, IndexOctoRepositoryRef, octoRepositoryRefKey); err != nil {

		return fmt.Errorf("index %s: %w", IndexOctoRepositoryRef, err)
	}

	// 핫루프 방지
	b := ctrl.NewControllerManagedBy(mgr).
		WithOptions(r.controllerOptions()).
		For(&octovaultv1alpha1.OctoVault{}, builder.WithPredicates(specOrRequestChanged()))

	// OctoRepository -> OctoVault Requeue ( 인덱서: octoRepositoryRef.name )
	mapOrepoToOV := handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, obj client.Object) []reconcile.Request {
		var list octovaultv1alpha1.OctoVaultList
		if err := r.List(ctx, &list, client.MatchingFields{IndexOctoRepositoryRef: obj.GetName()}); err != nil {

			// 캐시 목록은 거의 실패하지 않지만, 실패하면 이 변경은 각 OctoVault 의 다음 poll 에야 반영된다.
			logf.FromContext(ctx).Error(err, "failed to list OctoVaults for an OctoRepository event; they will see it at their next poll",
				"octoRepository", obj.GetName())
			return nil
		}

		reqs := make([]reconcile.Request, 0, len(list.Items))
		for i := range list.Items {

			reqs = append(reqs, reconcile.Request{NamespacedName: types.NamespacedName{
				Namespace: list.Items[i].Namespace,
				Name:      list.Items[i].Name,
			}})
		}

		return reqs
	})

	// OctoRepository 의 spec 이 바뀔 때만 fan-out 한다.
	//
	// predicate 가 없으면 status-only 업데이트와 informer 의 주기적 resync 까지
	// 이 매핑을 태우고, 그때마다 해당 OctoRepository 를 참조하는 모든 OctoVault 가
	// 한꺼번에 큐에 들어간다. rate limit 초과 -> 프로브 403 -> status 변경 ->
	// 전체 fan-out -> 요청 폭증 -> 한도 더 초과 로 이어지는 양성 피드백 루프가 된다.
	b = b.Watches(&octovaultv1alpha1.OctoRepository{}, mapOrepoToOV,
		builder.WithPredicates(predicate.GenerationChangedPredicate{}))

	// 대상이 지워지거나 컨트롤러가 책임지는 부분이 손으로 바뀌면 poll 주기를 기다리지 않고 바로
	// 되돌린다. 어떤 변경에 반응하는지는 targetEventFilter 를 본다.
	// 컨트롤러 자신의 갱신도 이벤트가 되지만, 다음 reconcile 에서 바뀐 것이 없어 끝난다.
	//
	// 대상은 OctoVault 가 만든 것(managed-by 라벨)의 메타데이터만 watch 한다. ConfigMap 을 기본 캐시로 watch 하면
	// 클러스터의 모든 ConfigMap 이 data 까지 메모리에 올라간다.
	if r.TargetMetadata != nil {
		for _, kind := range targetKinds {

			meta := newMetadata(kind)
			b = b.WatchesRawSource(source.Kind(r.TargetMetadata, meta,
				handler.TypedEnqueueRequestsFromMapFunc(func(ctx context.Context, obj *metav1.PartialObjectMetadata) []reconcile.Request {
					return r.mapTargetToOctoVault(ctx, obj)
				}),
				targetEventFilter[*metav1.PartialObjectMetadata]()))
		}
	}

	return b.Complete(r)
}

// controllerOptions 에러로 끝난 reconcile 은 5s 부터 두 배씩, 그 OctoVault 의 poll 주기를 넘지 않게 다시 시도한다
// (newRateLimiter, retryDelayCap). 재시도해도 결과가 같은 실패는 에러로 돌려주지 않고 poll 주기에 다시 본다(settle).
func (r *OctoVaultReconciler) controllerOptions() controller.Options {

	return controller.Options{
		MaxConcurrentReconciles: r.maxWorkers(),
		RateLimiter:             newRateLimiter(r.retryDelayCap),
	}
}

// retryDelayCap 에러 재시도 간격의 상한. 그 OctoVault 의 spec.pollInterval 이다. 아직 reconcile 하지 않아
// 모르면 기본 poll 주기를 쓴다.
func (r *OctoVaultReconciler) retryDelayCap(req reconcile.Request) time.Duration {
	if v, ok := r.states.pollInterval(req.NamespacedName); ok {

		return v
	}

	return DefaultPollInterval
}

func (r *OctoVaultReconciler) maxWorkers() int {
	if r.Workers > 0 {

		return r.Workers
	}

	return 1
}
