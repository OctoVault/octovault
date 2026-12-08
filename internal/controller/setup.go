package controller

import (
	"context"
	"time"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
	corev1 "k8s.io/api/core/v1"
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
	if err := ensureIndexes(mgr); err != nil {

		return err
	}
	r.Recorder = limitEventNotes(r.Recorder)

	// 핫루프 방지
	b := ctrl.NewControllerManagedBy(mgr).
		WithOptions(r.controllerOptions()).
		For(&octovaultv1alpha1.OctoVault{}, builder.WithPredicates(specOrRequestChanged()))

	// OctoRepository -> OctoVault (IndexOctoRepositoryRef). spec 이 바뀔 때만 fan-out 한다.
	//
	// predicate 가 없으면 status-only 업데이트와 informer 의 주기적 resync 까지
	// 이 매핑을 태우고, 그때마다 해당 OctoRepository 를 참조하는 모든 OctoVault 가
	// 한꺼번에 큐에 들어간다. rate limit 초과 -> 프로브 403 -> status 변경 ->
	// 전체 fan-out -> 요청 폭증 -> 한도 더 초과 로 이어지는 양성 피드백 루프가 된다.
	// OctoVault 는 OctoRepository 의 status 를 읽지 않으므로 status 변화에 반응할 이유도 없다.
	b = b.Watches(&octovaultv1alpha1.OctoRepository{},
		handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, obj client.Object) []reconcile.Request {
			return r.octoVaultsOf(ctx, obj.GetName())
		}),
		builder.WithPredicates(predicate.GenerationChangedPredicate{}))

	// 자격증명 Secret -> OctoRepository -> OctoVault (IndexCredentialsRef, IndexOctoRepositoryRef).
	//
	// OctoVault 는 reconcile 마다 이 Secret 에서 토큰을 직접 읽는다(repositoryToken). OctoRepository 의 재검증 결과는
	// status 에만 남고 spec 을 바꾸지 않으므로 위 watch 로는 전달되지 않는다. 그래서 읽는 입력인 Secret 을 직접
	// watch 한다. 만료된 토큰을 바꾸면 그 토큰으로 실패하던 OctoVault 가 poll 주기를 기다리지 않고 다시 동기화한다.
	// Secret 캐시는 자격증명 라벨로 좁혀져 있고 OctoRepository 컨트롤러의 watch 와 같은 informer 를 쓴다.
	b = b.Watches(&corev1.Secret{},
		handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, obj client.Object) []reconcile.Request {
			return r.octoVaultsOfSecret(ctx, client.ObjectKeyFromObject(obj))
		}),
		builder.WithPredicates(credentialsSecretEvents()))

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

// octoVaultsOf orepo 를 쓰는 OctoVault 들. 목록은 캐시에서 읽으므로 거의 실패하지 않지만, 실패하면 이 변경은 각
// OctoVault 의 다음 poll 에야 반영된다.
func (r *OctoVaultReconciler) octoVaultsOf(ctx context.Context, orepo string) []reconcile.Request {

	reqs, err := octoVaultsUsing(ctx, r.Client, orepo)
	if err != nil {

		logf.FromContext(ctx).Error(err, "failed to list OctoVaults for an OctoRepository event; they will see it at their next poll",
			"octoRepository", orepo)
		return nil
	}

	return reqs
}

// octoVaultsOfSecret secret 을 자격증명으로 쓰는 OctoRepository 들을 쓰는 OctoVault 들.
func (r *OctoVaultReconciler) octoVaultsOfSecret(ctx context.Context, secret types.NamespacedName) []reconcile.Request {

	orepos, err := octoRepositoriesUsing(ctx, r.Client, secret)
	if err != nil {

		logf.FromContext(ctx).Error(err, "failed to list OctoRepositories for a credentials Secret event; "+
			"their OctoVaults will see it at their next poll", "secret", secret)
		return nil
	}

	var reqs []reconcile.Request
	for _, name := range orepos {

		reqs = append(reqs, r.octoVaultsOf(ctx, name)...)
	}

	return reqs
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
