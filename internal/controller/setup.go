package controller

import (
	"context"
	"errors"
	"fmt"
	"time"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
	"github.com/octovault/octovault/internal/extsrc"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"
)

// Deps 두 컨트롤러가 manager 밖에서 받는 것. Client, APIReader, Recorder, Secret 캐시는 Setup 이 manager 에서
// 꺼내므로 부르는 쪽이 빠뜨릴 수 없다.
type Deps struct {
	// Git values.yaml 을 가져온다. 필수.
	Git GitFetcher
	// Checker OctoRepository 의 토큰으로 organization 접근을 검증한다. 필수.
	Checker OrgAccessChecker
	// TargetMetadata OctoVault 가 만든 대상의 메타데이터만 담는 캐시(OctoVaultReconciler.TargetMetadata). 필수.
	// 대상이 지워지거나 손으로 바뀐 것을 poll 주기를 기다리지 않고 되돌리는 watch 가 이것을 쓴다.
	TargetMetadata cache.Cache

	// AwsSM, AwsPS, NcpSM 외부 소스 provider. nil 이면 설정되지 않은 것이다(AwsNotConfigured, NcpNotConfigured).
	// 만들지 못한 provider 는 nil 포인터가 아니라 nil 인터페이스로 넘긴다. nil 포인터를 넣은 인터페이스는 nil 이
	// 아니어서 "설정되지 않음" 확인을 지나쳐 panic 난다.
	AwsSM extsrc.Source
	AwsPS extsrc.Source
	NcpSM extsrc.Source

	// Workers 컨트롤러마다의 reconcile 동시 실행 수. 0 이하면 1.
	Workers int
	// RecheckInterval OctoRepositoryReconciler.RecheckInterval.
	RecheckInterval time.Duration
	// DefaultRef OctoVaultReconciler.DefaultRef.
	DefaultRef string
	// RequireAllowedNamespaces, RequireExternalSecretAllowlist OctoVaultReconciler 의 같은 이름 필드.
	RequireAllowedNamespaces       bool
	RequireExternalSecretAllowlist bool
}

// validate 필수 의존성이 모두 있는지. 빠진 것을 모두 모아 알린다.
func (d Deps) validate() error {

	var errs []error
	if d.Git == nil {

		errs = append(errs, errors.New("missing Deps.Git"))
	}
	if d.Checker == nil {

		errs = append(errs, errors.New("missing Deps.Checker"))
	}
	if d.TargetMetadata == nil {

		errs = append(errs, errors.New("missing Deps.TargetMetadata"))
	}

	return errors.Join(errs...)
}

// Setup 필드 인덱스를 등록하고 두 컨트롤러(OctoRepository, OctoVault)를 mgr 에 붙인다. 컨트롤러를 붙이는 길은
// 이것 하나다. main 과 배선 테스트가 같은 함수를 써서, 의존성이 빠진 구성이 테스트를 통과한 채 배포되지 않는다.
//
// 두 컨트롤러의 watch 가 인덱스를 함께 쓰므로(자격증명 Secret → OctoRepository → OctoVault) 인덱스는 여기서
// 한 번 등록한다. 같은 인덱스를 두 번 등록하면 controller-runtime 이 에러를 낸다. manager 가 시작하기 전에 부른다.
func Setup(mgr ctrl.Manager, d Deps) error {
	if err := d.validate(); err != nil {

		return fmt.Errorf("controller dependencies: %w", err)
	}

	if err := registerIndexes(mgr); err != nil {

		return err
	}

	if err := (&OctoRepositoryReconciler{
		Client:          mgr.GetClient(),
		Recorder:        mgr.GetEventRecorder("octorepository-controller"),
		Workers:         d.Workers,
		Checker:         d.Checker,
		RecheckInterval: d.RecheckInterval,
		SecretCache:     mgr.GetCache(),
	}).setupWithManager(mgr); err != nil {

		return fmt.Errorf("controller OctoRepository: %w", err)
	}

	if err := (&OctoVaultReconciler{
		Client:                         mgr.GetClient(),
		APIReader:                      mgr.GetAPIReader(),
		Recorder:                       mgr.GetEventRecorder("octovault"),
		Git:                            d.Git,
		Workers:                        d.Workers,
		AwsSM:                          d.AwsSM,
		AwsPS:                          d.AwsPS,
		NcpSM:                          d.NcpSM,
		DefaultRef:                     d.DefaultRef,
		RequireAllowedNamespaces:       d.RequireAllowedNamespaces,
		RequireExternalSecretAllowlist: d.RequireExternalSecretAllowlist,
		SecretCache:                    mgr.GetCache(),
		TargetMetadata:                 d.TargetMetadata,
	}).setupWithManager(mgr); err != nil {

		return fmt.Errorf("controller OctoVault: %w", err)
	}

	return nil
}

// setupWithManager 이 컨트롤러를 mgr 에 붙인다. 인덱스와 필수 의존성은 Setup 이 먼저 챙긴다.
func (r *OctoVaultReconciler) setupWithManager(mgr ctrl.Manager) error {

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
	for _, kind := range targetKinds {

		meta := newMetadata(kind)
		b = b.WatchesRawSource(source.Kind(r.TargetMetadata, meta,
			handler.TypedEnqueueRequestsFromMapFunc(func(ctx context.Context,
				obj *metav1.PartialObjectMetadata) []reconcile.Request {
				return r.mapTargetToOctoVault(ctx, obj)
			}),
			targetEventFilter[*metav1.PartialObjectMetadata]()))
	}

	return b.Complete(r)
}

// octoVaultsOf orepo 를 쓰는 OctoVault 들. 목록은 캐시에서 읽으므로 거의 실패하지 않지만, 실패하면 이 변경은 각
// OctoVault 의 다음 poll 에야 반영된다.
func (r *OctoVaultReconciler) octoVaultsOf(ctx context.Context, orepo string) []reconcile.Request {

	reqs, err := octoVaultsUsing(ctx, r.Client, orepo)
	if err != nil {

		logf.FromContext(ctx).Error(err,
			"failed to list OctoVaults for an OctoRepository event; they will see it at their next poll",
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
		MaxConcurrentReconciles: workers(r.Workers),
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
