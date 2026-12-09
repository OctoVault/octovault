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

package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	goruntime "runtime"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/prometheus/client_golang/prometheus"

	awsps "github.com/octovault/octovault/internal/aws/parameter_store"
	awssm "github.com/octovault/octovault/internal/aws/secret_manager"
	"github.com/octovault/octovault/internal/config"
	"github.com/octovault/octovault/internal/extsrc"
	"github.com/octovault/octovault/internal/github"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"

	// Import all Kubernetes client auth plugins (e.g. Azure, GCP, OIDC, etc.)
	// to ensure that exec-entrypoint and run can make use of them.
	_ "k8s.io/client-go/plugin/pkg/client/auth"

	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
	"sigs.k8s.io/controller-runtime/pkg/metrics/filters"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
	"github.com/octovault/octovault/internal/controller"
	// +kubebuilder:scaffold:imports
)

var (
	scheme   = runtime.NewScheme()
	setupLog = ctrl.Log.WithName("setup")

	// version 빌드한 버전. 이미지 빌드가 -ldflags "-X main.version=..." 로 넣는다(Dockerfile 의 VERSION).
	version = "dev"
)

func init() {
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))

	utilruntime.Must(octovaultv1alpha1.AddToScheme(scheme))
	// +kubebuilder:scaffold:scheme
}

func main() {

	// 종료 신호는 시작하자마자 받는다. 시작 단계(AWS 설정, CRD 확인)도 이 ctx 로 돌아, 시작하는 중에 받은 SIGTERM 으로
	// 멈춘다.
	ctx := ctrl.SetupSignalHandler()

	var metricsAddr string
	var metricsCertPath, metricsCertName, metricsCertKey string
	var enableLeaderElection bool
	var probeAddr string
	var secureMetrics bool
	var enableHTTP2 bool
	var tlsOpts []func(*tls.Config)

	flag.StringVar(&metricsAddr, "metrics-bind-address", "0", "The address the metrics endpoint binds to. "+
		"Use :8443 for HTTPS or :8080 for HTTP, or leave as 0 to disable the metrics service.")
	flag.StringVar(&probeAddr, "health-probe-bind-address", ":8081", "The address the probe endpoint binds to.")
	flag.BoolVar(&enableLeaderElection, "leader-elect", false,
		"Enable leader election for controller manager. "+
			"Enabling this will ensure there is only one active controller manager.")
	flag.BoolVar(&secureMetrics, "metrics-secure", true,
		"If set, the metrics endpoint is served securely via HTTPS. Use --metrics-secure=false to use HTTP instead.")
	flag.StringVar(&metricsCertPath, "metrics-cert-path", "",
		"The directory that contains the metrics server certificate.")
	flag.StringVar(&metricsCertName, "metrics-cert-name", "tls.crt", "The name of the metrics server certificate file.")
	flag.StringVar(&metricsCertKey, "metrics-cert-key", "tls.key", "The name of the metrics server key file.")
	flag.BoolVar(&enableHTTP2, "enable-http2", false,
		"If set, HTTP/2 will be enabled for the metrics server")
	// 환경 변수와 함께 정하는 플래그(--max-workers, --require-*)는 internal/config 가 등록하고 합친다(Flags.Resolve).
	configFlags := config.BindFlags(flag.CommandLine)

	// 운영 기본값: JSON, info 레벨, error 부터 stacktrace. 개발 중에는 --zap-devel 로 사람이 읽는 형식과 debug 로그를
	// 켠다. 레벨과 형식은 --zap-log-level, --zap-encoder 로 바꾼다(차트의 controller.logging).
	opts := zap.Options{
		Development: false,
	}
	opts.BindFlags(flag.CommandLine)
	flag.Parse()

	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))

	// if the enable-http2 flag is false (the default), http/2 should be disabled
	// due to its vulnerabilities. More specifically, disabling http/2 will
	// prevent from being vulnerable to the HTTP/2 Stream Cancellation and
	// Rapid Reset CVEs. For more information see:
	// - https://github.com/advisories/GHSA-qppj-fm5r-hxr3
	// - https://github.com/advisories/GHSA-4374-p667-p6c8
	disableHTTP2 := func(c *tls.Config) {

		setupLog.Info("disabling http/2")
		c.NextProtos = []string{"http/1.1"}
	}

	if !enableHTTP2 {

		tlsOpts = append(tlsOpts, disableHTTP2)
	}

	envCfg, err := config.Load(os.Getenv)
	if err != nil {

		setupLog.Error(err, "invalid configuration")
		os.Exit(1)
	}
	if removed := config.RemovedSet(os.Getenv); len(removed) > 0 {

		setupLog.Info("ignoring environment variables that are no longer used", "names", removed)
	}

	cfg, err := configFlags.Resolve(envCfg)
	if err != nil {

		setupLog.Error(err, "invalid configuration")
		os.Exit(1)
	}

	setupLog.Info("OctoRepository access policy",
		"requireAllowedNamespaces", cfg.RequireAllowedNamespaces,
		"requireExternalSecretAllowlist", cfg.RequireExternalSecretAllowlist)

	// Metrics endpoint is enabled in 'config/default/kustomization.yaml'. The Metrics options configure the server.
	// More info:
	// - https://pkg.go.dev/sigs.k8s.io/controller-runtime/pkg/metrics/server
	// - https://book.kubebuilder.io/reference/metrics.html
	metricsServerOptions := metricsserver.Options{
		BindAddress:   metricsAddr,
		SecureServing: secureMetrics,
		TLSOpts:       tlsOpts,
	}

	if secureMetrics {
		// FilterProvider is used to protect the metrics endpoint with authn/authz.
		// These configurations ensure that only authorized users and service accounts
		// can access the metrics endpoint. The RBAC are configured in 'config/rbac/kustomization.yaml'. More info:
		// https://pkg.go.dev/sigs.k8s.io/controller-runtime/pkg/metrics/filters#WithAuthenticationAndAuthorization
		metricsServerOptions.FilterProvider = filters.WithAuthenticationAndAuthorization
	}

	// 인증서를 주지 않으면 metrics 서버가 자체 서명 인증서를 만든다(개발용). 주면 kubebuilder scaffold 처럼
	// CertDir/CertName/KeyName 으로 넘기고, metrics 서버가 그 파일을 쓰며 바뀌면 다시 읽는다(모든 replica 에서).
	// metrics 서버는 두 파일이 모두 있을 때만 그 파일을 쓰고, 하나라도 없으면 에러 없이 자체 서명 인증서로 대신한다
	// (controller-runtime pkg/metrics/server/server.go). 경로를 준 설정이 조용히 무시되지 않도록, 시작할 때
	// 인증서와 키를 읽어 보고 쓸 수 없으면 끝낸다(checkMetricsCertificate). kubebuilder 도 같은 이유로
	// certwatcher 를 직접 만들지 않고 metrics 서버에 맡긴다(go/v4 d14f89440).
	err = checkMetricsCertificate(metricsAddr, secureMetrics, metricsCertPath, metricsCertName, metricsCertKey)
	if err != nil {

		setupLog.Error(err, "the metrics certificate given by --metrics-cert-path cannot be used")
		os.Exit(1)
	}

	if len(metricsCertPath) > 0 {

		setupLog.Info("serving metrics with the provided certificate",
			"metrics-cert-path", metricsCertPath, "metrics-cert-name", metricsCertName, "metrics-cert-key", metricsCertKey)
		metricsServerOptions.CertDir = metricsCertPath
		metricsServerOptions.CertName = metricsCertName
		metricsServerOptions.KeyName = metricsCertKey
	}

	mgrOpts := managerOptions(metricsServerOptions, probeAddr, enableLeaderElection)
	if err := run(ctx, ctrl.GetConfigOrDie(), mgrOpts, cfg, ctrlmetrics.Registry); err != nil {
		// 시작하는 중에 종료 신호를 받아 멈춘 것은 실패가 아니다(롤아웃, 축출, 노드 drain). 0 으로 끝낸다.
		if ctx.Err() != nil && errors.Is(err, context.Canceled) {

			setupLog.Info("stopped during start-up by a termination signal")

			return
		}

		os.Exit(1)
	}
}

// managerOptions main 의 manager 설정. 테스트도 이것으로 manager 를 만든다.
func managerOptions(metrics metricsserver.Options, probeAddr string, leaderElection bool) ctrl.Options {

	shutdownTimeout := GracefulShutdownTimeout

	return ctrl.Options{
		Scheme:                 scheme,
		Metrics:                metrics,
		HealthProbeBindAddress: probeAddr,
		LeaderElection:         leaderElection,
		LeaderElectionID:       "08f842b9.octovault.it",
		Cache:                  cacheOptions(),
		Client:                 clientOptions(),
		// 종료할 때 lease 를 놓아 다음 리더가 LeaseDuration(15s)을 기다리지 않고 바로 이어받는다. manager 가 멈추면
		// main 이 곧바로 끝나므로(멈춘 뒤 하는 일이 없다) 안전하다.
		LeaderElectionReleaseOnCancel: true,
		// 진행 중인 reconcile 이 끝나기를 기다리는 시간. Pod 의 terminationGracePeriodSeconds(30s) 보다 짧아야
		// SIGKILL 전에 lease 를 놓는다.
		GracefulShutdownTimeout: &shutdownTimeout,
	}
}

// run manager 를 만들고 컨트롤러를 붙인 뒤 ctx 가 끝날 때까지 돌린다. 실패하면 그 단계의 메시지로 로그를 남기고
// 에러를 돌려준다(main 은 이 에러로 끝나기만 한다). 시작하는 중에 ctx 가 끝나면 실패 로그 없이 ctx 의 에러
// (context.Canceled)를 돌려준다.
//
// run 이 만드는 collector(토큰 게이트)는 metrics 에 등록한다. main 은 manager 의 metrics 서버가 내보내는
// ctrlmetrics.Registry 를 넘긴다. run 이 그 전역 registry 에 직접 등록하면 한 프로세스에서 run 을 한 번만 부를 수
// 있다(두 번째 등록은 실패한다). internal/metrics 의 패키지 수준 지표는 그 패키지의 init 이 ctrlmetrics.Registry 에
// 한 번 등록하므로 metrics 와 상관없이 늘 그 registry 에 있다.
func run(ctx context.Context, restCfg *rest.Config, opts ctrl.Options, cfg config.Config,
	metrics prometheus.Registerer) error {

	// 로그는 ctx 의 logger 로 남긴다. main 은 ctx 에 logger 를 넣지 않으므로 ctrl.Log(setupLog 와 같다)로 간다.
	log := ctrl.LoggerFrom(ctx).WithName("setup")

	// 시작 단계가 실패하면 그 단계의 메시지로 로그를 남기고 에러를 돌려준다. 단, 그사이 ctx 가 끝났으면(종료 신호)
	// 그 단계가 실패한 것이 아니라 멈춘 것이므로 로그 없이 ctx 의 에러를 돌려준다. 실패 로그를 남기면 롤아웃 중에
	// 시작하던 Pod 가 CRD 나 RBAC 문제로 끝난 것처럼 보인다. main 은 이 에러를 정상 종료로 본다.
	fail := func(err error, msg string) error {

		if ctx.Err() != nil {

			return ctx.Err()
		}

		log.Error(err, msg)

		return err
	}

	mgr, err := ctrl.NewManager(restCfg, opts)
	if err != nil {

		return fail(err, "unable to start manager")
	}

	// GitHub 의 rate limit 은 토큰 단위이고 OctoVault 는 OctoRepository 의 토큰을 그대로 쓴다.
	// 검증기와 fetcher 가 기억을 공유해야 한쪽이 받은 제한을 다른 쪽도 리셋 전까지 지킨다.
	// 토큰별 사용량 게이지는 게이트가 수집할 때 만든다(교체된 토큰의 값이 남지 않게).
	tokenGate := github.NewTokenGate(nil)
	if err := metrics.Register(tokenGate); err != nil {

		return fail(err, "unable to register the GitHub token metrics")
	}

	// GIT_CRED_TTL 은 자격증명 검증 결과를 신뢰하는 기간이다. OctoRepository 컨트롤러의 재검증 주기와 같은 값을
	// 쓰므로(controller.Deps.RecheckInterval), 이 주기당 GitHub 프로브는 최대 1회만 발생한다.
	orgChecker := github.NewAccessChecker(github.AccessOptions{
		BaseURL:   cfg.Git.APIURL,
		TTL:       cfg.Git.CredTTL,
		TokenGate: tokenGate,
	})

	// GIT_REVISION_FROM_COMMIT=true 로 두면 revision 을 커밋 SHA 로 기록하되
	// 폴링마다 /commits 요청이 1개 추가된다. 기본은 contents 응답의 blob SHA 를 쓴다.
	gitFetcher := github.NewFetcher(github.Options{
		BaseURL:            cfg.Git.APIURL,
		Ref:                cfg.Git.Ref,
		RevisionFromCommit: cfg.Git.RevisionFromCommit,
		TokenGate:          tokenGate,
	})

	log.Info("github fetcher configured",
		"revisionFromCommit", cfg.Git.RevisionFromCommit,
		"credentialCheckTTL", cfg.Git.CredTTL)

	// provider 변수는 인터페이스 타입으로 두고 성공했을 때만 넣는다. 실패한 *Provider(nil 포인터)를
	// 인터페이스에 넣으면 nil 이 아닌 인터페이스가 되어, 컨트롤러의 "설정되지 않음" 확인을 지나쳐
	// nil 포인터로 호출하다 panic 난다.
	//
	// AWS 설정(자격 증명 체인, 리전)은 한 번만 읽어 두 provider 가 함께 쓴다. provider 마다 읽으면 공유 설정 파일과
	// 자격 증명 체인을 두 번 해석하고, 그사이 바뀐 환경을 서로 다르게 볼 수 있다.
	//
	// 서로 다른 AWS 참조(Parameter Store 는 복호화 여부별로 따로) 수가 AWS_CACHE_MAX_ENTRIES 보다 많으면 캐시가
	// 계속 밀려나 적중률이 떨어진다. octovault_external_cache_evictions_total 이 늘면 올린다.
	var awsSMProv, awsPSProv extsrc.Source
	if awsCfg, err := loadAWSConfig(ctx, cfg.AWS.Region); err != nil {

		// AWS 설정을 읽지 못해도 시작은 계속하지만, 종료 신호로 멈춘 것이면 시작을 멈춘다(fail 과 같다).
		if ctx.Err() != nil {

			return ctx.Err()
		}

		log.Error(err, "AWS config could not be loaded; "+
			"AwsSecretManager and AwsParameterStore types will be unavailable")
	} else {

		awsSMProv = awssm.New(awsCfg, cfg.AWS.SMCache())
		awsPSProv = awsps.New(awsCfg, cfg.AWS.PSCache())
	}

	// NCP Secret Manager 는 NCP_SM_ENABLED=true 일 때만 켠다. 꺼져 있으면 NCP 로 가는 요청이 전혀 없다.
	ncpSMProv, ncpSource, err := newNcpSecretManager(cfg.NCP, os.Getenv)
	// NCP 는 NCP_SM_ENABLED=true 로 직접 켜는 기능이다. 켰는데 설정(자격 증명 없음 등)이
	// 틀렸으면 시작하지 않는다. 계속 돌면 로그 한 줄만 남고 모든 NcpSecretManager 항목이 NcpNotConfigured 로
	// 실패해, 원인을 찾기 어렵다. (AWS 는 켜고 끄는 설정이 없어 실패해도 계속 돈다.)
	switch {
	case err != nil:
		return fail(err, "NCP_SM_ENABLED is true but the NCP Secret Manager configuration is invalid")
	case ncpSMProv != nil:
		log.Info("NCP Secret Manager configured", "credentials", ncpSource)
	}

	// 캐시를 가진 의존성은 만료된 항목을 지우는 일(Start)을 manager 의 수명에 묶는다. 조회할 때만 지우면, 참조가
	// 사라진 복호화된 시크릿 값이 크기 한도에 밀려날 때까지 메모리에 남는다.
	if err := addRunnables(mgr, orgChecker, awsSMProv, awsPSProv, ncpSMProv); err != nil {

		return fail(err, "unable to set up the cache sweepers")
	}

	targetMetadata, err := newTargetMetadataCache(mgr)
	if err != nil {

		return fail(err, "unable to create target Secret cache")
	}

	if err := controller.Setup(mgr, controller.Deps{
		Git:            gitFetcher,
		Checker:        orgChecker,
		TargetMetadata: targetMetadata,
		AwsSM:          awsSMProv,
		AwsPS:          awsPSProv,
		NcpSM:          ncpSMProv,

		Workers:         cfg.MaxWorkers,
		RecheckInterval: cfg.Git.CredTTL,
		DefaultRef:      cfg.Git.Ref,

		RequireAllowedNamespaces:       cfg.RequireAllowedNamespaces,
		RequireExternalSecretAllowlist: cfg.RequireExternalSecretAllowlist,
	}); err != nil {

		return fail(err, "unable to create controllers")
	}
	// +kubebuilder:scaffold:builder

	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {

		return fail(err, "unable to set up health check")
	}
	// 준비됨은 informer 캐시(기본 캐시와 대상 메타데이터 캐시)가 처음 동기화된 뒤다. Ping 만 보면 시작하자마자
	// 준비됨이 되어, 롤링 업데이트가 아직 아무것도 보지 못한 새 Pod 로 넘어가고 옛 Pod 를 내린다.
	//
	// WaitForCacheSync 는 이미 만들어진 informer 만 기다린다. 리더가 아닌 복제본은 컨트롤러(와 그 watch)를 시작하지
	// 않으므로, 시작 전에 필드 인덱스가 만든 informer(OctoVault, OctoRepository)만 기다리고 대상 메타데이터 캐시는
	// 비어 있어 곧바로 동기화된 것으로 본다. 리더가 되면 컨트롤러가 나머지 watch 를 시작하고 동기화를 기다린 뒤에
	// reconcile 한다(CacheSyncTimeout). 리더가 되기 전에 미리 채우는 controller-runtime 의 EnableWarmup 은 아직 beta 라
	// 쓰지 않는다.
	if err := mgr.AddReadyzCheck("readyz", cachesSynced(mgr.GetCache(), targetMetadata)); err != nil {

		return fail(err, "unable to set up ready check")
	}

	// 옛 CRD 로는 allowedNamespaces 가 조용히 무시되므로(제한 해제) 시작하지 않는다. CRD 를 읽지 못해
	// 확인할 수 없는 경우(권한 없음 등)도 같다. 그 상태로 시작하면 옛 CRD 인지 알 수 없어 제한이 풀린 채
	// 돌 수 있다. 일시적인 오류라면 재시작하면서 다시 확인한다.
	if err := verifyCRDs(ctx, mgr.GetAPIReader()); err != nil {

		return fail(err, "refusing to start: the installed CRDs could not be confirmed to be current")
	}

	if err := mgr.Add(manager.RunnableFunc(watchCRDs(mgr.GetAPIReader(), crdRecheckInterval))); err != nil {

		return fail(err, "unable to set up the CRD re-check")
	}

	log.Info("starting manager", "version", version, "go", goruntime.Version())
	// manager 가 돌기 시작한 뒤의 에러(종료할 때 reconcile 을 기다리다 GracefulShutdownTimeout 을 넘긴 경우 등)는
	// ctx 가 끝난 뒤에 나와도 실패다. 시작 단계가 아니므로 fail 을 거치지 않고 그대로 남긴다.
	if err := mgr.Start(ctx); err != nil {

		log.Error(err, "problem running manager")

		return err
	}

	return nil
}

// addRunnables deps 중 manager.Runnable 인 것을 manager 에 붙인다. 설정되지 않은 provider(nil 인터페이스)는
// 건너뛴다.
func addRunnables(mgr ctrl.Manager, deps ...any) error {

	for _, d := range deps {
		if r, ok := d.(manager.Runnable); ok {
			if err := mgr.Add(r); err != nil {

				return err
			}
		}
	}

	return nil
}

// cacheOptions manager 의 기본 캐시(OctoVault, OctoRepository, 자격증명 Secret) 설정.
//
//   - Secret informer 는 자격증명 라벨이 붙은 Secret 만 담는다. 제한이 없으면 OctoRepository 의 Secret watch 때문에
//     클러스터의 모든 Secret 이 컨트롤러 메모리에 올라간다. watch 가 실제로 반응하는 것은 라벨이 붙은 Secret 뿐이다.
//   - managedFields 는 담지 않는다(cache.TransformStripManagedFields). 이 캐시로 읽는 객체에서 managedFields 를 보는
//     곳이 없고, 객체마다 메모리만 차지한다. 이 객체들은 merge patch 로만 쓰므로 빈 managedFields 가 서버로 가지
//     않는다. 손으로 바꾼 값을 managedFields 로 알아채는 대상 메타데이터 캐시(newTargetMetadataCache)는 따로 만든
//     캐시라 이 설정을 받지 않고, 대상의 전체 객체는 캐시를 거치지 않고 API 서버에서 읽는다(clientOptions).
func cacheOptions() cache.Options {
	return cache.Options{
		DefaultTransform: cache.TransformStripManagedFields(),
		ByObject: map[client.Object]cache.ByObject{
			&corev1.Secret{}: {
				Label: labels.SelectorFromSet(labels.Set{controller.LabelRepo: controller.LabelRepoTrue}),
			},
		},
	}
}

// clientOptions Secret 과 ConfigMap 조회는 캐시를 거치지 않고 API 서버로 보낸다.
//
//   - Secret 캐시는 자격증명 라벨로 제한되므로, 라벨 없는 Secret(대상 등)을 캐시에서 읽으면 NotFound 가 된다.
//   - ConfigMap 은 대상으로만 읽는다. 캐시로 읽으면 클러스터의 모든 ConfigMap 을 data 까지 메모리에 올려 두게 된다.
//     대상 변경은 메타데이터 캐시(newTargetMetadataCache)로 받는다.
func clientOptions() client.Options {
	return client.Options{
		Cache: &client.CacheOptions{
			DisableFor: []client.Object{&corev1.Secret{}, &corev1.ConfigMap{}},
		},
	}
}

// newTargetMetadataCache OctoVault 가 만든 대상(ConfigMap, Secret)의 메타데이터만 담는 캐시를 만들어 manager 에 붙인다.
//
// 기본 Secret 캐시는 자격증명 라벨로 제한돼 있어 대상 Secret 을 볼 수 없다. 라벨 셀렉터는 OR 를 지원하지 않으므로
// managed-by 라벨로 제한한 캐시를 따로 둔다. 메타데이터만 쓰므로 대상의 data 는 메모리에 올라가지 않는다.
func newTargetMetadataCache(mgr ctrl.Manager) (cache.Cache, error) {

	c, err := cache.New(mgr.GetConfig(), cache.Options{
		Scheme:               mgr.GetScheme(),
		Mapper:               mgr.GetRESTMapper(),
		DefaultLabelSelector: labels.SelectorFromSet(labels.Set{controller.LabelManagedBy: controller.ManagedByValue}),
	})
	if err != nil {

		return nil, err
	}

	if err := mgr.Add(c); err != nil {

		return nil, err
	}

	return c, nil
}

// cachesSynced caches 가 모두 처음 동기화됐으면 nil. 요청의 ctx 가 끝날 때까지(kubelet 의 probe timeout) 기다린다.
func cachesSynced(caches ...interface{ WaitForCacheSync(context.Context) bool }) healthz.Checker {
	return func(req *http.Request) error {
		for _, c := range caches {
			if !c.WaitForCacheSync(req.Context()) {

				return errors.New("informer caches are not synced yet")
			}
		}

		return nil
	}
}

// loadAWSConfig AWS SDK 의 기본 설정(자격 증명 체인: IRSA, EKS Pod Identity, 인스턴스 메타데이터 등)을 읽는다.
// region 이 비어 있으면 SDK 의 기본 규칙으로 정한다.
func loadAWSConfig(ctx context.Context, region string) (aws.Config, error) {

	var opts []func(*awsconfig.LoadOptions) error
	if region != "" {

		opts = append(opts, awsconfig.WithRegion(region))
	}

	cfg, err := awsconfig.LoadDefaultConfig(ctx, opts...)
	if err != nil {

		return aws.Config{}, fmt.Errorf("load aws config: %w", err)
	}

	return cfg, nil
}

// GracefulShutdownTimeout 종료 신호를 받은 뒤 진행 중인 reconcile 을 기다리는 시간. 차트와 config/manager 의
// terminationGracePeriodSeconds(30s) 보다 짧게 두어, 기다린 뒤 lease 를 놓고 끝날 시간을 남긴다.
const GracefulShutdownTimeout = 25 * time.Second
