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

	awsps "github.com/octovault/octovault/internal/aws/parameter_store"
	awssm "github.com/octovault/octovault/internal/aws/secret_manager"
	"github.com/octovault/octovault/internal/config"
	"github.com/octovault/octovault/internal/extsrc/ttlcache"
	"github.com/octovault/octovault/internal/github"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/labels"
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

// nolint:gocyclo
func main() {

	var metricsAddr string
	var metricsCertPath, metricsCertName, metricsCertKey string
	var enableLeaderElection bool
	var probeAddr string
	var secureMetrics bool
	var enableHTTP2 bool
	var maxWorkers int
	var requireAllowedNamespaces bool
	var requireExternalSecretAllowlist bool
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
	flag.IntVar(&maxWorkers, "max-workers", 1,
		"Number of workers for each controller. Takes precedence over MAX_WORKERS when given.")
	flag.BoolVar(&requireAllowedNamespaces, "require-allowed-namespaces", false,
		"If set, an OctoRepository with an empty spec.allowedNamespaces may not be used from any namespace "+
			"(list \"*\" to allow every namespace). Also enabled by REQUIRE_ALLOWED_NAMESPACES=true.")
	flag.BoolVar(&requireExternalSecretAllowlist, "require-external-secret-allowlist", false,
		"If set, an external secret is fetched only if the OctoRepository's spec.externalSecrets has an entry for its "+
			"provider whose pattern matches the name and whose namespaces include the OctoVault's namespace "+
			"(pattern \"**\" allows every name, namespace \"*\" every namespace). Also enabled by "+
			"REQUIRE_EXTERNAL_SECRET_ALLOWLIST=true.")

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

	cfg, err := config.Load(os.Getenv)
	if err != nil {

		setupLog.Error(err, "invalid configuration")
		os.Exit(1)
	}
	if removed := config.RemovedSet(os.Getenv); len(removed) > 0 {

		setupLog.Info("ignoring environment variables that are no longer used", "names", removed)
	}

	ovMaxWorkers, err := workers(cfg.MaxWorkers, maxWorkers, isFlagSet(flag.CommandLine, "max-workers"))
	if err != nil {

		setupLog.Error(err, "invalid configuration")
		os.Exit(1)
	}

	// 보안을 강화하는 설정이라 플래그와 환경 변수 중 하나만 켜도 켜지고, 한쪽이 다른 쪽을 끄지 못한다(fail-closed).
	requireNamespaces := requireAllowedNamespaces || cfg.RequireAllowedNamespaces
	requireSecretAllowlist := requireExternalSecretAllowlist || cfg.RequireExternalSecretAllowlist
	setupLog.Info("OctoRepository access policy",
		"requireAllowedNamespaces", requireNamespaces, "requireExternalSecretAllowlist", requireSecretAllowlist)

	// Metrics endpoint is enabled in 'config/default/kustomization.yaml'. The Metrics options configure the server.
	// More info:
	// - https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.21.0/pkg/metrics/server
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
		// https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.21.0/pkg/metrics/filters#WithAuthenticationAndAuthorization
		metricsServerOptions.FilterProvider = filters.WithAuthenticationAndAuthorization
	}

	// 인증서를 주지 않으면 metrics 서버가 자체 서명 인증서를 만든다(개발용). 주면 kubebuilder scaffold 처럼
	// CertDir/CertName/KeyName 으로 넘기고, metrics 서버가 그 파일을 쓰며 바뀌면 다시 읽는다(모든 replica 에서).
	// metrics 서버는 두 파일이 모두 있을 때만 그 파일을 쓰고, 하나라도 없으면 에러 없이 자체 서명 인증서로 대신한다
	// (controller-runtime pkg/metrics/server/server.go). 경로를 준 설정이 조용히 무시되지 않도록, 시작할 때
	// 인증서와 키를 읽어 보고 쓸 수 없으면 끝낸다(checkMetricsCertificate). kubebuilder 도 같은 이유로
	// certwatcher 를 직접 만들지 않고 metrics 서버에 맡긴다(go/v4 d14f89440).
	if err := checkMetricsCertificate(secureMetrics, metricsCertPath, metricsCertName, metricsCertKey); err != nil {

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

	shutdownTimeout := GracefulShutdownTimeout

	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), ctrl.Options{
		Scheme:                 scheme,
		Metrics:                metricsServerOptions,
		HealthProbeBindAddress: probeAddr,
		LeaderElection:         enableLeaderElection,
		LeaderElectionID:       "08f842b9.octovault.it",
		Cache:                  secretCacheOptions(),
		Client:                 clientOptions(),
		// 종료할 때 lease 를 놓아 다음 리더가 LeaseDuration(15s)을 기다리지 않고 바로 이어받는다. manager 가 멈추면
		// main 이 곧바로 끝나므로(멈춘 뒤 하는 일이 없다) 안전하다.
		LeaderElectionReleaseOnCancel: true,
		// 진행 중인 reconcile 이 끝나기를 기다리는 시간. Pod 의 terminationGracePeriodSeconds(30s) 보다 짧아야
		// SIGKILL 전에 lease 를 놓는다.
		GracefulShutdownTimeout: &shutdownTimeout,
	})
	if err != nil {

		setupLog.Error(err, "unable to start manager")
		os.Exit(1)
	}

	gitBase, gitRef := cfg.Git.APIURL, cfg.Git.Ref

	// GIT_CRED_TTL 은 자격증명 검증 결과를 신뢰하는 기간이다. OctoRepository 컨트롤러의 재검증 주기와 같은 값을
	// 쓰므로, 이 주기당 GitHub 프로브는 최대 1회만 발생한다.
	credTTL := cfg.Git.CredTTL

	// GitHub 의 rate limit 은 토큰 단위이고 OctoVault 는 OctoRepository 의 토큰을 그대로 쓴다.
	// 검증기와 fetcher 가 기억을 공유해야 한쪽이 받은 제한을 다른 쪽도 리셋 전까지 지킨다.
	// 토큰별 사용량 게이지는 게이트가 수집할 때 만든다(교체된 토큰의 값이 남지 않게).
	tokenGate := github.NewTokenGate(nil)
	ctrlmetrics.Registry.MustRegister(tokenGate)

	orgChecker := github.NewAccessChecker(github.AccessOptions{
		BaseURL:   gitBase,
		TTL:       credTTL,
		TokenGate: tokenGate,
	})

	if err := (&controller.OctoRepositoryReconciler{
		Client:   mgr.GetClient(),
		Recorder: mgr.GetEventRecorder("octorepository-controller"),
		Workers:  ovMaxWorkers,
		Checker:  orgChecker,

		RecheckInterval: credTTL,

		SecretCache: mgr.GetCache(),
	}).SetupWithManager(mgr); err != nil {

		setupLog.Error(err, "unable to create controller", "controller", "OctoRepository")
		os.Exit(1)
	}

	// GIT_REVISION_FROM_COMMIT=true 로 두면 revision 을 커밋 SHA 로 기록하되
	// 폴링마다 /commits 요청이 1개 추가된다. 기본은 contents 응답의 blob SHA 를 쓴다.
	revisionFromCommit := cfg.Git.RevisionFromCommit

	gitFetcher := github.NewFetcher(github.Options{
		BaseURL:            gitBase,
		Ref:                gitRef,
		RevisionFromCommit: revisionFromCommit,
		TokenGate:          tokenGate,
	})

	setupLog.Info("github fetcher configured",
		"revisionFromCommit", revisionFromCommit,
		"credentialCheckTTL", credTTL)

	region := cfg.AWS.Region
	// 서로 다른 AWS 참조(Parameter Store 는 복호화 여부별로 따로) 수가 AWS_CACHE_MAX_ENTRIES 보다 많으면 캐시가
	// 계속 밀려나 적중률이 떨어진다. octovault_external_cache_evictions_total 이 늘면 올린다.
	awsCacheMax := cfg.AWS.CacheMaxEntries

	// provider 변수는 인터페이스 타입으로 두고 성공했을 때만 넣는다. 실패한 *Provider(nil 포인터)를
	// 인터페이스에 넣으면 nil 이 아닌 인터페이스가 되어, 컨트롤러의 "설정되지 않음" 확인을 지나쳐
	// nil 포인터로 호출하다 panic 난다.
	//
	// AWS 설정(자격 증명 체인, 리전)은 한 번만 읽어 두 provider 가 함께 쓴다. provider 마다 읽으면 공유 설정 파일과
	// 자격 증명 체인을 두 번 해석하고, 그사이 바뀐 환경을 서로 다르게 볼 수 있다.
	var awsSMProv controller.AwsSecretsProvider
	var awsPSProv controller.AwsParamProvider
	if awsCfg, err := loadAWSConfig(context.Background(), region); err != nil {

		setupLog.Error(err, "AWS config could not be loaded; "+
			"AwsSecretManager and AwsParameterStore types will be unavailable")
	} else {

		awsSMProv = awssm.New(awsCfg, ttlcache.Config{TTL: cfg.AWS.SMTTL, MaxEntries: awsCacheMax})
		awsPSProv = awsps.New(awsCfg, ttlcache.Config{TTL: cfg.AWS.PSTTL, MaxEntries: awsCacheMax})
	}

	// NCP Secret Manager 는 NCP_SM_ENABLED=true 일 때만 켠다. 꺼져 있으면 NCP 로 가는 요청이 전혀 없다.
	ncpSMProv, ncpSource, err := newNcpSecretManager(cfg.NCP, os.Getenv)
	// NCP 는 NCP_SM_ENABLED=true 로 직접 켜는 기능이다. 켰는데 설정(자격 증명 없음 등)이
	// 틀렸으면 시작하지 않는다. 계속 돌면 로그 한 줄만 남고 모든 NcpSecretManager 항목이 NcpNotConfigured 로
	// 실패해, 원인을 찾기 어렵다. (AWS 는 켜고 끄는 설정이 없어 실패해도 계속 돈다.)
	switch {
	case err != nil:
		setupLog.Error(err, "NCP_SM_ENABLED is true but the NCP Secret Manager configuration is invalid")
		os.Exit(1)
	case ncpSMProv != nil:
		setupLog.Info("NCP Secret Manager configured", "credentials", ncpSource)
	}

	targetMetadata, err := newTargetMetadataCache(mgr)
	if err != nil {

		setupLog.Error(err, "unable to create target Secret cache")
		os.Exit(1)
	}

	if err := (&controller.OctoVaultReconciler{
		Client:    mgr.GetClient(),
		APIReader: mgr.GetAPIReader(),
		Recorder:  mgr.GetEventRecorder("octovault"),
		Git:       gitFetcher,
		Workers:   ovMaxWorkers,
		AwsSM:     awsSMProv,
		AwsPS:     awsPSProv,
		NcpSM:     ncpSMProv,

		DefaultRef: gitRef,

		RequireAllowedNamespaces:       requireNamespaces,
		RequireExternalSecretAllowlist: requireSecretAllowlist,

		SecretCache: mgr.GetCache(),

		TargetMetadata: targetMetadata,
	}).SetupWithManager(mgr); err != nil {

		setupLog.Error(err, "unable to create controller", "controller", "OctoVault")
		os.Exit(1)
	}
	// +kubebuilder:scaffold:builder

	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {

		setupLog.Error(err, "unable to set up health check")
		os.Exit(1)
	}
	// 준비됨은 informer 캐시(기본 캐시와 대상 메타데이터 캐시)가 처음 동기화된 뒤다. Ping 만 보면 시작하자마자
	// 준비됨이 되어, 롤링 업데이트가 아직 아무것도 보지 못한 새 Pod 로 넘어가고 옛 Pod 를 내린다. 리더가 아닌
	// 복제본도 캐시는 채우므로 같은 기준으로 준비된다.
	if err := mgr.AddReadyzCheck("readyz", cachesSynced(mgr.GetCache(), targetMetadata)); err != nil {

		setupLog.Error(err, "unable to set up ready check")
		os.Exit(1)
	}

	// 옛 CRD 로는 allowedNamespaces 가 조용히 무시되므로(제한 해제) 시작하지 않는다. CRD 를 읽지 못해
	// 확인할 수 없는 경우(권한 없음 등)도 같다. 그 상태로 시작하면 옛 CRD 인지 알 수 없어 제한이 풀린 채
	// 돌 수 있다. 일시적인 오류라면 재시작하면서 다시 확인한다.
	if err := verifyCRDs(context.Background(), mgr.GetAPIReader()); err != nil {

		setupLog.Error(err, "refusing to start: the installed CRDs could not be confirmed to be current")
		os.Exit(1)
	}

	if err := mgr.Add(manager.RunnableFunc(watchCRDs(mgr.GetAPIReader(), crdRecheckInterval))); err != nil {

		setupLog.Error(err, "unable to set up the CRD re-check")
		os.Exit(1)
	}

	setupLog.Info("starting manager", "version", version, "go", goruntime.Version())
	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {

		setupLog.Error(err, "problem running manager")
		os.Exit(1)
	}
}

// secretCacheOptions Secret informer 가 자격증명 라벨이 붙은 Secret 만 담도록 제한한다.
//
// 제한이 없으면 OctoRepository 의 Secret watch 때문에 클러스터의 모든 Secret 이
// 컨트롤러 메모리에 올라간다. watch 가 실제로 반응하는 것은 라벨이 붙은 Secret 뿐이다.
func secretCacheOptions() cache.Options {
	return cache.Options{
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

// workers 컨트롤러마다의 reconcile 동시 실행 수. 명령줄에 준 값이 환경 변수보다, 환경 변수가 기본값보다 앞선다
// (--max-workers > MAX_WORKERS > --max-workers 의 기본값 1). 차트는 MAX_WORKERS 를 항상 렌더링하므로, 환경 변수가
// 앞서면 extraArgs 의 --max-workers 는 MAX_WORKERS 를 ""로 비워야만 쓰인다. 명시한 값이 이기게 해서 어느 쪽이
// 쓰이는지 하나의 규칙으로 정한다.
func workers(env, flagVal int, flagGiven bool) (int, error) {
	if !flagGiven && env > 0 {

		return env, nil
	}

	if flagVal < 1 {

		return 0, fmt.Errorf("--max-workers=%d is not a positive integer", flagVal)
	}

	return flagVal, nil
}

// isFlagSet name 플래그가 명령줄에 주어졌는지. 기본값과 같은 값을 명시한 경우도 주어진 것이다.
func isFlagSet(fs *flag.FlagSet, name string) bool {

	set := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {

			set = true
		}
	})

	return set
}
