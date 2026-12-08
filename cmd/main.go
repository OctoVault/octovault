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
	"flag"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strconv"
	"strings"
	"time"

	awsps "github.com/octovault/octovault/internal/aws/parameter_store"
	awssm "github.com/octovault/octovault/internal/aws/secret_manager"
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
	"sigs.k8s.io/controller-runtime/pkg/certwatcher"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/metrics/filters"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/webhook"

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
	var webhookCertPath, webhookCertName, webhookCertKey string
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
	flag.StringVar(&webhookCertPath, "webhook-cert-path", "", "The directory that contains the webhook certificate.")
	flag.StringVar(&webhookCertName, "webhook-cert-name", "tls.crt", "The name of the webhook certificate file.")
	flag.StringVar(&webhookCertKey, "webhook-cert-key", "tls.key", "The name of the webhook key file.")
	flag.StringVar(&metricsCertPath, "metrics-cert-path", "",
		"The directory that contains the metrics server certificate.")
	flag.StringVar(&metricsCertName, "metrics-cert-name", "tls.crt", "The name of the metrics server certificate file.")
	flag.StringVar(&metricsCertKey, "metrics-cert-key", "tls.key", "The name of the metrics server key file.")
	flag.BoolVar(&enableHTTP2, "enable-http2", false,
		"If set, HTTP/2 will be enabled for the metrics and webhook servers")
	flag.IntVar(&maxWorkers, "max-workers", 1,
		"Number of workers for each controller.")
	flag.BoolVar(&requireAllowedNamespaces, "require-allowed-namespaces", false,
		"If set, an OctoRepository with an empty spec.allowedNamespaces may not be used from any namespace "+
			"(list \"*\" to allow every namespace). Also enabled by REQUIRE_ALLOWED_NAMESPACES=true.")
	flag.BoolVar(&requireExternalSecretAllowlist, "require-external-secret-allowlist", false,
		"If set, an external secret is fetched only if the OctoRepository's spec.externalSecrets has an entry for its "+
			"provider whose pattern matches the name and whose namespaces include the OctoVault's namespace "+
			"(pattern \"**\" allows every name, namespace \"*\" every namespace). Also enabled by "+
			"REQUIRE_EXTERNAL_SECRET_ALLOWLIST=true.")

	opts := zap.Options{
		Development: true,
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

	ovMaxWorkers := resolveWorkers(maxWorkers, "MAX_WORKERS", 1)

	requireNamespaces, err := securityToggle(requireAllowedNamespaces, os.Getenv, "REQUIRE_ALLOWED_NAMESPACES")
	if err != nil {

		setupLog.Error(err, "invalid security setting")
		os.Exit(1)
	}
	requireSecretAllowlist, err := securityToggle(requireExternalSecretAllowlist, os.Getenv,
		"REQUIRE_EXTERNAL_SECRET_ALLOWLIST")
	if err != nil {

		setupLog.Error(err, "invalid security setting")
		os.Exit(1)
	}
	setupLog.Info("OctoRepository access policy",
		"requireAllowedNamespaces", requireNamespaces, "requireExternalSecretAllowlist", requireSecretAllowlist)

	// Create watchers for metrics and webhooks certificates
	var metricsCertWatcher, webhookCertWatcher *certwatcher.CertWatcher

	// Initial webhook TLS options
	webhookTLSOpts := tlsOpts

	if len(webhookCertPath) > 0 {

		setupLog.Info("Initializing webhook certificate watcher using provided certificates",
			"webhook-cert-path", webhookCertPath, "webhook-cert-name", webhookCertName, "webhook-cert-key", webhookCertKey)

		var err error
		webhookCertWatcher, err = certwatcher.New(
			filepath.Join(webhookCertPath, webhookCertName),
			filepath.Join(webhookCertPath, webhookCertKey),
		)
		if err != nil {

			setupLog.Error(err, "Failed to initialize webhook certificate watcher")
			os.Exit(1)
		}

		webhookTLSOpts = append(webhookTLSOpts, func(config *tls.Config) {
			config.GetCertificate = webhookCertWatcher.GetCertificate
		})
	}

	webhookServer := webhook.NewServer(webhook.Options{
		TLSOpts: webhookTLSOpts,
	})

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

	// If the certificate is not specified, controller-runtime will automatically
	// generate self-signed certificates for the metrics server. While convenient for development and testing,
	// this setup is not recommended for production.
	//
	// TODO(user): If you enable certManager, uncomment the following lines:
	// - [METRICS-WITH-CERTS] at config/default/kustomization.yaml to generate and use certificates
	// managed by cert-manager for the metrics server.
	// - [PROMETHEUS-WITH-CERTS] at config/prometheus/kustomization.yaml for TLS certification.
	if len(metricsCertPath) > 0 {

		setupLog.Info("Initializing metrics certificate watcher using provided certificates",
			"metrics-cert-path", metricsCertPath, "metrics-cert-name", metricsCertName, "metrics-cert-key", metricsCertKey)

		var err error
		metricsCertWatcher, err = certwatcher.New(
			filepath.Join(metricsCertPath, metricsCertName),
			filepath.Join(metricsCertPath, metricsCertKey),
		)
		if err != nil {

			setupLog.Error(err, "to initialize metrics certificate watcher", "error", err)
			os.Exit(1)
		}

		metricsServerOptions.TLSOpts = append(metricsServerOptions.TLSOpts, func(config *tls.Config) {
			config.GetCertificate = metricsCertWatcher.GetCertificate
		})
	}

	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), ctrl.Options{
		Scheme:                 scheme,
		Metrics:                metricsServerOptions,
		WebhookServer:          webhookServer,
		HealthProbeBindAddress: probeAddr,
		LeaderElection:         enableLeaderElection,
		LeaderElectionID:       "08f842b9.octovault.it",
		Cache:                  secretCacheOptions(),
		Client:                 secretClientOptions(),
		// LeaderElectionReleaseOnCancel defines if the leader should step down voluntarily
		// when the Manager ends. This requires the binary to immediately end when the
		// Manager is stopped, otherwise, this setting is unsafe. Setting this significantly
		// speeds up voluntary leader transitions as the new leader don't have to wait
		// LeaseDuration time first.
		//
		// In the default scaffold provided, the program ends immediately after
		// the manager stops, so would be fine to enable this option. However,
		// if you are doing or is intended to do any operation such as perform cleanups
		// after the manager stops then its usage might be unsafe.
		// LeaderElectionReleaseOnCancel: true,
	})
	if err != nil {

		setupLog.Error(err, "unable to start manager")
		os.Exit(1)
	}

	// OctoRepositoryController Field Indexer
	ctx := context.Background()
	if err := mgr.GetFieldIndexer().IndexField(
		ctx,
		&octovaultv1alpha1.OctoRepository{},
		"spec.credentialsRef.index",
		func(obj client.Object) []string {

			o := obj.(*octovaultv1alpha1.OctoRepository)
			ns := strings.TrimSpace(o.Spec.CredentialsRef.Namespace)
			name := strings.TrimSpace(o.Spec.CredentialsRef.Name)
			if ns == "" || name == "" {

				return nil
			}

			return []string{ns + "/" + name}
		},
	); err != nil {

		setupLog.Error(err, "unable to create field indexer for OctoRepository", "field", "spec.credentialsRef.index")
		os.Exit(1)
	}

	// OctoVault spec.octoRepositoryRef.name 인덱서 (OctoRepository → OctoVault 재매핑용)
	if err := mgr.GetFieldIndexer().IndexField(ctx, &octovaultv1alpha1.OctoVault{},
		"spec.octoRepositoryRef.name",
		func(obj client.Object) []string {

			ov := obj.(*octovaultv1alpha1.OctoVault)
			if ov.Spec.OctoRepositoryRef.Name == "" {
				return nil
			}

			return []string{ov.Spec.OctoRepositoryRef.Name}
		},
	); err != nil {

		setupLog.Error(err, "unable to set up field indexer", "field", "spec.octoRepositoryRef.name")
		os.Exit(1)
	}

	gitUA := "octovault-operator"

	gitBase := os.Getenv("GIT_API_URL") // 비우면 자동으로 https://api.github.com
	gitRef := os.Getenv("GIT_REF")      // 비우면 디폴트 브랜치

	// GIT_CRED_TTL 은 자격증명 검증 결과를 신뢰하는 기간이다.
	// OctoRepository 컨트롤러의 재검증 주기와 같은 값을 쓰므로, 이 주기당
	// GitHub 프로브는 최대 1회만 발생한다.
	credTTL := controller.ParseDurationOr(os.Getenv("GIT_CRED_TTL"), github.DefaultAccessTTL)

	// GitHub 의 rate limit 은 토큰 단위이고 OctoVault 는 OctoRepository 의 토큰을 그대로 쓴다.
	// 검증기와 fetcher 가 기억을 공유해야 한쪽이 받은 제한을 다른 쪽도 리셋 전까지 지킨다.
	tokenGate := github.NewTokenGate(nil)

	orgChecker := github.NewAccessChecker(github.AccessOptions{
		BaseURL:   gitBase,
		UserAgent: gitUA,
		TTL:       credTTL,
		TokenGate: tokenGate,
	})

	if err := (&controller.OctoRepositoryReconciler{
		Client:   mgr.GetClient(),
		Scheme:   mgr.GetScheme(),
		Recorder: mgr.GetEventRecorder("octorepository-controller"),
		Workers:  ovMaxWorkers,
		Checker:  orgChecker,

		SecretCache: mgr.GetCache(),
	}).SetupWithManager(mgr); err != nil {

		setupLog.Error(err, "unable to create controller", "controller", "OctoRepository")
		os.Exit(1)
	}

	// 스키마 검증기가 없으므로 스키마 조회는 기본 비활성이다.
	// 받아와도 쓰이지 않으므로 폴링마다 요청 1개를 낭비하고, 파일이 없는 레포에서는
	// 매 폴링마다 404 를 유발한다(404 도 rate limit 에 카운트된다).
	// 검증기를 붙인 뒤에는 GIT_SCHEMA_FILE 로 파일명을 지정해 다시 켤 수 있다.
	var validator controller.Validator // TODO: 스키마 검증기 주입 지점

	schemaFileName := strings.TrimSpace(os.Getenv("GIT_SCHEMA_FILE"))
	if schemaFileName != "" && validator == nil {

		// 쓰지 않을 스키마 때문에 요청을 보내거나, 그 조회가 실패했다고 동기화를 실패시키지 않는다.
		setupLog.Info("GIT_SCHEMA_FILE is ignored: no schema validator is configured", "file", schemaFileName)
		schemaFileName = ""
	}

	// GIT_REVISION_FROM_COMMIT=true 로 두면 revision 을 커밋 SHA 로 기록하되
	// 폴링마다 /commits 요청이 1개 추가된다. 기본은 contents 응답의 blob SHA 를 쓴다.
	revisionFromCommit := strings.EqualFold(strings.TrimSpace(os.Getenv("GIT_REVISION_FROM_COMMIT")), "true")

	gitFetcher := github.NewFetcher(github.Options{
		BaseURL:            gitBase,
		HTTPClient:         nil, // 기본 타임아웃 15s
		SchemaFileName:     schemaFileName,
		Ref:                gitRef,
		UserAgent:          gitUA,
		RevisionFromCommit: revisionFromCommit,
		TokenGate:          tokenGate,
	})

	setupLog.Info("github fetcher configured",
		"schemaFetch", schemaFileName != "",
		"revisionFromCommit", revisionFromCommit,
		"credentialCheckTTL", credTTL)

	region := os.Getenv("AWS_REGION")
	AwsSMTtl := controller.ParseDurationOr(os.Getenv("AWS_SM_TTL"), time.Minute)
	AwsPSTtl := controller.ParseDurationOr(os.Getenv("AWS_PS_TTL"), time.Minute)
	// 서로 다른 AWS 참조(Parameter Store 는 복호화 여부별로 따로) 수가 이보다 많으면 캐시가 계속
	// 밀려나 적중률이 떨어진다. octovault_external_cache_evictions_total 이 늘면 올린다.
	awsCacheMax := cacheMaxEntriesEnv(os.Getenv, "AWS_CACHE_MAX_ENTRIES")

	// provider 변수는 인터페이스 타입으로 두고 성공했을 때만 넣는다. 실패한 *Provider(nil 포인터)를
	// 인터페이스에 넣으면 nil 이 아닌 인터페이스가 되어, 컨트롤러의 "설정되지 않음" 확인을 지나쳐
	// nil 포인터로 호출하다 panic 난다.
	var awsSMProv controller.AwsSecretsProvider
	smOpts := awssm.CacheOptions{TTL: AwsSMTtl, MaxEntries: awsCacheMax}
	if p, err := awssm.New(context.Background(), region, smOpts); err != nil {

		setupLog.Error(err, "AWS Secrets Manager provider init failed; AwsSecretManager type will be unavailable")
	} else {

		awsSMProv = p
	}

	var awsPSProv controller.AwsParamProvider
	psOpts := awsps.CacheOptions{TTL: AwsPSTtl, MaxEntries: awsCacheMax}
	if p, err := awsps.New(context.Background(), region, psOpts); err != nil {

		setupLog.Error(err, "AWS Parameter Store provider init failed; AwsParameterStore type will be unavailable")
	} else {

		awsPSProv = p
	}

	// NCP Secret Manager 는 NCP_SM_ENABLED=true 일 때만 켠다. 꺼져 있으면 NCP 로 가는 요청이 전혀 없다.
	ncpSMProv, ncpSource, err := ncpSecretManagerFromEnv(os.Getenv)
	// NCP 는 NCP_SM_ENABLED=true 로 직접 켜는 기능이다. 켰는데 설정(자격 증명 없음, 잘못된 bool 값 등)이
	// 틀렸으면 시작하지 않는다. 계속 돌면 로그 한 줄만 남고 모든 NcpSecretManager 항목이 NcpNotConfigured 로
	// 실패해, 원인을 찾기 어렵다. (AWS 는 켜고 끄는 설정이 없어 실패해도 계속 돈다.)
	switch {
	case err != nil:
		setupLog.Error(err, "NCP_SM_ENABLED is true but the NCP Secret Manager configuration is invalid")
		os.Exit(1)
	case ncpSMProv != nil:
		setupLog.Info("NCP Secret Manager configured", "credentials", ncpSource)
	}

	targetSecrets, err := newTargetSecretCache(mgr)
	if err != nil {

		setupLog.Error(err, "unable to create target Secret cache")
		os.Exit(1)
	}

	if err := (&controller.OctoVaultReconciler{
		Client:   mgr.GetClient(),
		Scheme:   mgr.GetScheme(),
		Recorder: mgr.GetEventRecorder("octovault"),
		Git:      gitFetcher,
		Workers:  ovMaxWorkers,
		AwsSM:    awsSMProv,
		AwsPS:    awsPSProv,
		NcpSM:    ncpSMProv,

		Validator:  validator,
		DefaultRef: gitRef,

		RequireAllowedNamespaces:       requireNamespaces,
		RequireExternalSecretAllowlist: requireSecretAllowlist,

		SecretCache: mgr.GetCache(),

		TargetSecrets: targetSecrets,
	}).SetupWithManager(mgr); err != nil {

		setupLog.Error(err, "unable to create controller", "controller", "OctoVault")
		os.Exit(1)
	}
	// +kubebuilder:scaffold:builder

	if metricsCertWatcher != nil {

		setupLog.Info("Adding metrics certificate watcher to manager")
		if err := mgr.Add(metricsCertWatcher); err != nil {

			setupLog.Error(err, "unable to add metrics certificate watcher to manager")
			os.Exit(1)
		}
	}

	if webhookCertWatcher != nil {

		setupLog.Info("Adding webhook certificate watcher to manager")
		if err := mgr.Add(webhookCertWatcher); err != nil {

			setupLog.Error(err, "unable to add webhook certificate watcher to manager")
			os.Exit(1)
		}
	}

	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {

		setupLog.Error(err, "unable to set up health check")
		os.Exit(1)
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {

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

// secretClientOptions Secret 조회는 캐시를 거치지 않고 API 서버로 보낸다.
//
// 캐시가 라벨로 제한되므로, 라벨 없는 자격증명 Secret 이나 OctoVault 가 만든 대상 Secret 을
// 캐시에서 읽으면 NotFound 가 된다.
func secretClientOptions() client.Options {
	return client.Options{
		Cache: &client.CacheOptions{
			DisableFor: []client.Object{&corev1.Secret{}},
		},
	}
}

// newTargetSecretCache OctoVault 가 만든 Secret 의 메타데이터만 담는 캐시를 만들어 manager 에 붙인다.
//
// 기본 Secret 캐시는 자격증명 라벨로 제한돼 있어 대상 Secret 을 볼 수 없다. 라벨 셀렉터는
// OR 를 지원하지 않으므로 managed-by 라벨로 제한한 캐시를 따로 둔다. 메타데이터만 쓰므로
// Secret 데이터는 메모리에 올라가지 않는다.
func newTargetSecretCache(mgr ctrl.Manager) (cache.Cache, error) {

	c, err := cache.New(mgr.GetConfig(), cache.Options{
		Scheme:               mgr.GetScheme(),
		Mapper:               mgr.GetRESTMapper(),
		DefaultLabelSelector: labels.SelectorFromSet(labels.Set{controller.LabelManagedBy: "octovault"}),
	})
	if err != nil {

		return nil, err
	}

	if err := mgr.Add(c); err != nil {

		return nil, err
	}

	return c, nil
}

// maxExternalCacheEntries 외부 소스 캐시 크기(AWS_CACHE_MAX_ENTRIES, NCP_CACHE_MAX_ENTRIES)의 상한
// (provider 마다). 항목마다 조회한 시크릿/파라미터 값이 메모리에 남으므로, 실수로 큰 값을 넣어도
// 컨트롤러가 메모리를 다 쓰지 않게 막는다.
const maxExternalCacheEntries = 100_000

// cacheMaxEntriesEnv 외부 소스 캐시 크기. 양의 정수가 아니면 기본값, 상한을 넘으면 상한으로 쓰고 로그를 남긴다.
func cacheMaxEntriesEnv(getenv func(string) string, key string) int {

	n, ok := positiveIntEnv(getenv, key, ttlcache.DefaultMaxEntries)
	if !ok {

		setupLog.Info(key+" is not a positive integer; using the default",
			"value", getenv(key), "default", ttlcache.DefaultMaxEntries)
	}
	if n > maxExternalCacheEntries {

		setupLog.Info(key+" is too large; capping it", "value", n, "max", maxExternalCacheEntries)
		n = maxExternalCacheEntries
	}

	return n
}

// positiveIntEnv 환경 변수가 양의 정수면 그 값, 비어 있으면 def. 값이 있는데 양의 정수가 아니면
// def 와 false 를 돌려 호출자가 알릴 수 있게 한다(예: 차트가 큰 숫자를 2e+06 으로 렌더링한 경우).
func positiveIntEnv(getenv func(string) string, key string, def int) (int, bool) {

	v := strings.TrimSpace(getenv(key))
	if v == "" {

		return def, true
	}

	if n, err := strconv.Atoi(v); err == nil && n > 0 {

		return n, true
	}

	return def, false
}

// securityToggle 플래그나 환경 변수 중 하나라도 true 면 켜진다. 보안을 강화하는 설정이라, 한쪽에서 켠 것을
// 다른 쪽이 끄지 못하게 한다(fail-closed). 환경 변수가 bool 이 아니면 에러다(boolEnv): 오타로 조용히 꺼지면 안 된다.
func securityToggle(flagVal bool, getenv func(string) string, envKey string) (bool, error) {

	envVal, err := boolEnv(getenv, envKey)
	if err != nil {

		return false, err
	}

	return flagVal || envVal, nil
}

// resolveWorkers: env(>0) flag(>0) > def
func resolveWorkers(flagVal int, envKey string, def int) int {
	if v := strings.TrimSpace(os.Getenv(envKey)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {

			return n
		}
	}

	if flagVal > 0 {

		return flagVal
	}

	if def <= 0 {

		return 1
	}

	return def
}
