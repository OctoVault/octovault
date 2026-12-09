package main

import (
	"context"
	"sync"
	"testing"

	"github.com/go-logr/logr"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"

	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	ctrlconfig "sigs.k8s.io/controller-runtime/pkg/config"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/octovault/octovault/internal/config"
	"github.com/octovault/octovault/internal/github"
)

// runInputs run 에 넘길 envtest 설정, manager 설정, 환경 설정.
func runInputs(t *testing.T) (*rest.Config, ctrl.Options, config.Config) {

	t.Helper()
	restCfg := envtestConfig(t)
	cfg, err := config.Load(func(string) string { return "" })
	require.NoError(t, err)

	opts := managerOptions(metricsserver.Options{BindAddress: "0"}, "0", false)
	// 같은 프로세스의 다른 테스트도 같은 이름의 컨트롤러를 만든다.
	opts.Controller = ctrlconfig.Controller{SkipNameValidation: ptr.To(true)}

	return restCfg, opts, cfg
}

// cancelledContext 이미 끝난 ctx. 시작하는 중에 종료 신호를 받은 경우다.
func cancelledContext() context.Context {

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	return ctx
}

// 시작하는 중에 종료 신호를 받으면(ctx 가 끝나면) 시작 단계가 멈추고 run 이 그 이유로 끝난다. 이전에는 시작 단계
// (AWS 설정, CRD 확인)가 context.Background() 로 돌아 신호를 보지 못했고, 신호 처리기는 그 뒤에야 설치됐다.
func TestRun_StopsWhenCancelledDuringStartup(t *testing.T) {

	restCfg, opts, cfg := runInputs(t)

	logs := &errorLogs{}
	ctx := ctrl.LoggerInto(cancelledContext(), logr.New(logs))

	require.ErrorIs(t, run(ctx, restCfg, opts, cfg, prometheus.NewRegistry()), context.Canceled)
	// 종료 신호로 멈춘 것은 시작 단계의 실패가 아니다. "refusing to start: the installed CRDs could not be confirmed
	// to be current" 같은 실패 로그가 남으면 평범한 롤아웃이 CRD 나 RBAC 문제처럼 보인다.
	require.Empty(t, logs.messages(), "a stop during start-up must not be logged as a failed start-up step")
}

// errorLogs Error 로 남긴 로그의 메시지만 모으는 logr.LogSink.
type errorLogs struct {
	mu   sync.Mutex
	msgs []string
}

func (s *errorLogs) Init(logr.RuntimeInfo)          {}
func (s *errorLogs) Enabled(int) bool               { return true }
func (s *errorLogs) Info(int, string, ...any)       {}
func (s *errorLogs) WithValues(...any) logr.LogSink { return s }
func (s *errorLogs) WithName(string) logr.LogSink   { return s }
func (s *errorLogs) Error(_ error, msg string, _ ...any) {

	s.mu.Lock()
	defer s.mu.Unlock()
	s.msgs = append(s.msgs, msg)
}

func (s *errorLogs) messages() []string {

	s.mu.Lock()
	defer s.mu.Unlock()

	return append([]string(nil), s.msgs...)
}

// run 은 받은 Registerer 에만 메트릭을 등록한다. 프로세스 전역 registry(ctrlmetrics.Registry)에 등록하면 한
// 프로세스에서 run 을 두 번 부를 수 없다(두 번째는 "duplicate metrics collector registration attempted").
func TestRun_RegistersMetricsOnlyWithTheGivenRegisterer(t *testing.T) {

	restCfg, opts, cfg := runInputs(t)

	for range 2 {
		reg := prometheus.NewRegistry()
		require.ErrorIs(t, run(cancelledContext(), restCfg, opts, cfg, reg), context.Canceled)

		// 토큰 사용량 메트릭이 이미 reg 에 등록돼 있어 같은 Desc 를 가진 collector 는 들어가지 않는다.
		require.Error(t, reg.Register(github.NewTokenGate(nil)),
			"run must register the GitHub token metrics with the Registerer it is given")
	}
}
