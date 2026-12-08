package controller

import (
	"context"
	"strings"
	"time"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

// DefaultPollInterval spec.pollInterval 이 비었을 때의 기본 폴링 주기.
//
// 이전 기본값 1m 은 OctoVault 하나당 시간당 180 요청을 소모해 PAT 한도(5000/h)를
// 28개면 고갈시켰다. ETag 조건부 요청과 함께 쓰면 실제 소모는 이보다 훨씬 낮다.
const DefaultPollInterval = 5 * time.Minute

// MinPollInterval spec.pollInterval 의 하한. 이보다 짧은 값은 이 값으로 올린다.
// 한 PAT 를 여러 OctoVault 가 나눠 쓰므로 짧은 주기 하나가 전체 한도를 잠식할 수 있다.
const MinPollInterval = 30 * time.Second

// warnUnparsablePollInterval CRD 패턴은 통과했지만 Go duration 범위를 넘는 값(예: 9999999999h)은
// 기본값으로 쓰되 조용히 넘기지 않는다. 같은 OctoVault 의 같은 값은 한 번만 로그로 남긴다.
// 값이 정상으로 돌아오면(그리고 삭제될 때) 기록을 지워, 기록이 계속 쌓이지 않게 한다.
func (r *OctoVaultReconciler) warnUnparsablePollInterval(ctx context.Context, ov *octovaultv1alpha1.OctoVault) {

	v := strings.TrimSpace(ov.Spec.PollInterval)
	_, err := time.ParseDuration(v)
	if err == nil {

		v = "" // 해석할 수 있는 값(빈 값 포함)은 알릴 것이 없다.
	}

	warn := false
	r.state(ov, func(s *objectState) { warn = warnOnce(&s.warnedPollInterval, v) })
	if !warn {

		return
	}

	logf.FromContext(ctx).Info("spec.pollInterval cannot be parsed; using the default",
		"pollInterval", v, "default", DefaultPollInterval, "error", err.Error())
	r.Recorder.Eventf(ov, nil, corev1.EventTypeWarning, "InvalidPollInterval", ActionSync,
		"spec.pollInterval %q cannot be used (%v); polling every %s instead", v, err, DefaultPollInterval)
}

// pollIntervalOf spec.pollInterval 을 해석한다. 비었거나, 0 이거나, 해석할 수 없으면 기본값을 쓴다.
// 0 보다 크고 하한보다 짧으면 하한을 쓴다.
//
// 0 을 기본값으로 보는 것은 예전 동작 그대로다. 하한으로 올리면 0m 을 쓰던 OctoVault 가 업그레이드 후
// 5m 대신 30s 마다 polling 해 호출이 10배가 된다.
func pollIntervalOf(ov *octovaultv1alpha1.OctoVault) time.Duration {

	v, err := time.ParseDuration(strings.TrimSpace(ov.Spec.PollInterval))
	if err != nil || v == 0 {

		return DefaultPollInterval
	}

	return max(v, MinPollInterval)
}

// ParseDurationOr 비었거나, 파싱에 실패하거나, 0 이하면 기본값을 쓴다.
func ParseDurationOr(s string, d time.Duration) time.Duration {

	s = strings.TrimSpace(s)
	if s == "" {

		return d
	}

	if v, err := time.ParseDuration(s); err == nil && v > 0 {

		return v
	}

	return d
}
