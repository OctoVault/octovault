package main

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
)

// CRD 가 OctoVault 의 형식 규칙을 admission 에서 지키는지 본다. 받아 두면 동기화될 수 없는 값(대상 이름으로 쓸 수
// 없는 targetName, Go duration 으로 읽을 수 없는 pollInterval)은 만들 때 거부한다.
func TestOctoVaultCRDValidation(t *testing.T) {

	env := &envtest.Environment{
		BinaryAssetsDirectory: firstEnvtestBinaryDir(),
		CRDDirectoryPaths:     []string{filepath.Join("..", "config", "crd", "bases")},
		ErrorIfCRDPathMissing: true,
	}
	cfg, err := env.Start()
	if err != nil {

		skipOrFailEnvtest(t, err)
	}
	t.Cleanup(func() { _ = env.Stop() })

	c, err := client.New(cfg, client.Options{Scheme: scheme})
	require.NoError(t, err)

	for i, tc := range []struct {
		value string
		ok    bool
	}{
		{"90s", true}, {"5m", true}, {"1h30m", true},
		{"0s", true}, // 0 은 기본 주기(5m)다.
		{"2562047h", true},
		{"500ms", false}, {"5", false}, {"1d", false},
		{"9999999999h", false}, // 패턴은 맞지만 Go duration 범위를 넘는다.
	} {
		err := c.Create(context.Background(), &octovaultv1alpha1.OctoVault{
			ObjectMeta: metav1.ObjectMeta{Name: "ov-" + string(rune('a'+i)), Namespace: "default"},
			Spec: octovaultv1alpha1.OctoVaultSpec{
				OctoRepositoryRef: octovaultv1alpha1.LocalObjectRef{Name: "org"},
				Repository:        "repo",
				Path:              "values.yaml",
				TargetName:        "out",
				PollInterval:      tc.value,
			},
		})
		assert.Equal(t, tc.ok, err == nil, "pollInterval %q: err=%v", tc.value, err)
	}

	// targetName 은 ConfigMap/Secret 이름(DNS-1123 subdomain)이어야 한다.
	for i, tc := range []struct {
		value string
		ok    bool
	}{
		{"out", true}, {"app.config-1", true}, {strings.Repeat("a", 253), true},
		{"Out", false}, {"a_b", false}, {"-a", false}, {"a.", false}, {strings.Repeat("a", 254), false},
	} {
		err := c.Create(context.Background(), &octovaultv1alpha1.OctoVault{
			ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("target-%d", i), Namespace: "default"},
			Spec: octovaultv1alpha1.OctoVaultSpec{
				OctoRepositoryRef: octovaultv1alpha1.LocalObjectRef{Name: "org"},
				Repository:        "repo",
				Path:              "values.yaml",
				TargetName:        tc.value,
			},
		})
		assert.Equal(t, tc.ok, err == nil, "targetName %q: err=%v", tc.value, err)
	}

	// status.conditions 는 type 을 키로 하는 맵이다. 같은 type 이 두 번 있으면 API 서버가 거부한다.
	ov := &octovaultv1alpha1.OctoVault{
		ObjectMeta: metav1.ObjectMeta{Name: "conditions", Namespace: "default"},
		Spec: octovaultv1alpha1.OctoVaultSpec{
			OctoRepositoryRef: octovaultv1alpha1.LocalObjectRef{Name: "org"},
			Repository:        "repo",
			Path:              "values.yaml",
			TargetName:        "out",
		},
	}
	require.NoError(t, c.Create(context.Background(), ov))
	ready := metav1.Condition{
		Type: "Ready", Status: metav1.ConditionTrue, Reason: "Synced", LastTransitionTime: metav1.Now(),
	}
	ov.Status.Conditions = []metav1.Condition{ready, ready}
	assert.Error(t, c.Status().Update(context.Background(), ov), "duplicate condition types")
	ov.Status.Conditions = []metav1.Condition{ready}
	assert.NoError(t, c.Status().Update(context.Background(), ov))
}
