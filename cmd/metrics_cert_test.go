package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	certutil "k8s.io/client-go/util/cert"
)

func writeCertPair(t *testing.T, dir, certName, keyName string) {
	t.Helper()

	cert, key, err := certutil.GenerateSelfSignedCertKey("octovault-metrics", nil, nil)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, certName), cert, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, keyName), key, 0o600))
}

// 경로를 줬는데 쓸 수 없는 인증서면, metrics 서버가 자체 서명 인증서로 조용히 대신하기 전에 시작을 멈춰야 한다.
func TestCheckMetricsCertificate(t *testing.T) {
	t.Run("valid pair", func(t *testing.T) {
		dir := t.TempDir()
		writeCertPair(t, dir, "tls.crt", "tls.key")

		require.NoError(t, checkMetricsCertificate(true, dir, "tls.crt", "tls.key"))
	})

	t.Run("no path given", func(t *testing.T) {
		require.NoError(t, checkMetricsCertificate(true, "", "tls.crt", "tls.key"))
		require.NoError(t, checkMetricsCertificate(false, "", "tls.crt", "tls.key"))
	})

	// HTTP 로 서비스하면 metrics 서버가 인증서를 읽지 않는다. 경로를 준 설정이 조용히 무시되지 않아야 한다.
	t.Run("path given while serving plain HTTP", func(t *testing.T) {
		dir := t.TempDir()
		writeCertPair(t, dir, "tls.crt", "tls.key")

		require.ErrorContains(t, checkMetricsCertificate(false, dir, "tls.crt", "tls.key"), "--metrics-secure=false")
	})

	t.Run("files missing", func(t *testing.T) {
		require.Error(t, checkMetricsCertificate(true, t.TempDir(), "tls.crt", "tls.key"))
	})

	t.Run("names differ from the secret keys", func(t *testing.T) {
		dir := t.TempDir()
		writeCertPair(t, dir, "cert.pem", "key.pem")

		require.Error(t, checkMetricsCertificate(true, dir, "tls.crt", "tls.key"))
	})

	t.Run("key does not match the certificate", func(t *testing.T) {
		dir := t.TempDir()
		writeCertPair(t, dir, "tls.crt", "tls.key")
		other := t.TempDir()
		writeCertPair(t, other, "tls.crt", "tls.key")
		key, err := os.ReadFile(filepath.Join(other, "tls.key"))
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "tls.key"), key, 0o600))

		require.Error(t, checkMetricsCertificate(true, dir, "tls.crt", "tls.key"))
	})
}
