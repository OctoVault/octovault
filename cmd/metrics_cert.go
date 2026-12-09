package main

import (
	"crypto/tls"
	"errors"
	"fmt"
	"path/filepath"
)

// checkMetricsCertificate --metrics-cert-path 로 준 인증서와 키를 쓸 수 있는지 본다. 경로를 주지 않았으면 할 일이 없다.
//
// controller-runtime 의 metrics 서버는 CertDir 에 CertName 과 KeyName 이 모두 있을 때만 그 파일을 쓰고, 하나라도
// 없으면 에러 없이 자체 서명 인증서로 대신한다. 그러면 Prometheus 는 CA 검증에 실패하는데 원인을 알려 주는 곳이
// 없다. 경로를 준 운영자는 그 인증서로 서비스되기를 기대하므로, 파일이 없거나 짝이 맞지 않으면 시작하지 않는다.
// HTTP 로 서비스하거나(--metrics-secure=false) metrics 서버를 끄면(--metrics-bind-address=0) 인증서를 읽지 않으므로,
// 경로를 함께 준 설정도 거절한다. 이때 파일을 읽어 보면 "인증서를 읽지 못했다"는 엉뚱한 이유로 실패하거나, 파일이
// 있으면 쓰이지 않는 설정이 조용히 통과한다.
func checkMetricsCertificate(bindAddress string, secure bool, dir, certName, keyName string) error {
	if dir == "" {

		return nil
	}

	if bindAddress == "0" {

		return errors.New("--metrics-cert-path is set but --metrics-bind-address=0 disables the metrics server, " +
			"so the certificate would never be used")
	}

	if !secure {

		return errors.New("--metrics-cert-path is set but --metrics-secure=false serves metrics over plain HTTP, " +
			"so the certificate would never be used")
	}

	certFile := filepath.Join(dir, certName)
	keyFile := filepath.Join(dir, keyName)
	if _, err := tls.LoadX509KeyPair(certFile, keyFile); err != nil {

		return fmt.Errorf("load metrics certificate %s and key %s: %w", certFile, keyFile, err)
	}

	return nil
}
