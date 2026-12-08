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

package e2e

import (
	"fmt"
	"os"
	"os/exec"
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/octovault/octovault/test/utils"
)

var (
	// Optional Environment Variables:
	// - CERT_MANAGER_INSTALL_SKIP=true: Skips CertManager installation during test setup.
	// These variables are useful if CertManager is already installed, avoiding
	// re-installation and conflicts.
	skipCertManagerInstall = os.Getenv("CERT_MANAGER_INSTALL_SKIP") == "true"
	// isCertManagerAlreadyInstalled will be set true when CertManager CRDs be found on the cluster
	isCertManagerAlreadyInstalled = false
	// onKind: kubectl 이 이 테스트의 kind 클러스터를 가리키는 것을 확인했다.
	onKind = false
	// installedCertManager: 이 스위트가 cert-manager 를 설치했다. AfterSuite 는 이때만 지운다.
	installedCertManager = false

	// projectImageRepo, projectImageTag 빌드해서 Kind 에 올릴 이미지. Makefile 은 IMG(저장소)와 TAG 를 따로 받아
	// ${IMG}:${TAG} 로 합친다. IMG 에 태그까지 넣으면 example.com/octovault:v0.0.1:latest 처럼 잘못된 이름이 된다.
	projectImageRepo = "example.com/octovault"
	projectImageTag  = "v0.0.1"
	projectImage     = projectImageRepo + ":" + projectImageTag
)

// imageArgs make 에 넘길 IMG, TAG.
func imageArgs() []string {
	return []string{"IMG=" + projectImageRepo, "TAG=" + projectImageTag}
}

// TestE2E runs the end-to-end (e2e) test suite for the project. These tests execute in an isolated,
// temporary environment to validate project changes with the purpose of being used in CI jobs.
// The default setup requires Kind, builds/loads the Manager Docker image locally, and installs
// CertManager.
func TestE2E(t *testing.T) {
	RegisterFailHandler(Fail)
	_, _ = fmt.Fprintf(GinkgoWriter, "Starting octovault integration test suite\n")
	RunSpecs(t, "e2e suite")
}

var _ = BeforeSuite(func() {
	// 클러스터에 무언가 하기 전에 대상이 이 테스트의 kind 클러스터인지 확인한다. kubectl 은 KUBECONFIG 의 현재
	// 컨텍스트를 쓰므로, make test-e2e 밖에서 돌리면 사용자의 (운영) 클러스터에 설치하고 지울 수 있다.
	By("checking that kubectl targets the e2e kind cluster")
	ExpectWithOffset(1, utils.RequireKindContext()).To(Succeed())
	onKind = true

	By("building the manager(Operator) image")
	cmd := exec.Command("make", append([]string{"docker-build"}, imageArgs()...)...)
	_, err := utils.Run(cmd)
	ExpectWithOffset(1, err).NotTo(HaveOccurred(), "Failed to build the manager(Operator) image")

	// TODO(user): If you want to change the e2e test vendor from Kind, ensure the image is
	// built and available before running the tests. Also, remove the following block.
	By("loading the manager(Operator) image on Kind")
	err = utils.LoadImageToKindClusterWithName(projectImage)
	ExpectWithOffset(1, err).NotTo(HaveOccurred(), "Failed to load the manager(Operator) image into Kind")

	// The tests-e2e are intended to run on a temporary cluster that is created and destroyed for testing.
	// To prevent errors when tests run in environments with CertManager already installed,
	// we check for its presence before execution.
	// Setup CertManager before the suite if not skipped and if not already installed
	if !skipCertManagerInstall {
		By("checking if cert manager is installed already")
		isCertManagerAlreadyInstalled = utils.IsCertManagerCRDsInstalled()
		if !isCertManagerAlreadyInstalled {
			_, _ = fmt.Fprintf(GinkgoWriter, "Installing CertManager...\n")
			Expect(utils.InstallCertManager()).To(Succeed(), "Failed to install CertManager")
			installedCertManager = true
		} else {
			_, _ = fmt.Fprintf(GinkgoWriter, "WARNING: CertManager is already installed. Skipping installation...\n")
		}
	}
})

var _ = AfterSuite(func() {
	// Teardown CertManager after the suite if not skipped and if it was not already installed
	// 이 스위트가 설치한 것만 지운다. 설치 전에 실패했거나 다른 클러스터를 가리키면 아무것도 지우지 않는다.
	if onKind && installedCertManager {
		_, _ = fmt.Fprintf(GinkgoWriter, "Uninstalling CertManager...\n")
		utils.UninstallCertManager()
	}
})
