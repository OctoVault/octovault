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
	"os/exec"
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/octovault/octovault/test/utils"
)

var (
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
// The default setup requires Kind and builds/loads the Manager Docker image locally. cert-manager is not
// installed: config/default serves metrics with the controller's self-signed certificate and has no webhook.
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

	By("building the manager(Operator) image")
	cmd := exec.Command("make", append([]string{"docker-build"}, imageArgs()...)...)
	_, err := utils.Run(cmd)
	ExpectWithOffset(1, err).NotTo(HaveOccurred(), "Failed to build the manager(Operator) image")

	// TODO(user): If you want to change the e2e test vendor from Kind, ensure the image is
	// built and available before running the tests. Also, remove the following block.
	By("loading the manager(Operator) image on Kind")
	err = utils.LoadImageToKindClusterWithName(projectImage)
	ExpectWithOffset(1, err).NotTo(HaveOccurred(), "Failed to load the manager(Operator) image into Kind")
})
