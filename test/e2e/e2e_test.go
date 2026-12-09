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
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/octovault/octovault/test/utils"
)

// namespace where the project is deployed in
const namespace = "octovault-system"

// serviceAccountName created for the project
const serviceAccountName = "octovault-controller-manager"

// metricsServiceName is the name of the metrics service of the project
const metricsServiceName = "octovault-controller-manager-metrics-service"

// metricsRoleBindingName is the name of the RBAC that will be created to allow get the metrics data
const metricsRoleBindingName = "octovault-metrics-binding"

// tenantNamespace OctoVault 를 만드는 namespace.
const tenantNamespace = "octovault-e2e-tenant"

// e2e 에서는 GitHub 에 접근할 수 없다. 자격증명 Secret 이 없는 OctoRepository 와 그것을 가리키는 OctoVault 로, 실제
// 클러스터에서 CRD 검증, 컨트롤러의 RBAC, status 쓰기, 파이널라이저, 삭제 순서를 확인한다.
const e2eObjects = `apiVersion: v1
kind: Namespace
metadata:
  name: ` + tenantNamespace + `
---
apiVersion: octovault.it/v1alpha1
kind: OctoRepository
metadata:
  name: e2e-repo
spec:
  organization: github.com/octovault
  credentialsRef:
    name: e2e-missing-credentials
    namespace: ` + tenantNamespace + `
---
apiVersion: octovault.it/v1alpha1
kind: OctoVault
metadata:
  name: e2e-deleted
  namespace: ` + tenantNamespace + `
spec:
  octoRepositoryRef:
    name: e2e-repo
  repository: octovault/octovault
  path: values.yaml
  targetName: e2e-deleted
---
apiVersion: octovault.it/v1alpha1
kind: OctoVault
metadata:
  name: e2e-left-for-undeploy
  namespace: ` + tenantNamespace + `
spec:
  octoRepositoryRef:
    name: e2e-repo
  repository: octovault/octovault
  path: values.yaml
  targetName: e2e-left-for-undeploy
`

var _ = Describe("Manager", Ordered, func() {
	var controllerPodName string

	// Before running the tests, set up the environment by creating the namespace,
	// enforce the restricted security policy to the namespace, installing CRDs,
	// and deploying the controller.
	BeforeAll(func() {
		By("creating manager namespace")
		cmd := exec.Command("kubectl", "create", "ns", namespace)
		_, err := utils.Run(cmd)
		Expect(err).NotTo(HaveOccurred(), "Failed to create namespace")

		By("labeling the namespace to enforce the restricted security policy")
		cmd = exec.Command("kubectl", "label", "--overwrite", "ns", namespace,
			"pod-security.kubernetes.io/enforce=restricted")
		_, err = utils.Run(cmd)
		Expect(err).NotTo(HaveOccurred(), "Failed to label namespace with restricted policy")

		By("installing CRDs")
		cmd = exec.Command("make", "install")
		_, err = utils.Run(cmd)
		Expect(err).NotTo(HaveOccurred(), "Failed to install CRDs")

		By("deploying the controller-manager")
		cmd = exec.Command("make", append([]string{"deploy"}, imageArgs()...)...)
		_, err = utils.Run(cmd)
		Expect(err).NotTo(HaveOccurred(), "Failed to deploy the controller-manager")
	})

	// After all tests have been executed, clean up by undeploying the controller, uninstalling CRDs,
	// and deleting the namespace.
	// 지우는 순서는 make undeploy 가 정한다(OctoVault 먼저, 컨트롤러가 돌 때). 이 스위트가 만든 것은 클러스터 범위
	// 객체(ClusterRoleBinding)까지 모두 지워, 같은 클러스터에서 다시 돌려도(make setup-test-e2e 는 있는 클러스터를
	// 재사용한다) "already exists" 로 실패하지 않는다.
	AfterAll(func() {
		By("cleaning up the curl pod for metrics")
		cmd := exec.Command("kubectl", "delete", "pod", "curl-metrics", "-n", namespace, "--ignore-not-found")
		_, _ = utils.Run(cmd)

		By("removing the metrics ClusterRoleBinding")
		cmd = exec.Command("kubectl", "delete", "clusterrolebinding", metricsRoleBindingName, "--ignore-not-found")
		_, _ = utils.Run(cmd)

		// 단계마다 결과를 모아 두고 끝에서 확인한다. 중간에 멈추면 namespace 가 남아, 클러스터를 재사용하는 다음 실행이
		// 진짜 원인 대신 "already exists" 로 실패한다.
		By("undeploying the controller-manager, which deletes the OctoVaults first")
		_, undeployErr := utils.Run(exec.Command("make", "undeploy", "ignore-not-found=true"))

		By("uninstalling CRDs")
		_, _ = utils.Run(exec.Command("make", "uninstall", "ignore-not-found=true"))

		By("removing the namespaces")
		_, nsErr := utils.Run(exec.Command("kubectl", "delete", "ns", namespace, tenantNamespace, "--ignore-not-found",
			"--wait", "--timeout=2m"))

		Expect(undeployErr).NotTo(HaveOccurred(),
			"make undeploy must finish: the OctoVaults' finalizer runs before the controller goes")
		Expect(nsErr).NotTo(HaveOccurred(), "no namespace may hang on an OctoVault in Terminating")
	})

	// After each test, check for failures and collect logs, events,
	// and pod descriptions for debugging.
	AfterEach(func() {
		specReport := CurrentSpecReport()
		if specReport.Failed() {
			By("Fetching controller manager pod logs")
			cmd := exec.Command("kubectl", "logs", controllerPodName, "-n", namespace)
			controllerLogs, err := utils.Run(cmd)
			if err == nil {
				_, _ = fmt.Fprintf(GinkgoWriter, "Controller logs:\n %s", controllerLogs)
			} else {
				_, _ = fmt.Fprintf(GinkgoWriter, "Failed to get Controller logs: %s", err)
			}

			By("Fetching Kubernetes events")
			cmd = exec.Command("kubectl", "get", "events", "-n", namespace, "--sort-by=.lastTimestamp")
			eventsOutput, err := utils.Run(cmd)
			if err == nil {
				_, _ = fmt.Fprintf(GinkgoWriter, "Kubernetes events:\n%s", eventsOutput)
			} else {
				_, _ = fmt.Fprintf(GinkgoWriter, "Failed to get Kubernetes events: %s", err)
			}

			By("Fetching curl-metrics logs")
			cmd = exec.Command("kubectl", "logs", "curl-metrics", "-n", namespace)
			metricsOutput, err := utils.Run(cmd)
			if err == nil {
				_, _ = fmt.Fprintf(GinkgoWriter, "Metrics logs:\n %s", metricsOutput)
			} else {
				_, _ = fmt.Fprintf(GinkgoWriter, "Failed to get curl-metrics logs: %s", err)
			}

			By("Fetching controller manager pod description")
			cmd = exec.Command("kubectl", "describe", "pod", controllerPodName, "-n", namespace)
			podDescription, err := utils.Run(cmd)
			if err == nil {
				fmt.Println("Pod description:\n", podDescription)
			} else {
				fmt.Println("Failed to describe controller pod")
			}
		}
	})

	SetDefaultEventuallyTimeout(2 * time.Minute)
	SetDefaultEventuallyPollingInterval(time.Second)

	Context("Manager", func() {
		It("should run successfully", func() {
			By("validating that the controller-manager pod is running as expected")
			verifyControllerUp := func(g Gomega) {
				// Get the name of the controller-manager pod
				cmd := exec.Command("kubectl", "get",
					"pods", "-l", "control-plane=controller-manager",
					"-o", "go-template={{ range .items }}"+
						"{{ if not .metadata.deletionTimestamp }}"+
						"{{ .metadata.name }}"+
						"{{ \"\\n\" }}{{ end }}{{ end }}",
					"-n", namespace,
				)

				podOutput, err := utils.Run(cmd)
				g.Expect(err).NotTo(HaveOccurred(), "Failed to retrieve controller-manager pod information")
				podNames := utils.GetNonEmptyLines(podOutput)
				g.Expect(podNames).To(HaveLen(1), "expected 1 controller pod running")
				controllerPodName = podNames[0]
				g.Expect(controllerPodName).To(ContainSubstring("controller-manager"))

				// Validate the pod's status
				cmd = exec.Command("kubectl", "get",
					"pods", controllerPodName, "-o", "jsonpath={.status.phase}",
					"-n", namespace,
				)
				output, err := utils.Run(cmd)
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(output).To(Equal("Running"), "Incorrect controller-manager pod status")
			}
			Eventually(verifyControllerUp).Should(Succeed())
		})

		It("should ensure the metrics endpoint is serving metrics", func() {
			By("creating a ClusterRoleBinding for the service account to allow access to metrics")
			cmd := exec.Command("kubectl", "create", "clusterrolebinding", metricsRoleBindingName,
				"--clusterrole=octovault-metrics-reader",
				fmt.Sprintf("--serviceaccount=%s:%s", namespace, serviceAccountName),
			)
			_, err := utils.Run(cmd)
			Expect(err).NotTo(HaveOccurred(), "Failed to create ClusterRoleBinding")

			By("validating that the metrics service is available")
			cmd = exec.Command("kubectl", "get", "service", metricsServiceName, "-n", namespace)
			_, err = utils.Run(cmd)
			Expect(err).NotTo(HaveOccurred(), "Metrics service should exist")

			By("getting the service account token")
			token, err := serviceAccountToken()
			Expect(err).NotTo(HaveOccurred())
			Expect(token).NotTo(BeEmpty())

			By("waiting for the metrics endpoint to be ready")
			verifyMetricsEndpointReady := func(g Gomega) {
				cmd := exec.Command("kubectl", "get", "endpoints", metricsServiceName, "-n", namespace)
				output, err := utils.Run(cmd)
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(output).To(ContainSubstring("8443"), "Metrics endpoint is not ready")
			}
			Eventually(verifyMetricsEndpointReady).Should(Succeed())

			By("verifying that the controller manager is serving the metrics server")
			verifyMetricsServerStarted := func(g Gomega) {
				cmd := exec.Command("kubectl", "logs", controllerPodName, "-n", namespace)
				output, err := utils.Run(cmd)
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(hasLogEntry(output, "controller-runtime.metrics", "Serving metrics server")).To(BeTrue(),
					"Metrics server not yet started")
			}
			Eventually(verifyMetricsServerStarted).Should(Succeed())

			By("creating the curl-metrics pod to access the metrics endpoint")
			cmd = exec.Command("kubectl", "run", "curl-metrics", "--restart=Never",
				"--namespace", namespace,
				"--image=curlimages/curl:latest",
				"--overrides",
				fmt.Sprintf(`{
					"spec": {
						"containers": [{
							"name": "curl",
							"image": "curlimages/curl:latest",
							"command": ["/bin/sh", "-c"],
							"args": ["curl -v -k -H 'Authorization: Bearer %s' https://%s.%s.svc.cluster.local:8443/metrics"],
							"securityContext": {
								"readOnlyRootFilesystem": true,
								"allowPrivilegeEscalation": false,
								"capabilities": {
									"drop": ["ALL"]
								},
								"runAsNonRoot": true,
								"runAsUser": 1000,
								"seccompProfile": {
									"type": "RuntimeDefault"
								}
							}
						}],
						"serviceAccountName": "%s"
					}
				}`, token, metricsServiceName, namespace, serviceAccountName))
			_, err = utils.Run(cmd)
			Expect(err).NotTo(HaveOccurred(), "Failed to create curl-metrics pod")

			By("waiting for the curl-metrics pod to complete.")
			verifyCurlUp := func(g Gomega) {
				cmd := exec.Command("kubectl", "get", "pods", "curl-metrics",
					"-o", "jsonpath={.status.phase}",
					"-n", namespace)
				output, err := utils.Run(cmd)
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(output).To(Equal("Succeeded"), "curl pod in wrong status")
			}
			Eventually(verifyCurlUp, 5*time.Minute).Should(Succeed())

			By("getting the metrics by checking curl-metrics logs")
			metricsOutput := getMetricsOutput()
			Expect(metricsOutput).To(ContainSubstring(
				"controller_runtime_reconcile_total",
			))
		})

		// +kubebuilder:scaffold:e2e-webhooks-checks

		It("should reconcile and finalize OctoVaults", func() {
			By("creating the tenant namespace and the objects")
			cmd := exec.Command("kubectl", "apply", "-f", "-")
			cmd.Stdin = strings.NewReader(e2eObjects)
			_, err := utils.Run(cmd)
			Expect(err).NotTo(HaveOccurred(), "the API server must accept the objects (CRD schema)")

			By("waiting for the OctoRepository to report the missing credentials")
			Eventually(func(g Gomega) {
				out, err := utils.Run(exec.Command("kubectl", "get", "octorepositories.octovault.it", "e2e-repo",
					"-o", `jsonpath={.status.conditions[?(@.type=="Ready")].reason}`))
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(out).To(Equal("CredentialsNotFound"))
			}).Should(Succeed())

			By("waiting for the controller to take the OctoVaults (finalizer and a Ready condition)")
			for _, name := range []string{"e2e-deleted", "e2e-left-for-undeploy"} {
				Eventually(func(g Gomega) {
					out, err := utils.Run(exec.Command("kubectl", "get", "octovaults.octovault.it", name,
						"-n", tenantNamespace, "-o",
						`jsonpath={.metadata.finalizers[*]}|{.status.conditions[?(@.type=="Ready")].status}`))
					g.Expect(err).NotTo(HaveOccurred())
					g.Expect(out).To(HavePrefix("octovault.it/finalizer|"))
					g.Expect(out).NotTo(HaveSuffix("|"), "no Ready condition yet")
				}).Should(Succeed(), name)
			}

			By("deleting an OctoVault: the running controller removes its finalizer")
			cmd = exec.Command("kubectl", "delete", "octovaults.octovault.it", "e2e-deleted", "-n", tenantNamespace,
				"--wait", "--timeout=1m")
			_, err = utils.Run(cmd)
			Expect(err).NotTo(HaveOccurred())
			// e2e-left-for-undeploy 는 남겨 둔다. AfterAll 의 make undeploy 가 컨트롤러보다 먼저 지워야 한다.
		})
	})
})

// serviceAccountToken returns a token for the specified service account in the given namespace.
// It uses the Kubernetes TokenRequest API to generate a token by directly sending a request
// and parsing the resulting token from the API response.
func serviceAccountToken() (string, error) {
	const tokenRequestRawString = `{
		"apiVersion": "authentication.k8s.io/v1",
		"kind": "TokenRequest"
	}`

	// 요청 본문 파일은 이 테스트의 임시 디렉터리에 둔다. 공용 /tmp 에 고정된 이름으로 쓰면 다른 사용자나 동시에 도는
	// 실행이 만든 파일(심볼릭 링크 포함)을 덮어쓰거나 읽게 된다.
	tokenRequestFile := filepath.Join(GinkgoT().TempDir(), "token-request.json")
	err := os.WriteFile(tokenRequestFile, []byte(tokenRequestRawString), os.FileMode(0o600))
	if err != nil {
		return "", err
	}

	var out string
	verifyTokenCreation := func(g Gomega) {
		// Execute kubectl command to create the token
		cmd := exec.Command("kubectl", "create", "--raw", fmt.Sprintf(
			"/api/v1/namespaces/%s/serviceaccounts/%s/token",
			namespace,
			serviceAccountName,
		), "-f", tokenRequestFile)

		output, err := cmd.CombinedOutput()
		g.Expect(err).NotTo(HaveOccurred())

		// Parse the JSON output to extract the token
		var token tokenRequest
		err = json.Unmarshal(output, &token)
		g.Expect(err).NotTo(HaveOccurred())

		out = token.Status.Token
	}
	Eventually(verifyTokenCreation).Should(Succeed())

	return out, err
}

// getMetricsOutput retrieves and returns the logs from the curl pod used to access the metrics endpoint.
func getMetricsOutput() string {
	By("getting the curl-metrics logs")
	cmd := exec.Command("kubectl", "logs", "curl-metrics", "-n", namespace)
	metricsOutput, err := utils.Run(cmd)
	Expect(err).NotTo(HaveOccurred(), "Failed to retrieve logs from curl pod")
	Expect(metricsOutput).To(ContainSubstring("< HTTP/1.1 200 OK"))
	return metricsOutput
}

// tokenRequest is a simplified representation of the Kubernetes TokenRequest API response,
// containing only the token field that we need to extract.
type tokenRequest struct {
	Status struct {
		Token string `json:"token"`
	} `json:"status"`
}

// hasLogEntry 컨트롤러 로그(zap JSON, 한 줄에 하나)에 logger 와 msg 가 일치하는 항목이 있는지 본다. 로그 형식
// 문자열을 그대로 찾으면 인코더(json/console)나 필드 순서가 바뀔 때 테스트가 이유 없이 깨진다.
func hasLogEntry(logs, logger, msg string) bool {
	for _, line := range strings.Split(logs, "\n") {
		var e struct {
			Logger string `json:"logger"`
			Msg    string `json:"msg"`
		}
		if json.Unmarshal([]byte(line), &e) == nil && e.Logger == logger && e.Msg == msg {
			return true
		}
	}

	return false
}
