# Image URL to use all building/pushing image targets
# IMG 기본값 controller 는 kubebuilder 스캐폴드처럼 어느 레지스트리에도 올릴 수 없는 로컬 이름이다(docker push 는 Docker Hub 의
# library/controller 로 가서 거부된다). 릴리스 저장소를 기본으로 두면 make docker-push/docker-buildx 가 검사도 서명도 거치지 않은
# 이미지로 사용자가 받는 :latest 를 덮어쓴다. 릴리스 이미지는 release.yml 만 낸다(test/ci TestPushTargetsDoNotDefaultToTheReleaseImage).
# 사용자가 받는 기본 이미지(config/manager/kustomization.yaml, 차트)는 릴리스 저장소다(test/chart TestImageMatchesKustomizeAndRelease).
TAG ?= latest
IMG ?= controller

# Get the currently used golang install path (in GOPATH/bin, unless GOBIN is set)
ifeq (,$(shell go env GOBIN))
GOBIN=$(shell go env GOPATH)/bin
else
GOBIN=$(shell go env GOBIN)
endif

# CONTAINER_TOOL defines the container tool to be used for building images.
# Be aware that the target commands are only tested with Docker which is
# scaffolded by default. However, you might want to replace it to use other
# tools. (i.e. podman)
CONTAINER_TOOL ?= docker

# Setting SHELL to bash allows bash commands to be executed by recipes.
# Options are set to exit when a recipe line exits non-zero or a piped command fails.
SHELL = /usr/bin/env bash -o pipefail
.SHELLFLAGS = -ec

.PHONY: all
all: build

##@ General

# The help target prints out all targets with their descriptions organized
# beneath their categories. The categories are represented by '##@' and the
# target descriptions by '##'. The awk command is responsible for reading the
# entire set of makefiles included in this invocation, looking for lines of the
# file as xyz: ## something, and then pretty-format the target and help. Then,
# if there's a line with ##@ something, that gets pretty-printed as a category.
# More info on the usage of ANSI control characters for terminal formatting:
# https://en.wikipedia.org/wiki/ANSI_escape_code#SGR_parameters
# More info on the awk command:
# http://linuxcommand.org/lc3_adv_awk.php

.PHONY: help
help: ## Display this help.
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n"} /^[a-zA-Z_0-9-]+:.*?##/ { printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2 } /^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) } ' $(MAKEFILE_LIST)

##@ Development

.PHONY: manifests
manifests: controller-gen ## Generate WebhookConfiguration, ClusterRole and CustomResourceDefinition objects.
	$(CONTROLLER_GEN) rbac:roleName=manager-role crd webhook paths="./..." output:crd:artifacts:config=config/crd/bases

.PHONY: generate
generate: controller-gen ## Generate code containing DeepCopy, DeepCopyInto, and DeepCopyObject method implementations.
	$(CONTROLLER_GEN) object:headerFile="hack/boilerplate.go.txt" paths="./..."

.PHONY: fmt
fmt: ## Run go fmt against code.
	go fmt ./...

.PHONY: vet
vet: ## Run go vet against code.
	go vet ./...

.PHONY: verify-generated
verify-generated: manifests generate helm-sync-crds fmt ## Fail if generated files (CRDs, RBAC, deepcopy, chart crds/, gofmt) differ from the commit.
	@if ! git diff --exit-code --stat || [ -n "$$(git status --porcelain --untracked-files=all)" ]; then \
		git status --short; \
		echo "Generated files are out of date. Run 'make manifests generate helm-sync-crds fmt' and commit the result."; \
		exit 1; \
	fi

# -race: 컨트롤러는 여러 고루틴(워커, 캐시, 토큰 게이트)이 같은 값을 다룬다. 데이터 경쟁은 race detector 없이는
# 드물게 틀린 값으로만 드러나므로 CI 와 로컬의 make test 모두 켠다.
.PHONY: test
test: manifests generate fmt vet setup-envtest kustomize ## Run tests.
	KUBEBUILDER_ASSETS="$(shell $(ENVTEST) use $(ENVTEST_K8S_VERSION) --bin-dir $(LOCALBIN) -p path)" go test -race $$(go list ./... | grep -v /e2e) -coverprofile cover.out

# 테스트 파일(_test.go)이 존재하는 패키지만 선별
TEST_PKGS := $(shell go list -f '{{if or .TestGoFiles .XTestGoFiles}}{{.ImportPath}}{{end}}' ./... | grep -v -E '/e2e')

# 커버리지 집계 대상 패키지(원한다면 전부 포함; 불필요 패키지는 제외 가능)
COVER_PKGS := $(shell go list ./... | grep -v -E '/e2e' | tr '\n' ',' | sed 's/,$$//')

COVER_MODE ?= atomic
COVER_THRESH ?= 50

.PHONY: test-exist
test-exist: manifests generate fmt vet setup-envtest ## Run tests.
	KUBEBUILDER_ASSETS="$(shell $(ENVTEST) use $(ENVTEST_K8S_VERSION) --bin-dir $(LOCALBIN) -p path)" \
	go test $(TEST_PKGS) -count=1 -v \
		-covermode=$(COVER_MODE) -coverpkg=$(COVER_PKGS) -coverprofile=cover.out
	@echo ""
	@echo "== Coverage summary =="
	@go tool cover -func=cover.out | tail -n 1
	@go tool cover -func=cover.out | awk '/^total:/ { gsub(/%/,"",$$3); if ($$3+0 < $(COVER_THRESH)) { printf "Coverage %.1f%% is below threshold %d%%\n", $$3, $(COVER_THRESH); exit 1 } }'

# The e2e setup creates its own Kind cluster and builds/loads the Manager Docker image locally.
KIND_CLUSTER ?= octovault-test-e2e
# e2e 는 이 kubeconfig 만 쓴다. 사용자의 ~/.kube/config 와 현재 컨텍스트를 쓰면 테스트가 엉뚱한(운영) 클러스터에
# CRD 와 컨트롤러를 설치하거나 지울 수 있고, kind create cluster 가 사용자의 현재 컨텍스트를 바꾼다.
E2E_KUBECONFIG ?= $(LOCALBIN)/e2e-kubeconfig


.PHONY: setup-test-e2e
setup-test-e2e: kind ## Set up a Kind cluster for e2e tests if it does not exist
	@if $(KIND) get clusters | grep -qx '$(KIND_CLUSTER)'; then \
		echo "Kind cluster '$(KIND_CLUSTER)' already exists. Skipping creation."; \
	else \
		echo "Creating Kind cluster '$(KIND_CLUSTER)'..."; \
		$(KIND) create cluster --name $(KIND_CLUSTER) --kubeconfig $(E2E_KUBECONFIG); \
	fi
	@$(KIND) export kubeconfig --name $(KIND_CLUSTER) --kubeconfig $(E2E_KUBECONFIG)

.PHONY: test-e2e
test-e2e: setup-test-e2e manifests generate fmt vet ## Run the e2e tests. Expected an isolated environment using Kind.
	KUBECONFIG=$(E2E_KUBECONFIG) KIND=$(KIND) KIND_CLUSTER=$(KIND_CLUSTER) go test ./test/e2e/ -v -ginkgo.v -timeout 30m
	$(MAKE) cleanup-test-e2e

.PHONY: cleanup-test-e2e
cleanup-test-e2e: ## Tear down the Kind cluster used for e2e tests
	@$(KIND) delete cluster --name $(KIND_CLUSTER) --kubeconfig $(E2E_KUBECONFIG)

.PHONY: lint
lint: golangci-lint ## Run golangci-lint linter
	GOTOOLCHAIN=$(LINT_GOTOOLCHAIN) $(GOLANGCI_LINT) run

.PHONY: lint-fix
lint-fix: golangci-lint ## Run golangci-lint linter and perform fixes
	GOTOOLCHAIN=$(LINT_GOTOOLCHAIN) $(GOLANGCI_LINT) run --fix

.PHONY: vulncheck
vulncheck: ## Report known vulnerabilities reachable from the code (Go modules and standard library)
	go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...

# vulncheck 는 소스의 호출 경로로 판단한다. vulncheck-binary 는 빌드한 manager 바이너리(BINARY)에 실제로 링크된 심볼과
# 그 바이너리를 빌드한 Go(표준 라이브러리) 버전을 본다. 이미지를 만드는 워크플로가 이미지 안의 바이너리를 검사한다.
.PHONY: vulncheck-binary
vulncheck-binary: ## Report known vulnerabilities in a built manager binary (BINARY=path to the binary)
	$(if $(BINARY),,$(error set BINARY to the manager binary to scan))
	go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) -mode=binary "$(BINARY)"

.PHONY: lint-config
lint-config: golangci-lint ## Verify golangci-lint linter configuration
	$(GOLANGCI_LINT) config verify

##@ Build

.PHONY: build
build: manifests generate fmt vet ## Build manager binary.
	go build -o bin/manager ./cmd

.PHONY: run
run: manifests generate fmt vet ## Run a controller from your host.
	go run ./cmd

# If you wish to build the manager image targeting other platforms you can use the --platform flag.
# (i.e. docker build --platform linux/arm64). However, you must enable docker buildKit for it.
# More info: https://docs.docker.com/develop/develop-images/build_enhancements/
.PHONY: docker-build
docker-build: ## Build docker image with the manager.
	$(CONTAINER_TOOL) build --build-arg VERSION=${TAG} -t ${IMG}:${TAG} .

.PHONY: docker-push
docker-push: ## Push docker image with the manager.
	$(CONTAINER_TOOL) push ${IMG}:${TAG}

# PLATFORMS defines the target platforms for the manager image be built to provide support to multiple
# architectures. (i.e. make docker-buildx IMG=myregistry/mypoperator:0.0.1). To use this option you need to:
# - be able to use docker buildx. More info: https://docs.docker.com/build/buildx/
# - have enabled BuildKit. More info: https://docs.docker.com/develop/develop-images/build_enhancements/
# - be able to push the image to your registry (i.e. if you do not set a valid value via IMG=<myregistry/image:<tag>> then the export will fail)
# To adequately provide solutions that are compatible with multiple platforms, you should consider using this option.
# The Dockerfile already builds on ${BUILDPLATFORM} and cross-compiles.
# 빌드나 push 가 실패하면 make 도 실패한다. builder 는 trap 으로 성공하든 실패하든 지우고, buildx use 대신 --builder 로
# 골라 사용자의 현재 builder 를 바꾸지 않는다. 레시피 셸(SHELL, bash)은 INT, TERM, HUP 으로 끝날 때도 EXIT trap 을 돌린다.
# 그래도 trap 이 돌 수 없게 끝나면(SIGKILL, 러너나 머신 종료) builder 가 남으므로, 있으면 그 builder 를 쓰고 없을 때만 만든다.
# 기본값은 release.yml 이 내는 플랫폼과 같다(test/ci 가 확인한다). 릴리스가 내지 않는 플랫폼은 검증하지 않은 것이다.
PLATFORMS ?= linux/amd64,linux/arm64
.PHONY: docker-buildx
docker-buildx: ## Build and push docker image for the manager for cross-platform support
	$(CONTAINER_TOOL) buildx inspect octovault-builder > /dev/null 2>&1 || \
	$(CONTAINER_TOOL) buildx create --name octovault-builder
	trap '$(CONTAINER_TOOL) buildx rm octovault-builder' EXIT; \
	$(CONTAINER_TOOL) buildx build --builder octovault-builder --push --platform=$(PLATFORMS) \
		--build-arg VERSION=${TAG} --tag ${IMG}:${TAG} .

# user-set 변수 $(1) 을 사용자가 명령줄이나 환경으로 지정했는지. Makefile 의 기본값(?=)이면 비어 있다.
user-set = $(filter command line environment%,$(origin $(1)))

# deploy-image deploy 와 build-installer 가 쓸 이미지(kustomize edit set image 의 인자). IMG 나 TAG 를 지정했을 때만
# 바꾼다. IMG 의 기본값 controller 는 push 대상(docker-push, docker-buildx)이 쓰는 로컬 이름이라 어디서도 받을 수 없다.
# 지정하지 않았으면 kustomization 의 이미지(릴리스 저장소)를 그대로 둔다. TAG 만 지정하면 저장소는 두고 태그만 바꾼다.
deploy-image = $(if $(call user-set,IMG),controller=${IMG}:${TAG},$(if $(call user-set,TAG),controller=*:${TAG}))

# kustomize-default 는 config/ 를 임시 디렉터리 $(1) 에 복사해, 그 사본의 이미지를 deploy-image 로 바꾸고
# config/default 를 렌더링한다. 추적되는 config/manager/kustomization.yaml 은 고치지 않는다(고쳐 쓰면 배포할 때마다
# 커밋되지 않은 변경이 남고, 그대로 커밋되면 개인 이미지가 기본값이 된다).
define kustomize-default
cp -R config "$(1)/config" && \
$(if $(deploy-image),(cd "$(1)/config/manager" && $(KUSTOMIZE) edit set image '$(deploy-image)') &&) \
$(KUSTOMIZE) build "$(1)/config/default"
endef

## INSTALLER is where build-installer writes the consolidated YAML.
INSTALLER ?= dist/install.yaml

.PHONY: build-installer
build-installer: manifests generate kustomize ## Generate a consolidated YAML with CRDs and deployment.
	mkdir -p "$(dir $(INSTALLER))"
	tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	$(call kustomize-default,$$tmp) > "$(INSTALLER)"

##@ Deployment

ifndef ignore-not-found
  ignore-not-found = false
endif

.PHONY: install
install: manifests kustomize ## Install CRDs into the K8s cluster specified in ~/.kube/config.
	$(KUSTOMIZE) build config/crd | $(KUBECTL) apply -f -

# delete-octovaults 컨트롤러가 아직 돌 때 모든 OctoVault 를 지우고 끝날 때까지 기다린다. OctoVault 에는 대상을 놓아주는
# 파이널라이저가 있어, 컨트롤러나 CRD 를 먼저 지우면 OctoVault 가 Terminating 에 멈추고 CRD 삭제와 namespace 삭제도
# 함께 멈춘다. 대상(ConfigMap, Secret)은 지워지지 않고 남는다(README 의 Uninstalling). CRD 가 없으면 지울 것도 없다.
# CRD 를 읽지 못하면(권한, API 서버 오류) 없는 것으로 치지 않고 실패한다. 없는 것으로 치면 OctoVault 를 남긴 채
# 컨트롤러를 지운다. UNINSTALL_TIMEOUT 안에 끝나지 않으면(컨트롤러가 돌지 않는 경우 등) 실패하고, 컨트롤러와 CRD 는
# 지우지 않는다.
UNINSTALL_TIMEOUT ?= 5m
define delete-octovaults
crd="$$($(KUBECTL) get crd octovaults.octovault.it --ignore-not-found -o name)" || \
	{ echo "Cannot tell whether the OctoVault CRD exists; nothing was deleted." >&2; exit 1; }; \
if [ -n "$$crd" ]; then \
	$(KUBECTL) delete octovaults.octovault.it --all --all-namespaces --wait --timeout=$(UNINSTALL_TIMEOUT) || \
	{ echo "OctoVaults were not deleted within $(UNINSTALL_TIMEOUT). Their finalizer needs the controller: start it (make run or make deploy) and run this again." >&2; exit 1; }; \
fi
endef

.PHONY: uninstall
uninstall: manifests kustomize ## Uninstall CRDs from the K8s cluster specified in ~/.kube/config, after deleting every OctoVault while the controller (make run) still runs. Call with ignore-not-found=true to ignore resource not found errors during deletion.
	$(delete-octovaults)
	$(KUSTOMIZE) build config/crd | $(KUBECTL) delete --ignore-not-found=$(ignore-not-found) -f -

.PHONY: deploy
deploy: manifests kustomize ## Deploy controller to the K8s cluster specified in ~/.kube/config.
	tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	$(call kustomize-default,$$tmp) | $(KUBECTL) apply -f -

.PHONY: undeploy
undeploy: kustomize ## Undeploy controller from the K8s cluster specified in ~/.kube/config, after deleting every OctoVault while the controller still runs. Call with ignore-not-found=true to ignore resource not found errors during deletion.
	$(delete-octovaults)
	$(KUSTOMIZE) build config/default | $(KUBECTL) delete --ignore-not-found=$(ignore-not-found) -f -

.PHONY: helm-sync-crds
helm-sync-crds: manifests ## Copy generated CRDs into Helm chart.
	mkdir -p charts/octovault/crds
	cp -v config/crd/bases/octovault.it_octorepositories.yaml charts/octovault/crds/
	cp -v config/crd/bases/octovault.it_octovaults.yaml charts/octovault/crds/

.PHONY: helm-lint
helm-lint:
	helm lint charts/octovault

.PHONY: helm-template
helm-template:
	helm template octovault charts/octovault --namespace octovault-system | head -200

.PHONY: helm-package
helm-package: helm-sync-crds
	helm package charts/octovault -d dist

.PHONY: helm-install
helm-install: helm-sync-crds
	helm upgrade --install octovault charts/octovault \
	  --namespace octovault-system --create-namespace

.PHONY: helm-uninstall
helm-uninstall:
	helm uninstall octovault -n octovault-system || true

##@ Dependencies

## Location to install dependencies to
LOCALBIN ?= $(shell pwd)/bin
$(LOCALBIN):
	mkdir -p $(LOCALBIN)

## Tool Binaries
KUBECTL ?= kubectl
KIND ?= $(LOCALBIN)/kind
KUSTOMIZE ?= $(LOCALBIN)/kustomize
CONTROLLER_GEN ?= $(LOCALBIN)/controller-gen
ENVTEST ?= $(LOCALBIN)/setup-envtest
GOLANGCI_LINT = $(LOCALBIN)/golangci-lint

## Tool Versions
KUSTOMIZE_VERSION ?= v5.8.3
CONTROLLER_TOOLS_VERSION ?= v0.23.0
#ENVTEST_VERSION is the version of controller-runtime release branch to fetch the envtest setup script (i.e. release-0.20)
ENVTEST_VERSION ?= $(shell go list -m -f "{{ .Version }}" sigs.k8s.io/controller-runtime | awk -F'[v.]' '{printf "release-%d.%d", $$2, $$3}')
#ENVTEST_K8S_VERSION is the version of Kubernetes to use for setting up ENVTEST binaries (i.e. 1.31)
ENVTEST_K8S_VERSION ?= $(shell go list -m -f "{{ .Version }}" k8s.io/api | awk -F'[v.]' '{printf "1.%d", $$3}')
GOLANGCI_LINT_VERSION ?= v2.15.0
KIND_VERSION ?= v0.33.0

## GOLANGCI_LINT_SHA256_<os>_<arch> are the release checksums of golangci-lint $(GOLANGCI_LINT_VERSION)
## (golangci-lint-<version>-checksums.txt). Update them together with GOLANGCI_LINT_VERSION.
GOLANGCI_LINT_SHA256_darwin_amd64 ?= 767b899a28285e88ded2823d5dcc4bc5ef681173eb2d80f029a7b17ee4ece3b8
GOLANGCI_LINT_SHA256_darwin_arm64 ?= d1e409481a8ca846c4bc97e781eb5cb1bd5c23353a0b3977a1cbda1b1b6447d5
GOLANGCI_LINT_SHA256_linux_amd64 ?= 9b7fe6a6bf6334b98decf8d86b11415ea7889afdabdd1959fdce23af2a9ebcea
GOLANGCI_LINT_SHA256_linux_arm64 ?= b4d8f17068b35ee6060cc2f69a16fb48740d706fbba81661c318649c114a6998
GOVULNCHECK_VERSION ?= v1.10.0

## GO_MOD_VERSION is the Go language version this module targets (e.g. 1.24.0).
GO_MOD_VERSION ?= $(shell awk '/^go /{print $$2; exit}' go.mod)

## GO_TOOLCHAIN is the toolchain go.mod pins (its toolchain line), the one CI and the image build with.
GO_TOOLCHAIN ?= $(shell awk '/^toolchain /{print $$2; exit}' go.mod)

## LINT_GOTOOLCHAIN pins the toolchain used while linting.
#
# golangci-lint reads the standard library sources from GOROOT and type-checks them with
# the go/types it was itself built against. If the local toolchain is newer than the one
# golangci-lint was built with, it panics with
#   "file requires newer Go version goX.Y (application built with goA.B)".
# Pinning to the toolchain declared in go.mod keeps the linter, the standard library and
# CI in agreement. Set LINT_GOTOOLCHAIN=local to use whatever Go is on PATH.
LINT_GOTOOLCHAIN ?= $(or $(GO_TOOLCHAIN),go$(GO_MOD_VERSION))

.PHONY: kustomize
kustomize: $(KUSTOMIZE) ## Download kustomize locally if necessary.
$(KUSTOMIZE): $(LOCALBIN)
	$(call go-install-tool,$(KUSTOMIZE),sigs.k8s.io/kustomize/kustomize/v5,$(KUSTOMIZE_VERSION))

.PHONY: controller-gen
controller-gen: $(CONTROLLER_GEN) ## Download controller-gen locally if necessary.
$(CONTROLLER_GEN): $(LOCALBIN)
	$(call go-install-tool,$(CONTROLLER_GEN),sigs.k8s.io/controller-tools/cmd/controller-gen,$(CONTROLLER_TOOLS_VERSION))

.PHONY: setup-envtest
setup-envtest: envtest ## Download the binaries required for ENVTEST in the local bin directory.
	@echo "Setting up envtest binaries for Kubernetes version $(ENVTEST_K8S_VERSION)..."
	@$(ENVTEST) use $(ENVTEST_K8S_VERSION) --bin-dir $(LOCALBIN) -p path || { \
		echo "Error: Failed to set up envtest binaries for version $(ENVTEST_K8S_VERSION)."; \
		exit 1; \
	}

.PHONY: envtest
envtest: $(ENVTEST) ## Download setup-envtest locally if necessary.
$(ENVTEST): $(LOCALBIN)
	$(call go-install-tool,$(ENVTEST),sigs.k8s.io/controller-runtime/tools/setup-envtest,$(ENVTEST_VERSION))

.PHONY: kind
kind: $(KIND) ## Download kind locally if necessary.
$(KIND): $(LOCALBIN)
	$(call go-install-tool,$(KIND),sigs.k8s.io/kind,$(KIND_VERSION))

.PHONY: golangci-lint
golangci-lint: $(GOLANGCI_LINT) ## Download golangci-lint locally if necessary.
$(GOLANGCI_LINT): $(LOCALBIN)
	$(call download-golangci-lint,$(GOLANGCI_LINT),$(GOLANGCI_LINT_VERSION))

# download-golangci-lint fetches the official prebuilt golangci-lint binary.
#
# 'go install' is deliberately not used here:
#   - upstream does not support installing golangci-lint that way,
#   - it resolves every linter dependency through VCS when GOPROXY=direct or GOPRIVATE is
#     broad, so it breaks outright once an upstream dependency repository disappears
#     (github.com/tdakkota/asciicheck was deleted; the module proxy still serves it,
#     a direct git fetch does not),
#   - it rebuilds the linter against the local toolchain, which can differ from CI.
# The prebuilt binary is exactly what the Lint workflow uses, so results match.
# The archive is checked against the checksum pinned here (GOLANGCI_LINT_SHA256_<os>_<arch>), not
# against a checksum file downloaded next to it: a file from the same place proves nothing if that
# place serves a different archive.
#
# $1 - target path with name of binary
# $2 - version tag (e.g. v2.1.6)
define download-golangci-lint
@[ -f "$(1)-$(2)" ] || { \
set -e ;\
goos=$$(go env GOOS) ;\
goarch=$$(go env GOARCH) ;\
version=$$(echo "$(2)" | sed 's/^v//') ;\
archive="golangci-lint-$${version}-$${goos}-$${goarch}" ;\
url="https://github.com/golangci/golangci-lint/releases/download/$(2)/$${archive}.tar.gz" ;\
echo "Downloading $${url}" ;\
tmp=$$(mktemp -d) ;\
trap 'rm -rf "$$tmp"' EXIT ;\
want="$(GOLANGCI_LINT_SHA256_$(shell go env GOOS)_$(shell go env GOARCH))" ;\
[ -n "$${want}" ] || { echo "no pinned checksum for $${goos}/$${goarch} (GOLANGCI_LINT_SHA256_$${goos}_$${goarch})"; exit 1; } ;\
curl -fsSL "$${url}" -o "$${tmp}/golangci-lint.tar.gz" ;\
if command -v sha256sum >/dev/null 2>&1; then got=$$(sha256sum "$${tmp}/golangci-lint.tar.gz" | awk '{print $$1}'); \
else got=$$(shasum -a 256 "$${tmp}/golangci-lint.tar.gz" | awk '{print $$1}'); fi ;\
[ "$${got}" = "$${want}" ] || { echo "golangci-lint checksum mismatch: got $${got}, want $${want}"; exit 1; } ;\
tar -xzf "$${tmp}/golangci-lint.tar.gz" -C "$${tmp}" ;\
mv "$${tmp}/$${archive}/golangci-lint" $(1)-$(2) ;\
chmod +x $(1)-$(2) ;\
} ;\
ln -sf $(1)-$(2) $(1)
endef

# go-install-tool will 'go install' any package with custom target and name of binary, if it doesn't exist
# $1 - target path with name of binary
# $2 - package url which can be installed
# $3 - specific version of package
define go-install-tool
@[ -f "$(1)-$(3)" ] || { \
set -e; \
package=$(2)@$(3) ;\
echo "Downloading $${package}" ;\
rm -f $(1) || true ;\
GOBIN=$(LOCALBIN) go install $${package} ;\
mv $(1) $(1)-$(3) ;\
} ;\
ln -sf $(1)-$(3) $(1)
endef
