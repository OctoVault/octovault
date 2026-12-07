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

package controller

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
	awsps "github.com/octovault/octovault/internal/aws/parameter_store"
	awssm "github.com/octovault/octovault/internal/aws/secret_manager"
	ghclient "github.com/octovault/octovault/internal/github"
	ncpsm "github.com/octovault/octovault/internal/ncp/secretmanager"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

type GitFetcher interface {
	// Fetch fetches values.yaml from the given GitHub repository.
	// org: github.com/<org>, repo: <repo>, ref: <ref> path: path/to/values.yaml
	Fetch(ctx context.Context, org, repo, path, ref, token string) (valuesYAML []byte, schemaJSON []byte, revision string, err error)
}

type Validator interface {
	Validate(valuesYAML []byte, schemaJSON []byte) error
}

type AwsSecretsProvider interface {
	GetSecret(ctx context.Context, name string) (value []byte, meta awssm.Meta, err error)
	ExtractJSONKey(value []byte, jsonKey string) ([]byte, error)
}

type NcpSecretsProvider interface {
	GetSecret(ctx context.Context, secret, stage string) (value []byte, meta ncpsm.Meta, err error)
	ExtractJSONKey(value []byte, jsonKey string) ([]byte, error)
}

type AwsParamProvider interface {
	GetParameter(ctx context.Context, name string, withDecryption bool) (value []byte, meta awsps.Meta, err error)
	ExtractJSONKey(value []byte, jsonKey string) (out []byte, err error)
}

type OctoVaultReconciler struct {
	client.Client
	Scheme    *runtime.Scheme
	Recorder  record.EventRecorder
	Git       GitFetcher
	Validator Validator

	Workers int

	AwsSM AwsSecretsProvider
	AwsPS AwsParamProvider
	NcpSM NcpSecretsProvider

	// statusBackoff conflict 가 아닌 status 기록 실패가 이어질 때 재시도 간격을 늘린다.
	statusBackoff statusBackoff

	// reservedWarned UID → 이미 알린, values.yaml 에서 무시한 octovault.it 키 목록.
	reservedWarned sync.Map

	// SecretCache 라벨로 범위를 좁힌 Secret 캐시. 자격증명 Secret 을 여기서 먼저 찾는다. nil 이면 API 서버만 쓴다.
	SecretCache client.Reader

	// pollWarned UID → 이미 로그로 남긴 해석할 수 없는 pollInterval 값.
	pollWarned sync.Map

	// migrated 이전 버전의 ownerReference 를 이미 정리한 OctoVault UID. 프로세스마다 한 번만 찾는다.
	migrated sync.Map

	// targetConflicts UID → 대상 Update 가 연속으로 conflict 난 횟수(tolerateTargetConflict).
	targetConflicts sync.Map

	// TargetSecrets OctoVault 가 만든 Secret 만 담는 메타데이터 캐시(managed-by 라벨로 제한).
	// 기본 Secret 캐시는 자격증명 Secret 만 담으므로 대상 Secret 변경은 여기서 받는다.
	// nil 이면 대상 Secret 을 watch 하지 않고 poll 주기에만 맞춘다.
	TargetSecrets cache.Cache

	// DefaultRef spec.gitRef 가 비었을 때 Git 이 쓰는 ref(GIT_REF). status.observedRef 표시에만 쓴다.
	DefaultRef string
}

// +kubebuilder:rbac:groups=octovault.it,resources=octovaults,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=octovault.it,resources=octovaults/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=octovault.it,resources=octovaults/finalizers,verbs=update
// +kubebuilder:rbac:groups=octovault.it,resources=octorepositories,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=secrets;configmaps,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=events,verbs=create;patch

func (r *OctoVaultReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {

	// status 기록이 실패하면 poll 주기(기본 5분)까지 기다리지 않고 곧 다시 본다(statusWrites).
	ctx, writes := trackStatusWrites(ctx, &r.statusBackoff, req.String())

	return writes.apply(r.reconcile(ctx, req))
}

func (r *OctoVaultReconciler) reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {

	logger := logf.FromContext(ctx)

	var ov octovaultv1alpha1.OctoVault
	if err := r.Get(ctx, req.NamespacedName, &ov); err != nil {

		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	// 삭제 중이면 대상 리소스에서 이 OctoVault 의 소유 표시(owner-uid, 이전 버전의 ownerReference)를 지워
	// 대상을 남긴 뒤 파이널라이저를 지운다.
	if !ov.DeletionTimestamp.IsZero() {
		if controllerutil.ContainsFinalizer(&ov, FinalizerOV) {

			// 실패한 채로 파이널라이저를 지우면 소유 표시가 남는다. 이전 버전의 ownerReference 가 남은
			// 대상은 GC 로 삭제될 수 있다.
			if err := r.orphanTargets(ctx, &ov); err != nil {

				logger.Error(err, "failed to orphan targets; keeping finalizer")
				// 삭제가 끝나지 않는 이유를 kubectl describe 로 볼 수 있게 남긴다(같은 이벤트는 모아서 센다).
				r.Recorder.Eventf(&ov, corev1.EventTypeWarning, "ReleaseTargetsFailed",
					"deletion is waiting: could not release targets: %v", err)
				return ctrl.Result{}, err
			}

			controllerutil.RemoveFinalizer(&ov, FinalizerOV)

			if err := r.Update(ctx, &ov); err != nil {

				logger.Error(err, "failed to remove finalizer")
				return ctrl.Result{}, err
			}
		}

		// UID 별로 남겨 둔 기록을 지워, 지워진 OctoVault 의 항목이 메모리에 쌓이지 않게 한다.
		r.reservedWarned.Delete(string(ov.UID))

		r.pollWarned.Delete(string(ov.UID))
		r.migrated.Delete(string(ov.UID))
		r.targetConflicts.Delete(string(ov.UID))

		return ctrl.Result{}, nil
	}

	// 파이널라이저 보장
	if !controllerutil.ContainsFinalizer(&ov, FinalizerOV) {

		controllerutil.AddFinalizer(&ov, FinalizerOV)
		if err := r.Update(ctx, &ov); err != nil {

			logger.Error(err, "failed to add finalizer")
			return ctrl.Result{}, err
		}
	}

	r.ensurePendingInit(ctx, &ov)

	poll := pollIntervalOf(&ov)
	r.warnUnparsablePollInterval(ctx, &ov)

	// 동기화(GitHub 조회, apply)보다 먼저 한다. 동기화가 실패하는 OctoVault 나 이전 targetName 으로 남은
	// 대상도 ownerReference 가 남아 있으면 foreground 삭제 때 GC 가 지운다.
	r.migrateLegacyOwnerRefs(ctx, &ov)

	// 아래 헬퍼들은 res 와 err 중 하나만 채워 반환한다.
	// 둘을 함께 반환하면 controller-runtime 이 res 를 버리고 5ms 부터 시작하는
	// 지수 백오프로 재시도하는데, 그 재시도마다 GitHub 를 다시 호출하게 된다.
	//
	// 1) OctoRepository & PAT Secret
	orepo, token, res, err := r.loadRepoAndToken(ctx, &ov)
	if err != nil {

		logger.Error(err, "failed to load repo and token")
		return ctrl.Result{}, err
	}

	if res.RequeueAfter > 0 {

		return res, nil
	}

	// 2) Fetch values.yaml
	valuesYAML, schemaJSON, rev, res := r.tryFetch(ctx, &ov, orepo, token, poll)
	if res.RequeueAfter > 0 {

		return res, nil
	}

	// revision 은 라벨 값으로도 쓰이므로 라벨에 허용되지 않는 ':' 를 쓰지 않는다.
	if rev == "" {
		rev = "sha256-" + shortSHA(valuesYAML)
	}

	if f := r.validate(valuesYAML, schemaJSON); f != nil {

		r.updateStatusIfChanged(ctx, &ov, fail(ov.Status, f.reason, f.msg))
		return ctrl.Result{RequeueAfter: poll}, nil
	}

	// 3) parse values.yaml
	doc, resolvedType, f := parseValues(valuesYAML)
	if f != nil {

		r.updateStatusIfChanged(ctx, &ov, fail(ov.Status, f.reason, f.msg))
		return ctrl.Result{RequeueAfter: poll}, nil
	}

	r.warnReservedKeys(ctx, &ov, doc)

	targetNS := ov.Spec.TargetNamespace
	if targetNS == "" {
		targetNS = ov.Namespace
	}

	if targetNS != ov.Namespace {
		r.updateStatusIfChanged(ctx, &ov, fail(ov.Status, "InvalidTargetNamespace",
			fmt.Sprintf("targetNamespace %q must match OctoVault namespace %q: cross-namespace targets are not supported", targetNS, ov.Namespace)))
		return ctrl.Result{RequeueAfter: poll}, nil
	}

	// 4) apply
	applied, res, err := r.applyOutput(ctx, &ov, doc, poll, resolvedType, rev, targetNS)
	if err != nil {

		logger.Error(err, "failed to apply output")
		return ctrl.Result{}, err
	}

	if res.RequeueAfter > 0 {

		return res, nil
	}

	r.targetConflicts.Delete(string(ov.UID))

	// 5) 방금 적용한 것과 다른 종류의 대상이 이 OctoVault 소유로 남아 있으면 지운다(metadata.type 전환).
	//
	// "정리가 필요하다"는 기록을 상태에 따로 두지 않고 매번 확인한다. Ready reason 같은 기록은
	// 사이에 끼는 다른 실패(FetchFailed 등)에 덮어써져 재시도가 사라질 수 있다. 확인은 캐시에서
	// 하므로(ConfigMap 은 기본 캐시, Secret 은 메타데이터 캐시) 남은 대상이 없으면 API 호출이 없다.
	// 실패해도 ResolvedType 은 실제로 적용한 종류로 기록해 상태가 사실과 어긋나지 않게 한다.
	if err := r.deleteStaleTarget(ctx, &ov, otherOutputKind(resolvedType)); err != nil {

		r.updateStatusIfChanged(ctx, &ov, fail(r.syncedStatus(&ov, applied), ReasonStaleTargetCleanupFailed,
			fmt.Sprintf("applied %s but failed to delete the previous %s %s/%s: %v",
				resolvedType, otherOutputKind(resolvedType), targetNS, ov.Spec.TargetName, err)))
		return ctrl.Result{RequeueAfter: poll}, nil
	}

	// 6) status
	r.setSyncedStatus(ctx, &ov, applied)

	return ctrl.Result{RequeueAfter: poll}, nil
}

func (r *OctoVaultReconciler) loadRepoAndToken(ctx context.Context, ov *octovaultv1alpha1.OctoVault) (*octovaultv1alpha1.OctoRepository, string, ctrl.Result, error) {

	poll := pollIntervalOf(ov)
	var orepo octovaultv1alpha1.OctoRepository

	if err := r.Get(ctx, types.NamespacedName{Name: ov.Spec.OctoRepositoryRef.Name}, &orepo); err != nil {
		if apierrors.IsNotFound(err) {

			r.updateStatusIfChanged(ctx, ov, fail(ov.Status, "OctoRepositoryNotFound", fmt.Sprintf("no OctoRepository %q", ov.Spec.OctoRepositoryRef.Name)))

			return nil, "", ctrl.Result{RequeueAfter: poll}, nil
		}

		return nil, "", ctrl.Result{}, err
	}

	// 자격증명 Secret 을 읽기 전에 막아야 한다. 허용되지 않은 네임스페이스가
	// 다른 팀의 토큰으로 private repo 를 읽는 경로가 된다.
	if !namespaceAllowed(&orepo, ov.Namespace) {

		r.updateStatusIfChanged(ctx, ov, fail(ov.Status, "NamespaceNotAllowed", fmt.Sprintf("OctoRepository %q does not allow namespace %q", orepo.Name, ov.Namespace)))

		return nil, "", ctrl.Result{RequeueAfter: poll}, nil
	}

	// "owner/repo" 의 owner 가 OctoRepository 의 조직과 다르면 조용히 다른 조직에서 받아오게 된다.
	// 사용자가 적은 저장소와 실제로 읽는 저장소가 같아야 한다. 자격증명을 읽기 전에 거른다.
	if owner, ok := repositoryOwner(ov.Spec.Repository); ok && !strings.EqualFold(owner, strings.TrimPrefix(strings.TrimSpace(orepo.Spec.Organization), "github.com/")) {

		r.updateStatusIfChanged(ctx, ov, fail(ov.Status, "RepositoryOwnerMismatch",
			fmt.Sprintf("repository owner %q does not match OctoRepository organization %q", owner, orepo.Spec.Organization)))

		return nil, "", ctrl.Result{RequeueAfter: poll}, nil
	}

	var cred corev1.Secret
	secKey := types.NamespacedName{Namespace: orepo.Spec.CredentialsRef.Namespace, Name: orepo.Spec.CredentialsRef.Name}

	if err := getCredentialSecret(ctx, r.SecretCache, r.Client, secKey, &cred); err != nil {
		if apierrors.IsNotFound(err) {

			r.updateStatusIfChanged(ctx, ov, fail(ov.Status, "CredentialsNotFound", fmt.Sprintf("no Secret %q for OctoRepository %q", orepo.Spec.CredentialsRef.Name, orepo.Name)))

			return nil, "", ctrl.Result{RequeueAfter: poll}, nil
		}

		return nil, "", ctrl.Result{}, err
	}

	token, err := tokenFromSecret(&cred)
	if err != nil {

		var msg string
		switch {
		case errors.Is(err, errMissingPassword):
			msg = fmt.Sprintf("no 'password' key in Secret %q for OctoRepository %q", cred.Name, orepo.Name) + legacyAnnotationHint(&cred)
		case errors.Is(err, errLegacyPasswordEncoding):
			msg = fmt.Sprintf("Secret %q for OctoRepository %q: %v", cred.Name, orepo.Name, err)
		default:
			msg = fmt.Sprintf("invalid base64 in 'password' key in Secret %q for OctoRepository %q", orepo.Spec.CredentialsRef.Name, orepo.Name)
		}

		r.updateStatusIfChanged(ctx, ov, fail(ov.Status, tokenFailureReason(err), msg))

		return nil, "", ctrl.Result{RequeueAfter: poll}, nil
	}

	return &orepo, token, ctrl.Result{}, nil
}

func (r *OctoVaultReconciler) tryFetch(ctx context.Context, ov *octovaultv1alpha1.OctoVault, orepo *octovaultv1alpha1.OctoRepository, token string, poll time.Duration) ([]byte, []byte, string, ctrl.Result) {

	logger := logf.FromContext(ctx)

	org := orepo.Spec.Organization

	ref := strings.TrimSpace(ov.Spec.GitRef)
	repo := normalizeRepoName(ov.Spec.Repository)
	// ctx context.Context, org, repo, path, ref, token string
	valuesYAML, schemaJSON, rev, err := r.fetch(ctx, org, repo, ov.Spec.Path, ref, token)

	if err != nil {

		// rate limit 이면 GitHub 이 알려준 리셋 시각까지 기다린다.
		// poll 주기로 계속 찔러보면 secondary rate limit 까지 유발한다.
		if retryAfter, limited := ghclient.RetryAfterFor(err); limited {

			logger.Info("github rate limit hit while fetching values; backing off until reset",
				"repository", repo, "path", ov.Spec.Path, "retryAfter", retryAfter)

			r.updateStatusIfChanged(ctx, ov, fail(ov.Status, "RateLimited", fmt.Sprintf("github rate limit: %v", err)))

			return nil, nil, "", ctrl.Result{RequeueAfter: retryAfter}
		}

		logger.Error(err, "failed to fetch values", "repository", repo, "path", ov.Spec.Path)
		r.updateStatusIfChanged(ctx, ov, fail(ov.Status, "FetchFailed", fmt.Sprintf("failed to fetch values: %v", err)))

		return nil, nil, "", ctrl.Result{RequeueAfter: poll}
	}

	return valuesYAML, schemaJSON, rev, ctrl.Result{}
}

// effectiveRef 동기화에 쓴 ref. 둘 다 비어 있으면 저장소의 기본 브랜치를 뜻하는 빈 문자열이다.
func (r *OctoVaultReconciler) effectiveRef(ov *octovaultv1alpha1.OctoVault) string {
	if ref := strings.TrimSpace(ov.Spec.GitRef); ref != "" {

		return ref
	}

	return strings.TrimSpace(r.DefaultRef)
}

func (r *OctoVaultReconciler) fetch(ctx context.Context, org, repo, path, ref, token string) ([]byte, []byte, string, error) {
	if r.Git == nil {

		return nil, nil, "", fmt.Errorf("git fetcher not configured")
	}

	return r.Git.Fetch(ctx, org, repo, path, ref, token)
}

// namespaceAllowed AllowedNamespaces 가 비어 있으면 모든 네임스페이스를 허용한다.
func namespaceAllowed(orepo *octovaultv1alpha1.OctoRepository, ns string) bool {
	if len(orepo.Spec.AllowedNamespaces) == 0 {

		return true
	}

	return slices.Contains(orepo.Spec.AllowedNamespaces, ns)
}

// repositoryOwner "owner/repo" 에서 owner 를 꺼낸다. owner 가 없으면 false.
func repositoryOwner(repository string) (string, bool) {

	owner, _, found := strings.Cut(strings.TrimSpace(repository), "/")
	if !found || owner == "" {

		return "", false
	}

	return owner, true
}

func normalizeRepoName(s string) string {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == '/' {

			return s[i+1:]
		}
	}

	return s
}

func sortedCopy(in []string) []string {
	if len(in) == 0 {

		return nil
	}

	out := append([]string(nil), in...)
	sort.Strings(out)

	return out
}
