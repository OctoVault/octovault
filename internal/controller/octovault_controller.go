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
	"strings"
	"sync"
	"time"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
	awsps "github.com/octovault/octovault/internal/aws/parameter_store"
	awssm "github.com/octovault/octovault/internal/aws/secret_manager"
	"github.com/octovault/octovault/internal/extsrc"
	ghclient "github.com/octovault/octovault/internal/github"
	ncpsm "github.com/octovault/octovault/internal/ncp/secretmanager"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

type GitFetcher interface {
	// Fetch fetches values.yaml from the given GitHub repository.
	// src 는 ghclient.ParseContentRef 로 검증한 저장소, 경로, ref 다.
	//
	// err 가 github.RevisionLookupError 면 내용(valuesYAML, schemaJSON)은 유효하고 revision 만 알아내지 못한 것이다.
	Fetch(ctx context.Context, src ghclient.ContentRef, token string) (valuesYAML []byte, schemaJSON []byte, revision string, err error)
}

// RevisionUnresolved 커밋 revision 을 알아내지 못한 채 바뀐 내용을 적용했을 때 대상 라벨과 status 에 기록하는 값.
// 라벨 값으로 쓸 수 있는 문자열이다. 다음 주기에 커밋 조회가 성공하면 커밋 SHA 로 바뀐다.
const RevisionUnresolved = "unresolved"

// ReasonInvalidRepositoryReference OctoRepository 의 organization 이나 OctoVault 의 repository, path 가
// 형식에 맞지 않는다("." 나 ".." 경로 세그먼트 포함).
const ReasonInvalidRepositoryReference = "InvalidRepositoryReference"

// ReasonRepositoryOwnerMismatch repository 에 적은 owner 가 OctoRepository 의 organization 과 다르다.
const ReasonRepositoryOwnerMismatch = "RepositoryOwnerMismatch"

// ReasonRevisionUnresolved 내용은 적용했지만 커밋 조회가 실패해 revision 을 확정하지 못했다(Ready=True).
const ReasonRevisionUnresolved = "RevisionUnresolved"

// gitRevision 조회한 values.yaml 의 revision. lookupErr 가 있으면 value 는 비어 있고, 기록할 revision 은
// 적용할 내용을 계산한 뒤 revisionFor 로 정한다.
type gitRevision struct {
	value     string
	lookupErr error
}

type Validator interface {
	Validate(valuesYAML []byte, schemaJSON []byte) error
}

// 외부 소스 provider 는 값을 가져오기만 한다. jsonKey 추출은 파이프라인(resolveExternalItem)이 provider 별
// 규칙(extsrc.Spec.Extract)으로 한 번 한다.
type AwsSecretsProvider interface {
	GetSecret(ctx context.Context, name string) (value []byte, meta awssm.Meta, err error)
}

type NcpSecretsProvider interface {
	GetSecret(ctx context.Context, secret, stage string) (value []byte, meta ncpsm.Meta, err error)
}

type AwsParamProvider interface {
	GetParameter(ctx context.Context, name string, withDecryption bool) (value []byte, meta awsps.Meta, err error)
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

	// sources 위 provider 로 만든 외부 소스 Registry(externalSources). 처음 쓸 때 한 번 만든다.
	sourcesOnce sync.Once
	sources     *extsrc.Registry

	// states OctoVault 별로 reconcile 사이에 남겨 두는 것(object_state.go).
	states objectStates

	// SecretCache 라벨로 범위를 좁힌 Secret 캐시. 자격증명 Secret 을 여기서 먼저 찾는다. nil 이면 API 서버만 쓴다.
	SecretCache client.Reader

	// TargetSecrets OctoVault 가 만든 Secret 만 담는 메타데이터 캐시(managed-by 라벨로 제한).
	// 기본 Secret 캐시는 자격증명 Secret 만 담으므로 대상 Secret 변경은 여기서 받는다.
	// nil 이면 대상 Secret 을 watch 하지 않고 poll 주기에만 맞춘다.
	TargetSecrets cache.Cache

	// DefaultRef spec.gitRef 가 비었을 때 Git 이 쓰는 ref(GIT_REF). status.observedRef 표시에만 쓴다.
	DefaultRef string

	// RequireAllowedNamespaces true 면 spec.allowedNamespaces 가 빈 OctoRepository 는 어떤 네임스페이스도
	// 쓸 수 없다(fail-closed). 모든 네임스페이스를 허용하려면 "*" 를 넣어야 한다. false(기본)면 빈 목록은
	// 모든 네임스페이스를 허용한다(--require-allowed-namespaces, REQUIRE_ALLOWED_NAMESPACES).
	RequireAllowedNamespaces bool

	// RequireExternalSecretAllowlist true 면 OctoRepository 의 spec.externalSecrets 에 목록이 없는 provider 의
	// 외부 시크릿은 조회하지 않는다(fail-closed). false(기본)면 목록이 없는 provider 는 모든 이름을 허용한다
	// (--require-external-secret-allowlist, REQUIRE_EXTERNAL_SECRET_ALLOWLIST).
	RequireExternalSecretAllowlist bool
}

// +kubebuilder:rbac:groups=octovault.it,resources=octovaults,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=octovault.it,resources=octovaults/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=octovault.it,resources=octovaults/finalizers,verbs=update
// +kubebuilder:rbac:groups=octovault.it,resources=octorepositories,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=secrets;configmaps,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=events,verbs=create;patch

func (r *OctoVaultReconciler) Reconcile(ctx context.Context, req ctrl.Request) (res ctrl.Result, retErr error) {

	logger := logf.FromContext(ctx)

	var ov octovaultv1alpha1.OctoVault
	if err := r.Get(ctx, req.NamespacedName, &ov); err != nil {
		if apierrors.IsNotFound(err) {

			// 파이널라이저를 손으로 지웠으면 삭제 처리 없이 바로 사라진다. 여기서도 정리한다.
			r.states.forget(req.NamespacedName)
		}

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

		// 남겨 둔 기록을 지워, 지워진 OctoVault 의 항목이 메모리에 쌓이지 않게 한다.
		r.states.forget(req.NamespacedName)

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

	// status 는 reconcile 동안 메모리에서만 고치고, 끝날 때 바뀐 것이 있으면 한 번 쓴다(writeStatus).
	before := ov.DeepCopy()
	defer func() {
		if err := r.writeStatus(ctx, before, &ov); err != nil {

			res, retErr = ctrl.Result{}, errors.Join(retErr, err)
		}
	}()

	if ov.Status.Phase == "" {

		ov.Status.Phase = octovaultv1alpha1.OVPhasePending
		ov.Status.Message = "initializing"
	}

	poll := pollIntervalOf(&ov)
	r.state(&ov, func(s *objectState) { s.pollInterval = poll })
	r.warnUnparsablePollInterval(ctx, &ov)

	res, err := r.sync(ctx, &ov, poll)

	// tolerateTargetConflict 는 "연속" conflict 를 센다. 대상 쓰기 conflict 가 아닌 결과(성공, 다른 실패)로
	// 끝나면 연속이 끊긴다. 대상을 쓰기 전에 실패한 reconcile(FetchFailed 등)도 마찬가지다.
	if !apierrors.IsConflict(err) {

		r.state(&ov, func(s *objectState) { s.targetConflicts = 0 })
	}

	return settle(ctx, res, err, poll, func(reason, msg string) {
		ov.Status = fail(ov.Status, ov.Generation, reason, msg)
	})
}

// sync values.yaml 을 받아 대상에 적용하고 ov.Status 를 고친다(기록은 Reconcile 이 한다).
//
// 에러로 실패를 알린다. syncFailure 는 상태에 남고, reconcile.TerminalError 로 감싼 실패는 poll 주기에,
// 그 밖의 에러는 rate limiter 간격으로 다시 시도한다(settle).
func (r *OctoVaultReconciler) sync(ctx context.Context, ov *octovaultv1alpha1.OctoVault, poll time.Duration) (ctrl.Result, error) {

	// 동기화(GitHub 조회, apply)보다 먼저 한다. 동기화가 실패하는 OctoVault 나 이전 targetName 으로 남은
	// 대상도 ownerReference 가 남아 있으면 foreground 삭제 때 GC 가 지운다.
	r.migrateLegacyOwnerRefs(ctx, ov)

	// 1) OctoRepository & PAT Secret
	access, err := r.loadRepoAccess(ctx, ov)
	if err != nil {

		return ctrl.Result{}, err
	}

	// values.yaml 이 참조하는 외부 시크릿은 이 OctoRepository 의 허용 목록 가운데 OctoVault 의 네임스페이스에
	// 적용되는 항목 안에서만 조회한다.
	ctx = withExternalSecretPolicy(ctx, newExternalSecretPolicy(access.orepo, ov.Namespace, r.RequireExternalSecretAllowlist))

	// 2) Fetch values.yaml
	valuesYAML, schemaJSON, rev, err := r.tryFetch(ctx, access)
	if err != nil {

		return ctrl.Result{}, err
	}

	// revision 은 라벨 값으로도 쓰이므로 라벨에 허용되지 않는 ':' 를 쓰지 않는다.
	if rev.value == "" && rev.lookupErr == nil {
		rev.value = "sha256-" + shortSHA(valuesYAML)
	}

	if f := r.validate(valuesYAML, schemaJSON); f != nil {

		return ctrl.Result{}, reconcile.TerminalError(f)
	}

	// 3) parse values.yaml
	doc, kind, f := parseValues(valuesYAML)
	if f != nil {

		return ctrl.Result{}, reconcile.TerminalError(f)
	}

	r.warnReservedKeys(ctx, ov, doc)

	targetNS := ov.Spec.TargetNamespace
	if targetNS == "" {
		targetNS = ov.Namespace
	}

	if targetNS != ov.Namespace {

		return ctrl.Result{}, permanentFailure("InvalidTargetNamespace",
			fmt.Sprintf("targetNamespace %q must match OctoVault namespace %q: cross-namespace targets are not supported", targetNS, ov.Namespace))
	}

	// 4) apply
	applied, err := r.applyOutput(ctx, ov, doc, kind, rev, targetNS)
	if err != nil {

		return ctrl.Result{}, err
	}

	// 5) 방금 적용한 것과 다른 종류의 대상이 이 OctoVault 소유로 남아 있으면 지운다(metadata.type 전환).
	//
	// "정리가 필요하다"는 기록을 상태에 따로 두지 않고 매번 확인한다. Ready reason 같은 기록은
	// 사이에 끼는 다른 실패(FetchFailed 등)에 덮어써져 재시도가 사라질 수 있다. 확인은 캐시에서
	// 하므로(ConfigMap 은 기본 캐시, Secret 은 메타데이터 캐시) 남은 대상이 없으면 API 호출이 없다.
	// 실패해도 ResolvedType 은 실제로 적용한 종류로 기록해 상태가 사실과 어긋나지 않게 한다.
	// 정리는 이전 상태(ResolvedType 등)를 보므로 상태를 바꾸기 전에 한다(staleTargetExpected).
	var staleErrs []error
	for _, stale := range otherTargetKinds(kind) {
		if err := r.deleteStaleTarget(ctx, ov, stale); err != nil {

			staleErrs = append(staleErrs, fmt.Errorf("the previous %s %s/%s: %w", stale.name(), targetNS, ov.Spec.TargetName, err))
		}
	}

	// 6) targetName 을 바꾸기 전 이름으로 남은 대상을 놓아준다. 위와 같은 이유로 매번 확인한다.
	if err := r.releaseRenamedTargets(ctx, ov); err != nil {

		staleErrs = append(staleErrs, fmt.Errorf("release targets left under a previous targetName: %w", err))
	}

	ov.Status = r.syncedStatus(ov, applied)
	if len(staleErrs) > 0 {

		return ctrl.Result{}, permanentFailure(ReasonStaleTargetCleanupFailed,
			fmt.Sprintf("applied %s but failed to clean up previous targets: %v", kind.name(), errors.Join(staleErrs...)))
	}

	return ctrl.Result{RequeueAfter: poll}, nil
}

// repoAccess OctoVault 가 values.yaml 을 받는 데 쓰는 OctoRepository, 검증한 파일 좌표, 토큰.
type repoAccess struct {
	orepo   *octovaultv1alpha1.OctoRepository
	content ghclient.ContentRef
	token   string
}

// loadRepoAccess OctoRepository 를 읽고, 이 OctoVault 가 그것을 쓸 수 있는지와 저장소 좌표를 검증한 뒤 토큰을 읽는다.
func (r *OctoVaultReconciler) loadRepoAccess(ctx context.Context, ov *octovaultv1alpha1.OctoVault) (repoAccess, error) {

	var orepo octovaultv1alpha1.OctoRepository

	if err := r.Get(ctx, types.NamespacedName{Name: ov.Spec.OctoRepositoryRef.Name}, &orepo); err != nil {
		if apierrors.IsNotFound(err) {

			return repoAccess{}, permanentFailure("OctoRepositoryNotFound", fmt.Sprintf("no OctoRepository %q", ov.Spec.OctoRepositoryRef.Name))
		}

		return repoAccess{}, fmt.Errorf("failed to get OctoRepository %q: %w", ov.Spec.OctoRepositoryRef.Name, err)
	}

	// 자격증명 Secret 을 읽기 전에 막아야 한다. 허용되지 않은 네임스페이스가
	// 다른 팀의 토큰으로 private repo 를 읽는 경로가 된다.
	if !namespaceAllowed(orepo.Spec.AllowedNamespaces, ov.Namespace, r.RequireAllowedNamespaces) {

		return repoAccess{}, permanentFailure(ReasonNamespaceNotAllowed, namespaceNotAllowedMessage(&orepo, ov.Namespace))
	}

	// 사용자가 적은 저장소와 실제로 읽는 저장소가 같아야 한다. "owner/repo" 의 owner 가 조직과 다르거나 경로에
	// ".." 가 있으면 이 OctoRepository 의 토큰으로 다른 저장소를 읽게 된다. 자격증명을 읽기 전에 거른다.
	content, err := ghclient.ParseContentRef(ghclient.ContentSpec{
		Organization: orepo.Spec.Organization,
		Repository:   ov.Spec.Repository,
		Path:         ov.Spec.Path,
		Ref:          ov.Spec.GitRef,
	})
	if err != nil {

		return repoAccess{}, contentRefFailure(&orepo, err)
	}

	var cred corev1.Secret
	secKey := types.NamespacedName{Namespace: orepo.Spec.CredentialsRef.Namespace, Name: orepo.Spec.CredentialsRef.Name}

	if err := getCredentialSecret(ctx, r.SecretCache, r.Client, secKey, &cred); err != nil {
		if apierrors.IsNotFound(err) {

			return repoAccess{}, permanentFailure("CredentialsNotFound", fmt.Sprintf("no Secret %q for OctoRepository %q", orepo.Spec.CredentialsRef.Name, orepo.Name))
		}

		return repoAccess{}, fmt.Errorf("failed to get credentials Secret %s for OctoRepository %q: %w", secKey, orepo.Name, err)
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

		return repoAccess{}, permanentFailure(tokenFailureReason(err), msg)
	}

	return repoAccess{orepo: &orepo, content: content, token: token}, nil
}

// contentRefFailure ParseContentRef 실패를 상태에 남길 실패로 바꾼다.
func contentRefFailure(orepo *octovaultv1alpha1.OctoRepository, err error) error {

	var mismatch *ghclient.OwnerMismatchError
	if errors.As(err, &mismatch) {

		return permanentFailure(ReasonRepositoryOwnerMismatch,
			fmt.Sprintf("repository owner %q does not match OctoRepository organization %q", mismatch.RepositoryOwner, orepo.Spec.Organization))
	}

	return permanentFailure(ReasonInvalidRepositoryReference, fmt.Sprintf("OctoRepository %q: %v", orepo.Name, err))
}

// tryFetch values.yaml 을 받는다. 실패는 poll 주기에(rate limit 이면 GitHub 이 알려준 리셋 시각에) 다시 본다.
// 에러를 돌려 백오프로 재시도하면 실패할 때마다 GitHub 을 다시 부른다.
func (r *OctoVaultReconciler) tryFetch(ctx context.Context, access repoAccess) ([]byte, []byte, gitRevision, error) {

	valuesYAML, schemaJSON, rev, err := r.fetch(ctx, access.content, access.token)

	// 내용은 받았고 커밋 revision 만 알아내지 못했다. 동기화는 그대로 진행한다. 커밋 조회가 rate limit 에
	// 걸렸어도 마찬가지다. 다음 조회는 Fetcher 가 리셋 시각까지 막고, 그때 아래의 RateLimited 로 물러난다.
	if lookupErr, ok := ghclient.AsRevisionLookupError(err); ok {

		logf.FromContext(ctx).Info("commit revision lookup failed; syncing the fetched values without a resolved revision",
			"repository", access.content.Repo(), "path", access.content.Path(), "error", lookupErr.Error())

		return valuesYAML, schemaJSON, gitRevision{lookupErr: lookupErr}, nil
	}

	if err != nil {

		// rate limit 이면 GitHub 이 알려준 리셋 시각까지 기다린다.
		// poll 주기로 계속 찔러보면 secondary rate limit 까지 유발한다.
		if retryAfter, limited := ghclient.RetryAfterFor(err); limited {

			return nil, nil, gitRevision{}, reconcile.TerminalError(&syncFailure{reason: "RateLimited", msg: fmt.Sprintf("github rate limit: %v", err), retryAfter: retryAfter})
		}

		return nil, nil, gitRevision{}, permanentFailure("FetchFailed", fmt.Sprintf("failed to fetch values: %v", err))
	}

	return valuesYAML, schemaJSON, gitRevision{value: rev}, nil
}

// revisionFor 대상 라벨과 status 에 기록할 revision.
//
// 커밋 조회가 실패했으면 blob SHA 로 대신하지 않는다. 그러면 조회가 실패할 때마다 라벨이 commit SHA 와
// blob SHA 를 오가며 내용이 같아도 대상을 다시 쓴다. 대신 이 OctoVault 가 지난번에 쓴 대상(previous)의 내용이
// 지금 쓸 내용과 같으면(같은 ref, 같은 data 해시) 대상도 그대로이므로 그 대상의 revision 라벨을 유지하고,
// 내용이 바뀌었거나 지난번 대상이 없으면 어느 커밋인지 모르므로 RevisionUnresolved 로 표시한다. 라벨이 바뀌는
// 것은 내용이 실제로 바뀌었을 때와, 그 뒤 조회가 성공해 커밋 SHA 를 확정할 때뿐이다.
//
// 비교는 대상의 data-hash 어노테이션으로 한다. 해시를 status 에 두면 대상(Secret)을 읽을 수 없고 OctoVault 만
// 읽을 수 있는 사용자에게 값의 해시가 드러나, 짧거나 짐작할 수 있는 값은 대입으로 알아낼 수 있다.
func (r *OctoVaultReconciler) revisionFor(ov *octovaultv1alpha1.OctoVault, rev gitRevision, previous metav1.Object, dataHash string) string {
	if rev.lookupErr == nil {

		return rev.value
	}

	if previous == nil || ov.Status.ObservedRef != r.effectiveRef(ov) || previous.GetAnnotations()[AnnoDataHash] != dataHash {

		return RevisionUnresolved
	}

	if kept := previous.GetLabels()[LabelRevision]; kept != "" {

		return kept
	}

	return RevisionUnresolved
}

// effectiveRef 동기화에 쓴 ref. 둘 다 비어 있으면 저장소의 기본 브랜치를 뜻하는 빈 문자열이다.
func (r *OctoVaultReconciler) effectiveRef(ov *octovaultv1alpha1.OctoVault) string {
	if ref := strings.TrimSpace(ov.Spec.GitRef); ref != "" {

		return ref
	}

	return strings.TrimSpace(r.DefaultRef)
}

func (r *OctoVaultReconciler) fetch(ctx context.Context, src ghclient.ContentRef, token string) ([]byte, []byte, string, error) {
	if r.Git == nil {

		return nil, nil, "", fmt.Errorf("git fetcher not configured")
	}

	return r.Git.Fetch(ctx, src, token)
}

// state ov 의 objectState 를 fn 으로 읽거나 고친다.
func (r *OctoVaultReconciler) state(ov *octovaultv1alpha1.OctoVault, fn func(*objectState)) {

	r.states.update(client.ObjectKeyFromObject(ov), ov.UID, fn)
}

// namespaceAllowed allowed 에 ns 나 "*"(AllNamespaces)가 있으면 허용한다. 목록이 비어 있으면
// requireList 가 false 일 때만(기본) 모든 네임스페이스를 허용한다.
func namespaceAllowed(allowed []string, ns string, requireList bool) bool {
	if len(allowed) == 0 {

		return !requireList
	}

	return slices.Contains(allowed, octovaultv1alpha1.AllNamespaces) || slices.Contains(allowed, ns)
}

// namespaceNotAllowedMessage NamespaceNotAllowed 메시지. 목록이 비어서 거부됐다면(strict 모드) 무엇을
// 고쳐야 하는지 알려 준다. 빈 목록이 "모두 허용"이던 기본 동작과 헷갈리지 않게 한다.
func namespaceNotAllowedMessage(orepo *octovaultv1alpha1.OctoRepository, ns string) string {
	if len(orepo.Spec.AllowedNamespaces) == 0 {

		return fmt.Sprintf("OctoRepository %q has no allowedNamespaces and the controller requires them "+
			"(--require-allowed-namespaces): add %q, or %q to allow every namespace", orepo.Name, ns, octovaultv1alpha1.AllNamespaces)
	}

	return fmt.Sprintf("OctoRepository %q does not allow namespace %q", orepo.Name, ns)
}

// sortedCopy 정렬한 복사본. 비었으면 nil.
func sortedCopy(in []string) []string {

	return slices.Sorted(slices.Values(in))
}
