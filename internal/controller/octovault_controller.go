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
	"github.com/octovault/octovault/internal/apierr"
	awsps "github.com/octovault/octovault/internal/aws/parameter_store"
	awssm "github.com/octovault/octovault/internal/aws/secret_manager"
	"github.com/octovault/octovault/internal/extsrc"
	ghclient "github.com/octovault/octovault/internal/github"
	ncpsm "github.com/octovault/octovault/internal/ncp/secretmanager"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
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
	// err 가 github.RevisionLookupError 면 내용(valuesYAML)은 유효하고 revision 만 알아내지 못한 것이다.
	Fetch(ctx context.Context, src ghclient.ContentRef, token string) (valuesYAML []byte, revision string, err error)
}

// RevisionUnresolved 커밋 revision 을 알아내지 못한 채 바뀐 내용을 적용했을 때 대상 라벨과 status 에 기록하는 값.
// 라벨 값으로 쓸 수 있는 문자열이다. 다음 주기에 커밋 조회가 성공하면 커밋 SHA 로 바뀐다.
const RevisionUnresolved = "unresolved"

// gitRevision 조회한 values.yaml 의 revision. lookupErr 가 있으면 value 는 비어 있고, 기록할 revision 은
// 적용할 내용을 계산한 뒤 revisionFor 로 정한다.
type gitRevision struct {
	value     string
	lookupErr error
}

// 외부 소스 provider 는 값을 가져오기만 한다. jsonKey 추출은 파이프라인(resolveExternalItem)이 jsonkey.Extract 로
// 한 번 한다.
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
	Recorder events.EventRecorder
	Git      GitFetcher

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

	// APIReader 캐시를 거치지 않는 reader(mgr.GetAPIReader). 빠짐없이 찾아야 하는 한 번뿐인 처리(삭제 시 대상
	// 놓아주기)에 쓴다. nil 이면 Client 를 쓴다.
	APIReader client.Reader

	// TargetMetadata OctoVault 가 만든 대상(ConfigMap, Secret)의 메타데이터만 담는 캐시(managed-by 라벨로 제한).
	// 대상 변경은 여기서 받고, 남은 대상을 찾을 때도 먼저 여기서 찾는다. 대상의 전체 객체는 캐시하지 않는다
	// (Client 가 API 서버에서 읽는다). nil 이면 대상을 watch 하지 않고 poll 주기에만 맞춘다.
	TargetMetadata cache.Cache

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

// +kubebuilder:rbac:groups=octovault.it,resources=octovaults,verbs=get;list;watch;patch
// +kubebuilder:rbac:groups=octovault.it,resources=octovaults/status,verbs=get;patch
// +kubebuilder:rbac:groups=octovault.it,resources=octovaults/finalizers,verbs=update
// +kubebuilder:rbac:groups=octovault.it,resources=octorepositories,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=secrets;configmaps,verbs=get;list;watch;create;patch;delete
// +kubebuilder:rbac:groups=events.k8s.io,resources=events,verbs=create;patch

func (r *OctoVaultReconciler) Reconcile(ctx context.Context, req ctrl.Request) (res ctrl.Result, retErr error) {

	var ov octovaultv1alpha1.OctoVault
	if err := r.Get(ctx, req.NamespacedName, &ov); err != nil {
		if apierrors.IsNotFound(err) {

			// 파이널라이저를 손으로 지웠으면 삭제 처리 없이 바로 사라진다. 여기서도 정리한다.
			r.states.forget(req.NamespacedName)
		}

		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	if !ov.DeletionTimestamp.IsZero() {

		return ctrl.Result{}, r.finalize(ctx, &ov)
	}

	if err := r.ensureFinalizer(ctx, &ov); err != nil {

		return ctrl.Result{}, err
	}

	// status 는 reconcile 동안 메모리에서만 고치고, 끝날 때 바뀐 것이 있으면 한 번 쓴다(writeStatus).
	before := ov.DeepCopy()
	defer func() {
		if err := r.writeStatus(ctx, before, &ov); err != nil {

			res, retErr = ctrl.Result{}, errors.Join(retErr, err)
		}
	}()

	// 수동 요청으로 시작된 reconcile 이면 처리했다고 남긴다(결과와 함께 기록된다).
	if v := reconcileRequestOf(&ov); v != "" {

		ov.Status.LastHandledReconcileAt = v
	}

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

	return settle(ctx, res, err, poll, func(f *syncFailure) {
		ov.Status = fail(ov.Status, ov.Generation, f)
	})
}

// finalize 삭제 중인 OctoVault 의 대상 리소스에서 소유 표시(owner-uid, 이전 버전의 ownerReference)를 지워 대상을
// 남긴 뒤 파이널라이저를 지운다(patchFinalizers).
func (r *OctoVaultReconciler) finalize(ctx context.Context, ov *octovaultv1alpha1.OctoVault) error {
	if controllerutil.ContainsFinalizer(ov, FinalizerOV) {

		// 실패한 채로 파이널라이저를 지우면 소유 표시가 남는다. 이전 버전의 ownerReference 가 남은
		// 대상은 GC 로 삭제될 수 있다.
		if err := r.orphanTargets(ctx, ov); err != nil {

			// 삭제가 끝나지 않는 이유를 kubectl describe 로 볼 수 있게 남긴다(같은 이벤트는 모아서 센다).
			r.Recorder.Eventf(ov, nil, corev1.EventTypeWarning, "ReleaseTargetsFailed", ActionDelete,
				"deletion is waiting: could not release targets: %v", err)

			return fmt.Errorf("release targets (keeping the finalizer): %w", err)
		}

		if err := r.patchFinalizers(ctx, ov, func(obj client.Object) { controllerutil.RemoveFinalizer(obj, FinalizerOV) }); err != nil {

			return fmt.Errorf("remove finalizer: %w", err)
		}
	}

	// 남겨 둔 기록을 지워, 지워진 OctoVault 의 항목이 메모리에 쌓이지 않게 한다.
	r.states.forget(client.ObjectKeyFromObject(ov))

	return nil
}

// ensureFinalizer 삭제될 때 대상을 놓아줄 수 있도록 파이널라이저를 붙인다.
func (r *OctoVaultReconciler) ensureFinalizer(ctx context.Context, ov *octovaultv1alpha1.OctoVault) error {
	if controllerutil.ContainsFinalizer(ov, FinalizerOV) {

		return nil
	}

	if err := r.patchFinalizers(ctx, ov, func(obj client.Object) { controllerutil.AddFinalizer(obj, FinalizerOV) }); err != nil {

		return fmt.Errorf("add finalizer: %w", err)
	}

	return nil
}

// patchFinalizers mutate 로 고친 파이널라이저 목록을 merge patch 로 쓴다.
//
//   - Update 를 쓰지 않는다. Update 는 컨트롤러의 타입이 아는 필드만 담은 객체 전체를 보내므로, 더 새로운 CRD 에
//     생긴 필드를 이전 컨트롤러(롤백)가 지운다. patch 는 바뀐 필드만 보낸다(Kubernetes API 규약). 그래서
//     octovaults 에는 update 권한이 필요 없다.
//   - resourceVersion 을 함께 보낸다(optimistic lock). merge patch 는 리스트를 통째로 바꾸므로, 그사이 다른 주체가
//     붙인 파이널라이저를 낡은 목록으로 덮지 않고 conflict 로 실패해 다시 읽는다.
func (r *OctoVaultReconciler) patchFinalizers(ctx context.Context, ov *octovaultv1alpha1.OctoVault, mutate func(client.Object)) error {

	before := ov.DeepCopy()
	mutate(ov)

	return r.Patch(ctx, ov, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{}))
}

// sync values.yaml 을 받아 대상에 적용하고 ov.Status 를 고친다(기록은 Reconcile 이 한다).
//
// 에러로 실패를 알린다. syncFailure 는 상태에 남고, reconcile.TerminalError 로 감싼 실패는 poll 주기에,
// 그 밖의 에러는 rate limiter 간격으로 다시 시도한다(settle).
func (r *OctoVaultReconciler) sync(ctx context.Context, ov *octovaultv1alpha1.OctoVault, poll time.Duration) (ctrl.Result, error) {

	// spec 만으로 알 수 있는 실패는 어떤 호출(Kubernetes, GitHub, 외부 소스)보다 먼저 본다. 고칠 때까지 poll 마다
	// 호출을 쓰지 않게 한다.
	if err := validateTargetNamespace(ov); err != nil {

		return ctrl.Result{}, err
	}

	// 동기화(GitHub 조회, apply)보다 먼저 한다. 동기화가 실패하는 OctoVault 나 이전 targetName 으로 남은
	// 대상도 ownerReference 가 남아 있으면 foreground 삭제 때 GC 가 지운다. 놓아준 뒤 남은 표시도 동기화 결과와
	// 상관없이 지워, 그 대상의 변경이 이 OctoVault 를 계속 깨우지 않게 한다.
	r.migrateLegacyTargets(ctx, ov)

	// 1) OctoRepository & PAT Secret
	access, err := r.loadRepoAccess(ctx, ov)
	if err != nil {

		return ctrl.Result{}, err
	}

	// values.yaml 이 참조하는 외부 시크릿은 이 OctoRepository 의 허용 목록 가운데 OctoVault 의 네임스페이스에
	// 적용되는 항목 안에서만 조회한다.
	ctx = withExternalSecretPolicy(ctx, newExternalSecretPolicy(access.orepo, ov.Namespace, r.RequireExternalSecretAllowlist))

	// 2) Fetch values.yaml
	valuesYAML, rev, err := r.tryFetch(ctx, access)
	if err != nil {

		return ctrl.Result{}, err
	}

	// revision 은 라벨 값으로도 쓰이므로 라벨에 허용되지 않는 ':' 를 쓰지 않는다.
	if rev.value == "" && rev.lookupErr == nil {
		rev.value = "sha256-" + shortSHA(valuesYAML)
	}

	// 3) parse values.yaml
	doc, kind, f := parseValues(valuesYAML)
	if f != nil {

		return ctrl.Result{}, reconcile.TerminalError(f)
	}

	r.warnReservedKeys(ctx, ov, doc)

	// 대상은 언제나 OctoVault 와 같은 네임스페이스에 둔다(validateTargetNamespace).
	targetNS := ov.Namespace

	// 4) apply
	applied, err := r.applyOutput(ctx, ov, doc, kind, rev, targetNS)
	if err != nil {

		return ctrl.Result{}, err
	}

	// 5) 방금 적용한 것과 다른 종류의 대상이 이 OctoVault 소유로 남아 있으면 지운다(metadata.type 전환).
	//
	// "정리가 필요하다"는 기록을 상태에 따로 두지 않고 매번 확인한다. Ready reason 같은 기록은
	// 사이에 끼는 다른 실패(FetchFailed 등)에 덮어써져 재시도가 사라질 수 있다. 확인은 대상
	// 메타데이터 캐시에서 하므로(두 종류 모두) 남은 대상이 없으면 API 호출이 없다.
	// 실패해도 ResolvedType 은 실제로 적용한 종류로 기록해 상태가 사실과 어긋나지 않게 한다.
	// 정리는 이전 상태(ResolvedType 등)를 보므로 상태를 바꾸기 전에 한다(staleTargetExpected).
	//
	// 실패는 대상 쓰기와 같은 규칙으로 분류한다(kubeFailure). API 서버의 일시적인 실패(timeout, 5xx, 403)까지
	// 영구 실패로 남기면 phase Failed 로 poll 주기 내내 기다린다.
	var staleErrs []error
	var staleMsgs []string
	for _, stale := range otherTargetKinds(kind) {
		if err := r.deleteStaleTarget(ctx, ov, stale); err != nil {

			staleErrs = append(staleErrs, err)
			staleMsgs = append(staleMsgs, fmt.Sprintf("the previous %s %s/%s: %s", stale.name(), targetNS, ov.Spec.TargetName, kubeErrorSummary(err)))
		}
	}

	// 6) targetName 을 바꾸기 전 이름으로 남은 대상을 놓아준다. 위와 같은 이유로 매번 확인한다.
	if err := r.releaseRenamedTargets(ctx, ov); err != nil {

		staleErrs = append(staleErrs, err)
		staleMsgs = append(staleMsgs, "release targets left under a previous targetName: "+kubeErrorSummary(err))
	}

	ov.Status = r.syncedStatus(ov, applied)
	if len(staleErrs) > 0 {

		return ctrl.Result{}, kubeFailure(octovaultv1alpha1.ReasonStaleTargetCleanupFailed,
			fmt.Sprintf("applied %s but failed to clean up previous targets: %s", kind.name(), strings.Join(staleMsgs, "; ")),
			errors.Join(staleErrs...))
	}

	return ctrl.Result{RequeueAfter: poll}, nil
}

// validateTargetNamespace spec.targetNamespace 는 비었거나 OctoVault 의 네임스페이스와 같아야 한다. 다른
// 네임스페이스에 대상을 만들면 그 네임스페이스에 쓸 권한이 없는 사용자도 OctoVault 로 쓸 수 있게 되므로
// 지원하지 않는다. 필드는 더 쓰이지 않으며(deprecated) 호환을 위해 같은 값만 받는다.
func validateTargetNamespace(ov *octovaultv1alpha1.OctoVault) error {
	if ns := ov.Spec.TargetNamespace; ns != "" && ns != ov.Namespace {

		return permanentFailure(octovaultv1alpha1.ReasonInvalidTargetNamespace,
			fmt.Sprintf("targetNamespace %q must match OctoVault namespace %q: cross-namespace targets are not supported; remove spec.targetNamespace", ns, ov.Namespace))
	}

	return nil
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

			return repoAccess{}, permanentFailure(octovaultv1alpha1.ReasonOctoRepositoryNotFound, fmt.Sprintf("no OctoRepository %q", ov.Spec.OctoRepositoryRef.Name))
		}

		return repoAccess{}, fmt.Errorf("failed to get OctoRepository %q: %w", ov.Spec.OctoRepositoryRef.Name, err)
	}

	// 자격증명 Secret 을 읽기 전에 막아야 한다. 허용되지 않은 네임스페이스가
	// 다른 팀의 토큰으로 private repo 를 읽는 경로가 된다.
	if !namespaceAllowed(orepo.Spec.AllowedNamespaces, ov.Namespace, r.RequireAllowedNamespaces) {

		return repoAccess{}, permanentFailure(octovaultv1alpha1.ReasonNamespaceNotAllowed, namespaceNotAllowedMessage(&orepo, ov.Namespace))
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

	token, err := repositoryToken(ctx, credentialReader(r.SecretCache, r.Client), &orepo)
	if err != nil {

		return repoAccess{}, err
	}

	return repoAccess{orepo: &orepo, content: content, token: token}, nil
}

// contentRefFailure ParseContentRef 실패를 상태에 남길 실패로 바꾼다.
func contentRefFailure(orepo *octovaultv1alpha1.OctoRepository, err error) error {

	var mismatch *ghclient.OwnerMismatchError
	if errors.As(err, &mismatch) {

		return permanentFailure(octovaultv1alpha1.ReasonRepositoryOwnerMismatch,
			fmt.Sprintf("repository owner %q does not match OctoRepository organization %q", mismatch.RepositoryOwner, orepo.Spec.Organization))
	}

	return permanentFailure(octovaultv1alpha1.ReasonInvalidRepositoryReference, fmt.Sprintf("OctoRepository %q: %v", orepo.Name, err))
}

// tryFetch values.yaml 을 받는다. 실패는 poll 주기에(rate limit 이면 GitHub 이 알려준 리셋 시각에) 다시 본다.
// 에러를 돌려 백오프로 재시도하면 실패할 때마다 GitHub 을 다시 부른다.
func (r *OctoVaultReconciler) tryFetch(ctx context.Context, access repoAccess) ([]byte, gitRevision, error) {

	valuesYAML, rev, err := r.fetch(ctx, access.content, access.token)

	// 내용은 받았고 커밋 revision 만 알아내지 못했다. 동기화는 그대로 진행한다. 커밋 조회가 rate limit 에
	// 걸렸어도 마찬가지다. 다음 조회는 Fetcher 가 리셋 시각까지 막고, 그때 아래의 RateLimited 로 물러난다.
	if lookupErr, ok := errors.AsType[*ghclient.RevisionLookupError](err); ok {

		logf.FromContext(ctx).Info("commit revision lookup failed; syncing the fetched values without a resolved revision",
			"repository", access.content.Repo(), "path", access.content.Path(), "error", lookupErr.Error())

		return valuesYAML, gitRevision{lookupErr: lookupErr}, nil
	}

	if err != nil {

		// rate limit 이면 GitHub 이 알려준 리셋 시각까지 기다린다.
		// poll 주기로 계속 찔러보면 secondary rate limit 까지 유발한다.
		if retryAfter, limited := ghclient.RetryAfterFor(err); limited {

			return nil, gitRevision{}, reconcile.TerminalError(&syncFailure{reason: octovaultv1alpha1.ReasonRateLimited, msg: fmt.Sprintf("github rate limit: %v", err), retryAfter: retryAfter, temporary: true})
		}

		// 네트워크 오류, 타임아웃, 5xx 는 Ready=Unknown 으로 남긴다. 어느 쪽이든 poll 주기에 다시 본다.
		return nil, gitRevision{}, reconcile.TerminalError(&syncFailure{
			reason:    octovaultv1alpha1.ReasonFetchFailed,
			msg:       fmt.Sprintf("failed to fetch values: %v", err),
			err:       err,
			temporary: apierr.IsTemporary(err),
		})
	}

	return valuesYAML, gitRevision{value: rev}, nil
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

func (r *OctoVaultReconciler) fetch(ctx context.Context, src ghclient.ContentRef, token string) ([]byte, string, error) {
	if r.Git == nil {

		return nil, "", fmt.Errorf("git fetcher not configured")
	}

	return r.Git.Fetch(ctx, src, token)
}

// state ov 의 objectState 를 fn 으로 읽거나 고친다.
func (r *OctoVaultReconciler) state(ov *octovaultv1alpha1.OctoVault, fn func(*objectState)) {

	r.states.update(client.ObjectKeyFromObject(ov), ov.UID, fn)
}

// warning warnOnce 가 남길 로그 한 줄과 Warning 이벤트 하나.
type warning struct {
	log    string
	kv     []any
	reason string
	note   string
}

// warnOnce 같은 OctoVault 의 같은 v 는 한 번만 로그와 Warning 이벤트로 알린다. slot 은 objectState 에서 이 경고의
// 기록을 고른다(warnChanged). v 가 비면 알릴 것이 없다는 뜻이고 기록을 지운다. w 는 알릴 때만 부른다.
func (r *OctoVaultReconciler) warnOnce(ctx context.Context, ov *octovaultv1alpha1.OctoVault, slot func(*objectState) *string,
	v string, w func() warning) {

	warn := false
	r.state(ov, func(s *objectState) { warn = warnChanged(slot(s), v) })
	if !warn {

		return
	}

	msg := w()
	logf.FromContext(ctx).Info(msg.log, msg.kv...)
	r.Recorder.Eventf(ov, nil, corev1.EventTypeWarning, msg.reason, ActionSync, "%s", msg.note)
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

// apiReader 캐시를 거치지 않는 reader. APIReader 가 없으면 Client.
func (r *OctoVaultReconciler) apiReader() client.Reader {
	if r.APIReader != nil {

		return r.APIReader
	}

	return r.Client
}
