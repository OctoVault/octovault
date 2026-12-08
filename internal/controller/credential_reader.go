package controller

import (
	"context"
	"errors"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
)

// ReasonCredentialsNotFound OctoRepository 의 자격증명 Secret 이 없거나, 쓰도록 허락하는 라벨이 없다.
const ReasonCredentialsNotFound = "CredentialsNotFound"

// repositoryToken OctoRepository 의 자격증명 Secret 에서 GitHub 토큰을 읽는다. 두 컨트롤러가 이것 하나를 써서
// 같은 실패에 같은 reason 과 메시지를 남긴다. 실패는 모두 poll 주기에 다시 본다(값이 바뀌면 watch 가 깨운다).
//
// Secret 은 octovault.it/repository=true 라벨이 붙은 것만 읽는다. OctoRepository 는 클러스터 범위라
// credentialsRef 로 아무 네임스페이스의 Secret 이나 가리킬 수 있는데, 컨트롤러는 모든 Secret 을 읽을 수 있다.
// 라벨이 없어도 읽으면, 그 Secret 을 읽을 권한이 없는 사람이 OctoRepository 를 만들어 남의 토큰으로 비공개
// 저장소를 자기 네임스페이스로 가져오게 할 수 있다(confused deputy). 라벨은 Secret 을 고칠 수 있는 주체만
// 붙일 수 있으므로, 붙이는 것이 이 용도로 쓰는 데 대한 동의다.
//
// reader 는 이 라벨로 범위를 좁힌 캐시다. 캐시가 없는 구성(테스트)에서도 같은 규칙이 되도록 라벨을 다시 확인한다.
func repositoryToken(ctx context.Context, reader client.Reader, orepo *octovaultv1alpha1.OctoRepository) (string, error) {

	key := types.NamespacedName{Namespace: orepo.Spec.CredentialsRef.Namespace, Name: orepo.Spec.CredentialsRef.Name}
	where := fmt.Sprintf("Secret %s for OctoRepository %q", key, orepo.Name)

	var sec corev1.Secret
	err := reader.Get(ctx, key, &sec)
	if err != nil && !apierrors.IsNotFound(err) {

		return "", fmt.Errorf("failed to get %s: %w", where, err)
	}

	if apierrors.IsNotFound(err) || sec.Labels[LabelRepo] != LabelRepoTrue {

		return "", permanentFailure(ReasonCredentialsNotFound, fmt.Sprintf(
			"%s not found; it must exist and carry the label %s=%s", where, LabelRepo, LabelRepoTrue))
	}

	token, err := tokenFromSecret(&sec)
	if err != nil {

		msg := fmt.Sprintf("%s: %v", where, err)
		if errors.Is(err, errMissingPassword) {

			msg += legacyAnnotationHint(&sec)
		}

		return "", permanentFailure(tokenFailureReason(err), msg)
	}

	return token, nil
}

// credentialReader 자격증명 Secret 을 읽을 곳. 라벨로 범위를 좁힌 캐시가 있으면 그것, 없으면 direct.
func credentialReader(cached, direct client.Reader) client.Reader {
	if cached != nil {

		return cached
	}

	return direct
}
