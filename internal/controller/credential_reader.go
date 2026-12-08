package controller

import (
	"context"
	"errors"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
)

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
func repositoryToken(ctx context.Context, reader client.Reader,
	orepo *octovaultv1alpha1.OctoRepository) (string, error) {

	key := credentialsKey(orepo)
	where := fmt.Sprintf("Secret %s for OctoRepository %q", key, orepo.Name)

	var sec corev1.Secret
	err := reader.Get(ctx, key, &sec)
	if err != nil && !apierrors.IsNotFound(err) {

		return "", fmt.Errorf("failed to get %s: %w", where, err)
	}

	read := readCredentialsSecret(&sec)
	if apierrors.IsNotFound(err) || !read.labelled {

		return "", permanentFailure(octovaultv1alpha1.ReasonCredentialsNotFound, fmt.Sprintf(
			"%s not found; it must exist and carry the label %s=%s", where, LabelRepo, LabelRepoTrue))
	}

	if read.reason != "" {

		return "", permanentFailure(read.reason, fmt.Sprintf("%s: %s", where, read.detail))
	}

	return read.token, nil
}

// credentialsRead 자격증명 Secret 하나에서 토큰을 읽은 결과. repositoryToken 의 결과는 이것으로만 정해지고, 자격증명
// Secret watch 는 이것이 바뀐 변경에만 반응한다(credentialsSecretEvents). 둘이 같은 함수(readCredentialsSecret)를
// 쓰므로, 읽는 필드를 바꿔도 watch 가 보는 필드가 따로 놀지 않는다.
type credentialsRead struct {
	// labelled octovault.it/repository=true 라벨이 있다. 없으면 나머지는 읽지 않아 비어 있다.
	labelled bool
	token    string

	// reason, detail 토큰을 읽지 못한 이유(condition reason)와 메시지(옮기라는 안내 포함). 읽었으면 "".
	reason, detail string
}

// readCredentialsSecret sec 에서 토큰을 읽는다(tokenFromSecret, legacyAnnotationHint).
func readCredentialsSecret(sec *corev1.Secret) credentialsRead {
	if sec.Labels[LabelRepo] != LabelRepoTrue {

		return credentialsRead{}
	}

	token, err := tokenFromSecret(sec)
	if err != nil {

		detail := err.Error()
		if errors.Is(err, errMissingPassword) {

			detail += legacyAnnotationHint(sec)
		}

		return credentialsRead{labelled: true, reason: tokenFailureReason(err), detail: detail}
	}

	return credentialsRead{labelled: true, token: token}
}

// credentialReader 자격증명 Secret 을 읽을 곳. 라벨로 범위를 좁힌 캐시가 있으면 그것, 없으면 direct.
func credentialReader(cached, direct client.Reader) client.Reader {
	if cached != nil {

		return cached
	}

	return direct
}
