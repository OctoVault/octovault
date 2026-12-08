package controller

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
)

// 자격증명 Secret 은 octovault.it/repository=true 라벨로 이 용도를 허락한 것만 읽는다. 라벨이 없으면 Secret 이
// 있어도 없는 것과 같다. 그렇지 않으면 그 Secret 을 읽을 수 없는 사람이 OctoRepository 의 credentialsRef 로
// 가리켜 남의 토큰을 쓰게 할 수 있다.
func TestRepositoryToken_RequiresOptInLabel(t *testing.T) {

	orepo := &octovaultv1alpha1.OctoRepository{
		ObjectMeta: metav1.ObjectMeta{Name: "orepo"},
		Spec:       octovaultv1alpha1.OctoRepositorySpec{CredentialsRef: octovaultv1alpha1.NamespacedObjectRef{Name: "pat", Namespace: "team-a"}},
	}
	secret := func(labels map[string]string) *corev1.Secret {
		return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "pat", Namespace: "team-a", Labels: labels}, Data: map[string][]byte{"password": []byte("tok")}}
	}

	for name, tc := range map[string]struct {
		labels map[string]string
		ok     bool
	}{
		"opted in":    {labels: map[string]string{LabelRepo: LabelRepoTrue}, ok: true},
		"no label":    {labels: nil},
		"label false": {labels: map[string]string{LabelRepo: "false"}},
	} {
		t.Run(name, func(t *testing.T) {

			cl := newFakeClient(t, newScheme(t), secret(tc.labels))
			token, err := repositoryToken(context.Background(), cl, orepo)
			if tc.ok {

				require.NoError(t, err)
				assert.Equal(t, "tok", token)
				return
			}

			require.Error(t, err)
			assert.Empty(t, token)
			var f *syncFailure
			require.ErrorAs(t, err, &f)
			assert.Equal(t, octovaultv1alpha1.ReasonCredentialsNotFound, f.reason)
			assert.Contains(t, f.msg, "team-a/pat")
			assert.Contains(t, f.msg, LabelRepo+"="+LabelRepoTrue, "the message says how to fix it")
		})
	}
}
