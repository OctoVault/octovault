package controller

import (
	"context"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
)

func TestCredentialsSecretEvents(t *testing.T) {

	secret := func(labelled bool, token string, annotations map[string]string) *corev1.Secret {

		s := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "cred", Namespace: "ns", Annotations: annotations},
			Data:       map[string][]byte{"password": []byte(token)},
		}
		if labelled {

			s.Labels = map[string]string{LabelRepo: LabelRepoTrue}
		}

		return s
	}
	p := credentialsSecretEvents()
	update := func(old, cur *corev1.Secret) bool { return p.Update(event.UpdateEvent{ObjectOld: old, ObjectNew: cur}) }

	assert.True(t, p.Create(event.CreateEvent{Object: secret(true, "a", nil)}))
	assert.False(t, p.Create(event.CreateEvent{Object: secret(false, "a", nil)}), "an unlabelled Secret is never read")
	assert.True(t, p.Delete(event.DeleteEvent{Object: secret(true, "a", nil)}))

	assert.True(t, update(secret(true, "a", nil), secret(true, "b", nil)), "a new token")
	assert.False(t, update(secret(true, "a", nil), secret(true, "a", nil)), "a resync")
	assert.False(t, update(secret(true, "a", nil), secret(true, "a", map[string]string{"x": "y"})),
		"a metadata-only write does not change the token")
	assert.True(t, update(secret(true, "a", nil), secret(false, "a", nil)), "removing the label makes the token unreadable")
	assert.True(t, update(secret(false, "a", nil), secret(true, "a", nil)), "adding the label makes it readable")
	assert.False(t, update(secret(false, "a", nil), secret(false, "b", nil)), "an unlabelled Secret is never read")

	// 반응은 토큰을 읽는 함수(repositoryToken)의 결과로 정한다. 그 함수가 읽는 어노테이션이 바뀌면 반응하고, 읽지 않는
	// 필드(type)나 결과를 바꾸지 않는 data 변경에는 반응하지 않는다.
	legacyEncoding := map[string]string{"octovault.it/passwordEncoding": "base64"}
	assert.True(t, update(secret(true, "a", nil), secret(true, "a", legacyEncoding)),
		"the legacy passwordEncoding annotation turns the token into a LegacyAnnotation failure")
	assert.True(t, update(secret(true, "", nil), secret(true, "", map[string]string{"octovault.it/password": "a"})),
		"the hint in the missing-password message changes")
	assert.False(t, update(secret(true, "a", nil), secret(true, "a\n", nil)), "the token read is the same")

	typed := secret(true, "a", nil)
	typed.Type = corev1.SecretTypeBasicAuth
	assert.False(t, update(secret(true, "a", nil), typed), "the token reader does not read the type")
}

// events.k8s.io/v1 은 note 를 바이트로 잰다. 여러 바이트 문자로 된 긴 메시지도 상한 안에서, 문자 중간이 아닌 곳에서
// 잘려야 한다(상한을 넘는 이벤트는 API 서버가 거부해 사라진다).
func TestNoteLimitedRecorder(t *testing.T) {

	fake := events.NewFakeRecorder(4)
	rec := limitEventNotes(fake)
	assert.Equal(t, rec, limitEventNotes(rec), "wrapping twice is a no-op")
	assert.Nil(t, limitEventNotes(nil))

	long := strings.Repeat("가", 1000) // 3000 bytes, 1000 runes
	rec.Eventf(&octovaultv1alpha1.OctoVault{}, nil, corev1.EventTypeWarning, "R", ActionSync, "%s: %s", "prefix", long)

	got := strings.TrimPrefix(<-fake.Events, corev1.EventTypeWarning+" R ")
	assert.LessOrEqual(t, len(got), MaxEventNoteBytes)
	assert.True(t, utf8.ValidString(got), "not cut inside a character")
	assert.True(t, strings.HasPrefix(got, "prefix: 가"))
	assert.True(t, strings.HasSuffix(got, truncatedSuffix))

	rec.Eventf(&octovaultv1alpha1.OctoVault{}, nil, corev1.EventTypeNormal, "R", ActionSync, "short %d", 1)
	assert.Equal(t, corev1.EventTypeNormal+" R short 1", <-fake.Events)
}

func TestTruncateBytes(t *testing.T) {

	assert.Equal(t, "abc", truncateBytes("abc", 3))
	for limit := len(truncatedSuffix); limit < len(truncatedSuffix)+8; limit++ {

		got := truncateBytes("가나다라마바", limit)
		assert.LessOrEqual(t, len(got), limit, limit)
		assert.True(t, utf8.ValidString(got), limit)
	}
}

// 수동 요청(requestedAt)으로 다시 동기화한 결과가 같으면, 요청을 처리했다는 기록만 남기고 새 동기화로 알리지 않는다.
func TestOctoVault_ReconcileRequestWithoutChangeEmitsNoEvent(t *testing.T) {

	ctx := context.Background()
	const path = "values/request-event.yaml"
	rec, cl, ov := newUpdateMetaReconciler(t, path, &staticFetcher{files: map[string][]byte{path: sampleConfigMapYAML}, rev: "rev1"})
	fake, ok := rec.Recorder.(*events.FakeRecorder)
	require.True(t, ok)
	key := client.ObjectKeyFromObject(ov)

	_, err := rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
	require.NoError(t, err)
	drain := func() []string {

		var out []string
		for {
			select {
			case e := <-fake.Events:
				out = append(out, e)
			default:
				return out
			}
		}
	}
	require.NotEmpty(t, drain(), "the first sync is announced")

	var current octovaultv1alpha1.OctoVault
	require.NoError(t, cl.Get(ctx, key, &current))
	current.Annotations = map[string]string{octovaultv1alpha1.ReconcileRequestAnnotation: "1700000000"}
	require.NoError(t, cl.Update(ctx, &current))

	_, err = rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
	require.NoError(t, err)

	require.NoError(t, cl.Get(ctx, key, &current))
	assert.Equal(t, "1700000000", current.Status.LastHandledReconcileAt, "the request is recorded")
	assert.Empty(t, drain(), "the same result is not a new sync")
}
