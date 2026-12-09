package controller

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"

	ghclient "github.com/octovault/octovault/internal/github"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

// fetcher 가 revision 을 주지 않으면 내용 해시로 대신하는데, 이 값은 라벨 값으로도 쓰이므로
// 라벨 규칙을 지켜야 한다. fake client 는 라벨을 검증하지 않으므로 직접 확인한다.
func TestOctoVault_FallbackRevision_IsValidLabelValue(t *testing.T) {

	ctx := context.Background()
	const path = "values/rev.yaml"

	fx := newFixture(t, withFetcher(path, &staticFetcher{files: map[string][]byte{path: sampleConfigMapYAML}, rev: ""}))
	rec, cl, ov := fx.rec, fx.cl, fx.ov

	_, err := rec.Reconcile(ctx,
		reconcile.Request{NamespacedName: client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace}})
	require.NoError(t, err)

	var cm corev1.ConfigMap
	require.NoError(t, cl.Get(ctx, client.ObjectKey{Name: ov.Spec.TargetName, Namespace: ov.Namespace}, &cm))

	rev := cm.Labels[LabelRevision]
	require.NotEmpty(t, rev)
	assert.Empty(t, validation.IsValidLabelValue(rev), "revision label %q must be a valid label value", rev)
}

// commitLookupRT values.yaml 은 content 와 그 blob SHA 로, /commits 는 failCommits 에 따라 응답한다.
type commitLookupRT struct {
	content     []byte
	commit      string
	failCommits bool
}

func (s *commitLookupRT) RoundTrip(r *http.Request) (*http.Response, error) {

	status := http.StatusOK
	_, contentsPath, _ := strings.Cut(r.URL.Path, "/contents/")

	var payload any = map[string]string{
		"type":     "file",
		"path":     contentsPath,
		"encoding": "base64",
		"content":  base64.StdEncoding.EncodeToString(s.content),
		"sha":      "blob-" + shortSHA(s.content),
		"url":      r.URL.String(), // GitHub 처럼 이 파일의 API 주소
	}

	if strings.HasSuffix(r.URL.Path, "/commits") {

		payload = []map[string]string{{"sha": s.commit, "url": "https://" + r.URL.Host + r.URL.Path + "/" + s.commit}}
		if s.failCommits {

			status = http.StatusBadGateway
			payload = map[string]string{"message": "bad gateway"}
		}
	}

	body, _ := json.Marshal(payload)

	return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(body))}, nil
}

func newCommitLookupReconciler(t *testing.T) (*OctoVaultReconciler, client.Client, reconcile.Request,
	*commitLookupRT, string) {
	t.Helper()

	fx := newFixture(t, withFetcher("values/rev.yaml", &staticFetcher{}))
	rec, cl, ov := fx.rec, fx.cl, fx.ov

	rt := &commitLookupRT{content: sampleConfigMapYAML, commit: "commit-sha"}
	rec.Git = ghclient.NewFetcher(ghclient.Options{
		HTTPClient:         &http.Client{Transport: rt},
		RevisionFromCommit: true,
		// ETag 캐시가 바뀐 내용을 가리지 않게 조건부 요청을 끈다.
		DisableConditionalRequests: true,
	})

	return rec, cl, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(ov)}, rt, ov.Spec.TargetName
}

// RevisionFromCommit 에서 커밋 조회가 실패해도 내용이 그대로면 대상과 revision 라벨을 그대로 둔다.
// blob SHA 로 대신하지 않고, 동기화도 실패시키지 않는다(Ready=True, reason RevisionUnresolved).
func TestOctoVault_CommitLookupFailure_UnchangedContent_KeepsRevision(t *testing.T) {

	ctx := context.Background()
	rec, cl, req, rt, target := newCommitLookupReconciler(t)

	// 대상은 Server-Side Apply 로 쓰므로 생성 직후 한 번은 Create 의 Update 소유를 Apply 소유로 옮기느라 쓴다.
	// 그 쓰기가 끝난 뒤의 resourceVersion 을 기준으로 삼는다.
	for range 2 {

		_, err := rec.Reconcile(ctx, req)
		require.NoError(t, err)
	}

	var cm corev1.ConfigMap
	require.NoError(t, cl.Get(ctx, client.ObjectKey{Name: target, Namespace: req.Namespace}, &cm))
	require.Equal(t, "commit-sha", cm.Labels[LabelRevision])
	before := cm.ResourceVersion

	rt.failCommits = true

	res, err := rec.Reconcile(ctx, req)
	require.NoError(t, err)
	assertRequeueAfter(t, DefaultPollInterval, res.RequeueAfter)

	require.NoError(t, cl.Get(ctx, client.ObjectKey{Name: target, Namespace: req.Namespace}, &cm))
	assert.Equal(t, "commit-sha", cm.Labels[LabelRevision], "blob SHA 로 바뀌면 안 된다")
	assert.Equal(t, before, cm.ResourceVersion, "내용이 같으면 대상을 다시 쓰면 안 된다")

	var got octovaultv1alpha1.OctoVault
	require.NoError(t, cl.Get(ctx, req.NamespacedName, &got))
	assert.Equal(t, octovaultv1alpha1.OVPhaseSynced, got.Status.Phase)
	assert.Equal(t, "commit-sha", got.Status.ObservedRevision)
	ready := meta.FindStatusCondition(got.Status.Conditions, CondReady)
	require.NotNil(t, ready)
	assert.Equal(t, metav1.ConditionTrue, ready.Status)
	assert.Equal(t, octovaultv1alpha1.ReasonRevisionUnresolved, ready.Reason)
	assert.Contains(t, ready.Message, "commit revision lookup failed")
}

// 커밋 조회가 실패하는 동안 values.yaml 이 바뀌면 내용은 동기화하고 revision 은 미확정으로 표시한다.
// 조회가 회복되면 커밋 SHA 로 확정한다. 어느 단계에서도 blob SHA 를 라벨에 쓰지 않는다.
func TestOctoVault_CommitLookupFailure_ChangedContent_SyncsWithUnresolvedRevision(t *testing.T) {

	ctx := context.Background()
	rec, cl, req, rt, target := newCommitLookupReconciler(t)

	_, err := rec.Reconcile(ctx, req)
	require.NoError(t, err)

	rt.failCommits = true
	rt.content = []byte("metadata:\n  type: ConfigMap\nspec:\n  data:\n    - key: foo\n      value: changed\n")

	_, err = rec.Reconcile(ctx, req)
	require.NoError(t, err)

	var cm corev1.ConfigMap
	require.NoError(t, cl.Get(ctx, client.ObjectKey{Name: target, Namespace: req.Namespace}, &cm))
	assert.Equal(t, "changed", cm.Data["foo"], "커밋 조회가 실패해도 바뀐 내용은 반영해야 한다")
	assert.Equal(t, RevisionUnresolved, cm.Labels[LabelRevision])

	var got octovaultv1alpha1.OctoVault
	require.NoError(t, cl.Get(ctx, req.NamespacedName, &got))
	assert.Equal(t, RevisionUnresolved, got.Status.ObservedRevision)
	assert.Equal(t, octovaultv1alpha1.ReasonRevisionUnresolved,
		meta.FindStatusCondition(got.Status.Conditions, CondReady).Reason)

	// 조회가 계속 실패하는 동안에는 같은 표시를 유지하고 대상을 다시 쓰지 않는다.
	before := cm.ResourceVersion
	_, err = rec.Reconcile(ctx, req)
	require.NoError(t, err)
	require.NoError(t, cl.Get(ctx, client.ObjectKey{Name: target, Namespace: req.Namespace}, &cm))
	assert.Equal(t, before, cm.ResourceVersion)

	// 조회가 회복되면 커밋 SHA 로 확정한다.
	rt.failCommits = false
	rt.commit = "commit-sha-2"

	_, err = rec.Reconcile(ctx, req)
	require.NoError(t, err)

	require.NoError(t, cl.Get(ctx, client.ObjectKey{Name: target, Namespace: req.Namespace}, &cm))
	assert.Equal(t, "commit-sha-2", cm.Labels[LabelRevision])

	require.NoError(t, cl.Get(ctx, req.NamespacedName, &got))
	assert.Equal(t, "commit-sha-2", got.Status.ObservedRevision)
	assert.Equal(t, "Synced", meta.FindStatusCondition(got.Status.Conditions, CondReady).Reason)
	assert.Empty(t, got.Status.Message)
}
