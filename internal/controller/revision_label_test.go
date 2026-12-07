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

	rec, cl, ov := newUpdateMetaReconciler(t, path, &staticFetcher{files: map[string][]byte{path: sampleConfigMapYAML}, rev: ""})

	_, err := rec.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace}})
	require.NoError(t, err)

	var cm corev1.ConfigMap
	require.NoError(t, cl.Get(ctx, client.ObjectKey{Name: ov.Spec.TargetName, Namespace: ov.Namespace}, &cm))

	rev := cm.Labels["reconcile.octovault.it/revision"]
	require.NotEmpty(t, rev)
	assert.Empty(t, validation.IsValidLabelValue(rev), "revision label %q must be a valid label value", rev)
}

// commitLookupRT values.yaml 은 항상 같은 내용과 blob SHA 로, /commits 는 failCommits 에 따라 응답한다.
type commitLookupRT struct {
	failCommits bool
}

func (s *commitLookupRT) RoundTrip(r *http.Request) (*http.Response, error) {

	status := http.StatusOK
	var payload any = map[string]string{
		"type":     "file",
		"encoding": "base64",
		"content":  base64.StdEncoding.EncodeToString(sampleConfigMapYAML),
		"sha":      "blob-sha",
	}

	if strings.HasSuffix(r.URL.Path, "/commits") {

		payload = []map[string]string{{"sha": "commit-sha"}}
		if s.failCommits {

			status = http.StatusBadGateway
			payload = map[string]string{"message": "bad gateway"}
		}
	}

	body, _ := json.Marshal(payload)

	return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(body))}, nil
}

// RevisionFromCommit 에서 커밋 조회가 실패하면 blob SHA 로 대신하지 않는다. 대상과 revision 라벨은 그대로 두고,
// FetchFailed 로 기록한 뒤 poll 주기로 다시 시도해야 한다(에러를 반환해 5ms 백오프로 재시도하지 않는다).
func TestOctoVault_CommitLookupFailure_KeepsRevision(t *testing.T) {

	ctx := context.Background()
	const path = "values/rev.yaml"

	rec, cl, ov := newUpdateMetaReconciler(t, path, &staticFetcher{})

	rt := &commitLookupRT{}
	rec.Git = ghclient.NewFetcher(ghclient.Options{
		HTTPClient:         &http.Client{Transport: rt},
		RevisionFromCommit: true,
	})

	req := reconcile.Request{NamespacedName: client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace}}

	_, err := rec.Reconcile(ctx, req)
	require.NoError(t, err)

	var cm corev1.ConfigMap
	require.NoError(t, cl.Get(ctx, client.ObjectKey{Name: ov.Spec.TargetName, Namespace: ov.Namespace}, &cm))
	require.Equal(t, "commit-sha", cm.Labels["reconcile.octovault.it/revision"])
	before := cm.ResourceVersion

	rt.failCommits = true

	res, err := rec.Reconcile(ctx, req)
	require.NoError(t, err)
	assert.Equal(t, DefaultPollInterval, res.RequeueAfter)

	require.NoError(t, cl.Get(ctx, client.ObjectKey{Name: ov.Spec.TargetName, Namespace: ov.Namespace}, &cm))
	assert.Equal(t, "commit-sha", cm.Labels["reconcile.octovault.it/revision"], "blob SHA 로 바뀌면 안 된다")
	assert.Equal(t, before, cm.ResourceVersion, "대상을 다시 쓰면 안 된다")

	var got octovaultv1alpha1.OctoVault
	require.NoError(t, cl.Get(ctx, req.NamespacedName, &got))
	ready := getReady(got.Status.Conditions)
	require.NotNil(t, ready)
	assert.Equal(t, "FetchFailed", ready.Reason)
}
