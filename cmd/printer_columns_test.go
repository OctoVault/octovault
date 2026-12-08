package main

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
)

// kubectl get 은 두 리소스의 Ready condition 상태와 이유를 열로 보여 준다. API 서버가 CRD 의
// additionalPrinterColumns 로 만든 표(Table)를 읽어 JSONPath 가 실제 status 의 값을 가리키는지 본다.
func TestPrinterColumnsShowReadyAndReason(t *testing.T) {

	ctx := context.Background()
	c := envtestClient(t)
	ns := testNamespace(t, c)
	ready := metav1.Condition{
		Type: "Ready", Status: metav1.ConditionFalse, Reason: octovaultv1alpha1.ReasonAccessDenied,
		Message: "denied", LastTransitionTime: metav1.Now(),
	}

	orepo := &octovaultv1alpha1.OctoRepository{
		ObjectMeta: metav1.ObjectMeta{Name: ns + "-columns"},
		Spec: octovaultv1alpha1.OctoRepositorySpec{
			Organization:   "github.com/acme",
			CredentialsRef: octovaultv1alpha1.NamespacedObjectRef{Name: "cred", Namespace: ns},
		},
	}
	require.NoError(t, c.Create(ctx, orepo))
	t.Cleanup(func() { _ = c.Delete(context.Background(), orepo) })
	orepo.Status.Phase = octovaultv1alpha1.OctoRepoPhaseFailed
	orepo.Status.Conditions = []metav1.Condition{ready}
	require.NoError(t, c.Status().Update(ctx, orepo))

	ov := &octovaultv1alpha1.OctoVault{
		ObjectMeta: metav1.ObjectMeta{Name: "columns", Namespace: ns},
		Spec: octovaultv1alpha1.OctoVaultSpec{
			OctoRepositoryRef: octovaultv1alpha1.LocalObjectRef{Name: orepo.Name},
			Repository:        "acme/repo",
			Path:              "values.yaml",
			TargetName:        "out",
		},
	}
	require.NoError(t, c.Create(ctx, ov))
	ov.Status.Phase = octovaultv1alpha1.OVPhaseFailed
	ov.Status.Conditions = []metav1.Condition{
		{
			Type: "Ready", Status: metav1.ConditionUnknown, Reason: octovaultv1alpha1.ReasonRateLimited,
			Message: "later", LastTransitionTime: metav1.Now(),
		},
	}
	require.NoError(t, c.Status().Update(ctx, ov))

	repoRow := tableRow(t, "/apis/octovault.it/v1alpha1/octorepositories/"+orepo.Name)
	assert.Equal(t, "False", repoRow["Ready"])
	assert.Equal(t, octovaultv1alpha1.ReasonAccessDenied, repoRow["Reason"])
	assert.Equal(t, "github.com/acme", repoRow["Owner"], "existing columns stay")
	assert.Equal(t, "Failed", repoRow["Phase"])

	ovRow := tableRow(t, "/apis/octovault.it/v1alpha1/namespaces/"+ns+"/octovaults/"+ov.Name)
	assert.Equal(t, "Unknown", ovRow["Ready"])
	assert.Equal(t, octovaultv1alpha1.ReasonRateLimited, ovRow["Reason"])
	assert.Equal(t, "out", ovRow["Target"], "existing columns stay")
	assert.Equal(t, "Failed", ovRow["Phase"])
}

// tableRow path 의 객체를 kubectl get 처럼 Table 로 받아 열 이름별 값으로 돌려준다.
func tableRow(t *testing.T, path string) map[string]any {

	t.Helper()
	cfg := envtestConfig(t)
	hc, err := rest.HTTPClientFor(cfg)
	require.NoError(t, err)

	url := strings.TrimSuffix(cfg.Host, "/") + path
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	require.NoError(t, err)
	req.Header.Set("Accept", "application/json;as=Table;v=v1;g=meta.k8s.io")

	resp, err := hc.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode, "GET %s", req.URL)

	var table metav1.Table
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&table))
	require.Len(t, table.Rows, 1)

	row := map[string]any{}
	for i, col := range table.ColumnDefinitions {

		row[col.Name] = table.Rows[0].Cells[i]
	}

	return row
}
