package controller

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/tools/events"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

// OctoRepository.spec.allowedNamespaces 가 설정되면 목록에 없는 네임스페이스의
// OctoVault 는 자격증명을 쓸 수 없어야 한다.

func reconcileWithAllowedNamespaces(t *testing.T, ovNS string, allowed []string) (octovaultv1alpha1.OctoVault, client.Client) {
	t.Helper()

	return reconcileWithNamespacePolicy(t, ovNS, allowed, false)
}

// reconcileWithNamespacePolicy requireList 는 컨트롤러의 --require-allowed-namespaces 다.
func reconcileWithNamespacePolicy(t *testing.T, ovNS string, allowed []string, requireList bool) (octovaultv1alpha1.OctoVault, client.Client) {
	t.Helper()

	const (
		credNS = "cred-ns"
		path   = "values/allowed.yaml"
		target = "target-resource"
	)

	scheme := newScheme(t)

	cred := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{LabelRepo: LabelRepoTrue}, Name: "cred", Namespace: credNS},
		Data:       map[string][]byte{"password": []byte("dummy")},
	}
	orepo := &octovaultv1alpha1.OctoRepository{
		ObjectMeta: metav1.ObjectMeta{Name: "orepo-allowed"},
		Spec: octovaultv1alpha1.OctoRepositorySpec{
			Organization:      "github.com/test-org",
			CredentialsRef:    octovaultv1alpha1.NamespacedObjectRef{Name: "cred", Namespace: credNS},
			AllowedNamespaces: allowed,
		},
	}
	ov := &octovaultv1alpha1.OctoVault{
		ObjectMeta: metav1.ObjectMeta{Name: "ov-allowed", Namespace: ovNS},
		Spec: octovaultv1alpha1.OctoVaultSpec{
			OctoRepositoryRef: octovaultv1alpha1.LocalObjectRef{Name: "orepo-allowed"},
			Repository:        "test-org/test-repo",
			Path:              path,
			TargetName:        target,
		},
	}

	cl := newFakeClient(t, scheme, cred, orepo, ov)
	rec := &OctoVaultReconciler{
		Client:   cl,
		Scheme:   scheme,
		Recorder: events.NewFakeRecorder(64),
		Git:      &staticFetcher{files: map[string][]byte{path: sampleConfigMapYAML}, rev: "rev1"},

		RequireAllowedNamespaces: requireList,
	}

	ctx := context.Background()
	key := client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace}
	_, err := rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
	require.NoError(t, err)

	var updated octovaultv1alpha1.OctoVault
	require.NoError(t, cl.Get(ctx, key, &updated))

	return updated, cl
}

func TestOctoVault_AllowedNamespaces_ListedNamespace_Syncs(t *testing.T) {

	updated, _ := reconcileWithAllowedNamespaces(t, "team-a", []string{"team-a", "team-b"})

	assert.Equal(t, octovaultv1alpha1.OVPhaseSynced, updated.Status.Phase)
}

func TestOctoVault_AllowedNamespaces_UnlistedNamespace_IsRejected(t *testing.T) {

	updated, cl := reconcileWithAllowedNamespaces(t, "intruder", []string{"team-a"})

	assert.Equal(t, octovaultv1alpha1.OVPhaseFailed, updated.Status.Phase)
	assert.Equal(t, "NamespaceNotAllowed", updated.Status.Conditions[0].Reason)

	var cm corev1.ConfigMap
	err := cl.Get(context.Background(), client.ObjectKey{Name: "target-resource", Namespace: "intruder"}, &cm)
	assert.True(t, err != nil && client.IgnoreNotFound(err) == nil, "target must not be created")
}

func TestOctoVault_AllowedNamespaces_Empty_AllowsAll(t *testing.T) {

	updated, _ := reconcileWithAllowedNamespaces(t, "anywhere", nil)

	assert.Equal(t, octovaultv1alpha1.OVPhaseSynced, updated.Status.Phase)
}

// 거부는 자격증명 Secret 을 읽기 전에 일어나야 한다. Secret 이 없어도 CredentialsNotFound 가 아니라
// NamespaceNotAllowed 여야 하고, Secret 조회 자체가 일어나지 않아야 한다.
func TestOctoVault_AllowedNamespaces_RejectsBeforeReadingCredentials(t *testing.T) {

	ctx := context.Background()
	const path = "values/allowed.yaml"

	scheme := newScheme(t)
	orepo := &octovaultv1alpha1.OctoRepository{
		ObjectMeta: metav1.ObjectMeta{Name: "orepo-allowed"},
		Spec: octovaultv1alpha1.OctoRepositorySpec{
			Organization:      "github.com/test-org",
			CredentialsRef:    octovaultv1alpha1.NamespacedObjectRef{Name: "missing", Namespace: "cred-ns"},
			AllowedNamespaces: []string{"team-a"},
		},
	}
	ov := &octovaultv1alpha1.OctoVault{
		ObjectMeta: metav1.ObjectMeta{Name: "ov-allowed", Namespace: "intruder"},
		Spec: octovaultv1alpha1.OctoVaultSpec{
			OctoRepositoryRef: octovaultv1alpha1.LocalObjectRef{Name: "orepo-allowed"},
			Repository:        "test-org/test-repo",
			Path:              path,
			TargetName:        "target-resource",
		},
	}

	secretReads := 0
	cl := interceptor.NewClient(newFakeClient(t, scheme, orepo, ov).(client.WithWatch), interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*corev1.Secret); ok {

				secretReads++
			}

			return c.Get(ctx, key, obj, opts...)
		},
	})
	rec := &OctoVaultReconciler{
		Client:   cl,
		Scheme:   scheme,
		Recorder: events.NewFakeRecorder(64),
		Git:      &staticFetcher{files: map[string][]byte{path: sampleConfigMapYAML}, rev: "rev1"},
	}

	key := client.ObjectKey{Name: ov.Name, Namespace: ov.Namespace}
	_, err := rec.Reconcile(ctx, reconcile.Request{NamespacedName: key})
	require.NoError(t, err)

	var updated octovaultv1alpha1.OctoVault
	require.NoError(t, cl.Get(ctx, key, &updated))
	assert.Equal(t, "NamespaceNotAllowed", updated.Status.Conditions[0].Reason)
	assert.Zero(t, secretReads, "the credentials Secret must not be read for a disallowed namespace")
}

func TestNamespaceAllowed(t *testing.T) {

	cases := []struct {
		name        string
		allowed     []string
		ns          string
		requireList bool
		want        bool
	}{
		{"default: empty allows all", nil, "any", false, true},
		{"strict: empty denies all", nil, "any", true, false},
		{"strict: empty slice denies all", []string{}, "any", true, false},
		{"default: star allows all", []string{"*"}, "any", false, true},
		{"strict: star allows all", []string{"*"}, "any", true, true},
		{"star mixed with names", []string{"team-a", "*"}, "other", true, true},
		{"listed", []string{"team-a", "team-b"}, "team-b", true, true},
		{"unlisted", []string{"team-a"}, "team-b", false, false},
		{"not a glob", []string{"team-*"}, "team-a", false, false},
		{"exact match only", []string{"team"}, "team-a", false, false},
	}
	for _, tc := range cases {

		assert.Equal(t, tc.want, namespaceAllowed(tc.allowed, tc.ns, tc.requireList), tc.name)
	}
}

func TestOctoVault_RequireAllowedNamespaces_EmptyIsRejected(t *testing.T) {

	updated, cl := reconcileWithNamespacePolicy(t, "team-a", nil, true)

	assert.Equal(t, octovaultv1alpha1.OVPhaseFailed, updated.Status.Phase)
	require.NotEmpty(t, updated.Status.Conditions)
	assert.Equal(t, octovaultv1alpha1.ReasonNamespaceNotAllowed, updated.Status.Conditions[0].Reason)
	assert.Contains(t, updated.Status.Conditions[0].Message, "has no allowedNamespaces and the controller requires them")
	assert.Contains(t, updated.Status.Conditions[0].Message, `"team-a"`)

	var cm corev1.ConfigMap
	err := cl.Get(context.Background(), client.ObjectKey{Name: "target-resource", Namespace: "team-a"}, &cm)
	assert.True(t, err != nil && client.IgnoreNotFound(err) == nil, "target must not be created")
}

func TestOctoVault_RequireAllowedNamespaces_StarAndListAllow(t *testing.T) {

	for _, requireList := range []bool{false, true} {

		updated, _ := reconcileWithNamespacePolicy(t, "anywhere", []string{"*"}, requireList)
		assert.Equal(t, octovaultv1alpha1.OVPhaseSynced, updated.Status.Phase, "star, requireList=%v", requireList)

		updated, _ = reconcileWithNamespacePolicy(t, "team-a", []string{"team-a"}, requireList)
		assert.Equal(t, octovaultv1alpha1.OVPhaseSynced, updated.Status.Phase, "listed, requireList=%v", requireList)

		updated, _ = reconcileWithNamespacePolicy(t, "intruder", []string{"team-a"}, requireList)
		assert.Equal(t, octovaultv1alpha1.OVPhaseFailed, updated.Status.Phase, "unlisted, requireList=%v", requireList)
		assert.Equal(t, `OctoRepository "orepo-allowed" does not allow namespace "intruder"`, updated.Status.Message)
	}
}
