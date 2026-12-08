package controller

import (
	"context"
	"testing"

	octovaultv1alpha1 "github.com/octovault/octovault/api/v1alpha1"
	"github.com/stretchr/testify/require"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"

	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func TestIndex_FindOreposBySecretName(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	require.NoError(t, clientgoscheme.AddToScheme(scheme))
	require.NoError(t, octovaultv1alpha1.AddToScheme(scheme))

	orepo1 := &octovaultv1alpha1.OctoRepository{
		ObjectMeta: metav1.ObjectMeta{Name: "a"},
		Spec: octovaultv1alpha1.OctoRepositorySpec{
			Organization: "github.com/org1",
			CredentialsRef: octovaultv1alpha1.NamespacedObjectRef{
				Namespace: "ns", Name: "sec-a",
			},
		},
	}
	orepo2 := &octovaultv1alpha1.OctoRepository{
		ObjectMeta: metav1.ObjectMeta{Name: "b"},
		Spec: octovaultv1alpha1.OctoRepositorySpec{
			Organization: "github.com/org2",
			CredentialsRef: octovaultv1alpha1.NamespacedObjectRef{
				Namespace: "ns", Name: "sec-b",
			},
		},
	}

	cl := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(orepo1, orepo2).
		WithIndex(&octovaultv1alpha1.OctoRepository{}, IndexCredentialsRef, credentialsRefKey).
		Build()

	// "ns/sec-b" 를 참조하는 OctoRepository만 조회
	var list octovaultv1alpha1.OctoRepositoryList
	err := cl.List(ctx, &list,
		client.MatchingFields{IndexCredentialsRef: "ns/sec-b"},
	)
	require.NoError(t, err)
	require.Len(t, list.Items, 1)
	require.Equal(t, "b", list.Items[0].Name)

	// 존재하지 않는 Secret 키 조회 → 0
	list = octovaultv1alpha1.OctoRepositoryList{}
	err = cl.List(ctx, &list,
		client.MatchingFields{IndexCredentialsRef: "nsX/sec-x"},
	)
	require.NoError(t, err)
	require.Len(t, list.Items, 0)

	// 개별 Get
	var got octovaultv1alpha1.OctoRepository
	require.NoError(t, cl.Get(ctx, client.ObjectKey{Name: "a"}, &got))
	require.Equal(t, "github.com/org1", got.Spec.Organization)
}

// recordingReader 받은 Get 의 키를 기록한다.
type recordingReader struct {
	client.Reader
	keys []client.ObjectKey
}

func (r *recordingReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {

	r.keys = append(r.keys, key)

	return r.Reader.Get(ctx, key, obj, opts...)
}

// 자격증명 Secret 의 인덱스 키(Secret 이 바뀌면 깨울 OctoRepository 를 찾는 키)와 토큰을 읽는 키는 같은 값이다.
// 이전에는 인덱스만 공백을 떼서, 공백이 든 참조("team-a ")는 Secret 이벤트로 깨어나도 Get 이 다른 키를 찾아
// CredentialsNotFound 로 남았다.
func TestCredentialsKey_IndexAndReaderAgree(t *testing.T) {

	for _, ref := range []octovaultv1alpha1.NamespacedObjectRef{
		{Namespace: "team-a", Name: "pat"},
		{Namespace: "team-a ", Name: " pat"},
	} {

		orepo := &octovaultv1alpha1.OctoRepository{
			ObjectMeta: metav1.ObjectMeta{Name: "orepo"},
			Spec:       octovaultv1alpha1.OctoRepositorySpec{CredentialsRef: ref},
		}
		rec := &recordingReader{Reader: newFakeClient(t, newScheme(t))}
		_, err := repositoryToken(context.Background(), rec, orepo)
		require.Error(t, err)
		require.Len(t, rec.keys, 1)

		require.Equal(t, []string{rec.keys[0].String()}, credentialsRefKey(orepo), "%+v", ref)
	}
}
