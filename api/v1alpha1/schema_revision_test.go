package v1alpha1

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/yaml"
)

// schemaFingerprints 리비전별 CRD 스키마 지문(설명 문구를 뺀 spec.versions 의 sha256).
//
// 이 테스트가 실패하면 CRD 스키마가 바뀐 것이다. 옛 CRD 를 쓰는 클러스터에서 컨트롤러가 시작을 거부하도록
// SchemaRevision 을 1 올리고, 두 타입의 +kubebuilder:metadata:annotations 마커를 같은 값으로 고친 뒤
// make manifests helm-sync-crds 를 돌리고, 테스트가 알려주는 새 지문을 새 리비전 항목으로 더한다. 릴리스한 리비전의
// 항목은 고치지 않는다. 리비전을 올리지 않고 지문만 바꾸려면 지난 항목을 고쳐야 하므로 리뷰에서 드러난다.
//
// 예외는 아직 어느 릴리스(태그)에도 들어가지 않은 리비전이다. 그 리비전의 CRD 를 받은 클러스터가 없으므로, 같은
// 릴리스로 나갈 스키마 변경은 리비전을 새로 올리지 않고 그 항목의 지문을 고쳐 한 리비전으로 묶는다(README 의
// Upgrading 항목도 하나로 묶는다). 리비전을 나눠 올리면 사용자가 거쳐 갈 수 없는 중간 리비전만 생긴다. 이 테스트는
// 태그를 모르므로 이 구분은 리뷰가 한다(git tag --contains 로 그 리비전을 올린 커밋이 릴리스됐는지 본다).
var schemaFingerprints = map[string]map[int]string{
	"octovault.it_octorepositories.yaml": {
		1: "c4855370901cff24e743b5f9272a927ad0abf7dadb816bd1828ccaf09cc7fbcf",
		2: "c4855370901cff24e743b5f9272a927ad0abf7dadb816bd1828ccaf09cc7fbcf",
		// status.lastHandledReconcileAt 추가, 쓰지 않던 status.lastCheckedTime 제거, phase enum
		3: "12d94554d59d767662dea0f4574efff640ff5b4d2825c97ecf55d15b37f144e9",
		// status.conditions listType=map(key type)
		4: "a95a2e9c83f32195093907b0404e8d524252c3ec9b1dc74fcecb8176006d73c6",
		// credentialsRef DNS-1123, owner 39자, 목록 maxItems, kubectl get 의 Ready, Reason 열
		5: "0793ed1ce31b6166924853974514ad8c514c31506ef4b297e84bd85f6afa0f9c",
	},
	"octovault.it_octovaults.yaml": {
		1: "21c67c2c6fac055396807c4ef3645bd0de844f7067e7502e8359fabcbc5b2fa3",
		// status.appliedDataHash 제거
		2: "2dd530cd6960cd6e84b80d1262e3465f2d98f5ac2c2fc426b3a4b454f9b42767",
		// status.lastHandledReconcileAt 추가, phase enum
		3: "90fd28af2757a8622056ff67416e007dcff41c4d30f443c5df84928ff3f3799c",
		// conditions listType=map, targetName DNS-1123, pollInterval 범위
		4: "23d66e6c154a1ccf9cd08147000ed6dd2dbeec429e42b0a9a1994f423e56a8bf",
		// octoRepositoryRef.name DNS-1123, repository owner 39자, kubectl get 의 Ready, Reason 열, -o wide 의 External 열
		5: "be837dadf96aa4390cfc8de1315dc5e76d598737bdbdca41733dc71e98c8e2e4",
	},
}

func TestSchemaRevision(t *testing.T) {
	for file, revisions := range schemaFingerprints {

		want, ok := revisions[SchemaRevision]
		require.True(t, ok, "%s: no fingerprint recorded for SchemaRevision %d", file, SchemaRevision)

		b, err := os.ReadFile(filepath.Join("..", "..", "config", "crd", "bases", file))
		require.NoError(t, err)

		var crd map[string]any
		require.NoError(t, yaml.Unmarshal(b, &crd))

		meta, _ := crd["metadata"].(map[string]any)
		annotations, _ := meta["annotations"].(map[string]any)
		assert.Equal(t, strconv.Itoa(SchemaRevision), annotations[SchemaRevisionAnnotation],
			"%s: the +kubebuilder:metadata:annotations marker must carry SchemaRevision", file)

		spec, _ := crd["spec"].(map[string]any)
		assert.Equal(t, want, fingerprint(t, spec["versions"]),
			"%s: the CRD schema changed. Bump SchemaRevision and both markers, then update schemaFingerprints", file)
	}
}

// fingerprint description 을 뺀 값의 sha256. 문구만 고친 것은 스키마 변경이 아니다.
func fingerprint(t *testing.T, v any) string {

	t.Helper()
	b, err := json.Marshal(withoutDescriptions(v)) // map 키는 정렬되어 직렬화된다.
	require.NoError(t, err)

	sum := sha256.Sum256(b)

	return hex.EncodeToString(sum[:])
}

func withoutDescriptions(v any) any {
	switch x := v.(type) {
	case map[string]any:

		out := make(map[string]any, len(x))
		for k, e := range x {
			if k == "description" {

				continue
			}

			out[k] = withoutDescriptions(e)
		}

		return out
	case []any:

		out := make([]any, len(x))
		for i, e := range x {

			out[i] = withoutDescriptions(e)
		}

		return out
	}

	return v
}
