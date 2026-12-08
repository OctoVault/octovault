package v1alpha1

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// 두 status 가 함께 갖는 필드는 ReconcileStatus 에만 있다. inline 으로 넣으므로 직렬화된 키는 필드를 status 마다
// 따로 적었을 때와 같다(CRD 스키마가 같다는 것은 TestSchemaRevision 이 본다).
func TestReconcileStatus_InlineKeepsTheWireFormat(t *testing.T) {

	common := ReconcileStatus{
		Message:                "m",
		Conditions:             []metav1.Condition{{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Synced"}},
		LastHandledReconcileAt: "t",
	}

	for name, status := range map[string]any{
		"OctoVault":      OctoVaultStatus{ObservedGeneration: 2, Phase: OVPhaseSynced, ReconcileStatus: common},
		"OctoRepository": OctoRepositoryStatus{ObservedGeneration: 2, Phase: OctoRepoPhaseSynced, ReconcileStatus: common},
	} {

		b, err := json.Marshal(status)
		require.NoError(t, err, name)

		var got map[string]any
		require.NoError(t, json.Unmarshal(b, &got), name)
		assert.Equal(t, "m", got["message"], name)
		assert.Equal(t, "t", got["lastHandledReconcileAt"], name)
		assert.Len(t, got["conditions"], 1, name)
		assert.EqualValues(t, 2, got["observedGeneration"], name)
		assert.Equal(t, "Synced", got["phase"], name)
		assert.NotContains(t, got, "ReconcileStatus", "%s: the shared fields are inlined, not nested", name)
	}
}
