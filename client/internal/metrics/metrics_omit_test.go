//go:build !js && nb_omit_metrics

package metrics

import "testing"

func TestNewClientMetricsOmitted(t *testing.T) {
	m := NewClientMetrics(AgentInfo{})
	if m != nil {
		t.Fatalf("got %v, want nil", m)
	}
	// The nil instance must accept every call the engine makes.
	m.RecordSyncDuration(t.Context(), 0)
	m.UpdatePushFromMgm(t.Context(), true)
	m.StopPush()
}
