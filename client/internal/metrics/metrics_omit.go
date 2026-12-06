//go:build !js && nb_omit_metrics

package metrics

import log "github.com/sirupsen/logrus"

// NewClientMetrics returns nil in builds made with nb_omit_metrics, as on
// WASM: no metrics are collected or pushed, and all ClientMetrics methods are
// nil-safe.
func NewClientMetrics(AgentInfo) *ClientMetrics {
	if IsMetricsPushEnabled() {
		log.Warnf("%s is set, but metrics are not available in this build (built with nb_omit_metrics)", EnvMetricsPushEnabled)
	}
	return nil
}
