package governance

// eventSchema preserves historical bytes while giving refresh attempts and
// their completion/recovery records an explicit new interpretation.
func (m *Monitor) eventSchema(e MonitorEvent) string {
	if m.state.initialInstallationEvents || e.Attempt != nil && e.Attempt.CompletedOnly {
		return InitialInstallationEventSchema
	}
	if m.state.installationEvents || e.Attempt != nil && e.Attempt.Installation {
		return InstallationEventSchema
	}
	if e.PolicySupersede != nil {
		return PolicySupersedeEventSchema
	}
	if e.Attempt != nil && e.Attempt.RegistryRequired || m.state.pending != nil && m.state.pending.RegistryRequired && (e.Outcome != nil || e.Resolution != nil) {
		return RegistryEventSchema
	}
	if e.Attempt != nil && e.Attempt.PolicyRefresh ||
		m.state.pending != nil && m.state.pending.PolicyRefresh && (e.Outcome != nil || e.Resolution != nil) ||
		m.state.policyReady != nil && m.state.policyReady.Attempt != nil && m.state.policyReady.Attempt.PolicyRefresh && (e.PolicyActivate != nil || e.PolicyRetry) {
		return PolicyRefreshEventSchema
	}
	if e.PolicyActivate != nil || e.PolicyRetry || e.Attempt != nil && e.Attempt.PolicyCandidate != nil {
		return PolicyEventSchema
	}
	if e.ProfileChange != nil {
		return ProfileEventSchema
	}
	if e.Rotation != nil {
		return RotationEventSchema
	}
	return EventSchema
}
