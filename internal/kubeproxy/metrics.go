package kubeproxy

// Metrics owns kubeproxy-local telemetry. Its canonical instruments and
// registry-backed observations are added with the request/lifecycle wiring.
type Metrics struct{}

// NewMetrics constructs kubeproxy telemetry after the service MeterProvider is
// installed. The session registry is the authoritative current-state source.
func NewMetrics(_ *SessionRegistry) (*Metrics, error) {
	return &Metrics{}, nil
}

// Close releases observable registrations before provider shutdown.
func (m *Metrics) Close() error {
	return nil
}
