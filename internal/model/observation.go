package model

import (
	"encoding/json"
	"fmt"
	"time"
)

// Observation is normalized data collected about a target or service at a point in time.
//
// Data is kept as raw JSON so that observations recorded from real systems can be
// replayed byte-for-byte in scenario tests and snapshots. Typed payloads are
// defined per Kind and decoded with Decode.
type Observation struct {
	// Service is empty for host-level observations.
	Service  ServiceID `json:"service,omitempty"`
	Target   string    `json:"target"`
	Provider string    `json:"provider"`
	// Kind names the payload type, e.g. "container.state", "container.logs", "host.disk".
	Kind string          `json:"kind"`
	At   time.Time       `json:"at"`
	Data json.RawMessage `json:"data"`
}

// NewObservation encodes payload into a new Observation.
func NewObservation(target, provider, kind string, svc ServiceID, at time.Time, payload any) (Observation, error) {
	data, err := json.Marshal(payload)
	if err != nil {
		return Observation{}, fmt.Errorf("encode %s observation: %w", kind, err)
	}
	return Observation{
		Service:  svc,
		Target:   target,
		Provider: provider,
		Kind:     kind,
		At:       at.UTC(),
		Data:     data,
	}, nil
}

// Decode unmarshals the payload into v.
func (o Observation) Decode(v any) error {
	if err := json.Unmarshal(o.Data, v); err != nil {
		return fmt.Errorf("decode %s observation: %w", o.Kind, err)
	}
	return nil
}
