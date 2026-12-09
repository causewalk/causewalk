package model

import (
	"fmt"
	"strings"
)

// ServiceID is a stable identifier: "<target>/<kind>/<name>",
// e.g. "prod-app/container/kfks-redis-1".
type ServiceID string

// NewServiceID builds a ServiceID after validating its parts.
func NewServiceID(target string, kind ServiceKind, name string) (ServiceID, error) {
	if err := ValidateName("target", target); err != nil {
		return "", err
	}
	if _, err := ParseServiceKind(string(kind)); err != nil {
		return "", err
	}
	if err := ValidateName("service", name); err != nil {
		return "", err
	}
	return ServiceID(target + "/" + string(kind) + "/" + name), nil
}

// MustServiceID is NewServiceID that panics on error. For tests and constants only.
func MustServiceID(target string, kind ServiceKind, name string) ServiceID {
	id, err := NewServiceID(target, kind, name)
	if err != nil {
		panic(err)
	}
	return id
}

// Parts splits the ID into target, kind and name.
func (id ServiceID) Parts() (target string, kind ServiceKind, name string, err error) {
	p := strings.Split(string(id), "/")
	if len(p) != 3 {
		return "", "", "", fmt.Errorf("invalid service id %q: want <target>/<kind>/<name>", id)
	}
	if _, err := NewServiceID(p[0], ServiceKind(p[1]), p[2]); err != nil {
		return "", "", "", fmt.Errorf("invalid service id %q: %w", id, err)
	}
	return p[0], ServiceKind(p[1]), p[2], nil
}

// Validate reports whether the ID is well formed.
func (id ServiceID) Validate() error {
	_, _, _, err := id.Parts()
	return err
}

// Service is a discovered component: a container, systemd unit, process or endpoint.
type Service struct {
	ID     ServiceID   `json:"id"`
	Target string      `json:"target"`
	Name   string      `json:"name"`
	Kind   ServiceKind `json:"kind"`
	// Type is the technology, e.g. "postgres", "redis", "spring-boot" or "unknown".
	Type       string     `json:"type"`
	TypeSource TypeSource `json:"type_source"`
	// Project and ComposeService come from Docker Compose labels, when present.
	Project        string            `json:"project,omitempty"`
	ComposeService string            `json:"compose_service,omitempty"`
	Image          string            `json:"image,omitempty"`
	Labels         map[string]string `json:"labels,omitempty"`
	// Meta holds provider-specific details. Always redacted before output.
	Meta map[string]any `json:"meta,omitempty"`
}
