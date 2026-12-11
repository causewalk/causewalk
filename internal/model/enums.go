package model

import (
	"fmt"
	"slices"
)

// enumValue is implemented by every string enum in this package.
type enumValue interface {
	~string
}

// parseEnum validates s against the allowed values of an enum type.
func parseEnum[T enumValue](kind string, s string, allowed []T) (T, error) {
	v := T(s)
	if slices.Contains(allowed, v) {
		return v, nil
	}
	return "", fmt.Errorf("invalid %s %q (allowed: %v)", kind, s, allowed)
}

// Severity is how bad a finding is. Ordered: info < warning < error < critical.
type Severity string

// Severities, lowest first.
const (
	SeverityInfo     Severity = "info"
	SeverityWarning  Severity = "warning"
	SeverityError    Severity = "error"
	SeverityCritical Severity = "critical"
)

// Severities lists all severities in ascending order.
var Severities = []Severity{SeverityInfo, SeverityWarning, SeverityError, SeverityCritical}

// ParseSeverity parses a severity name.
func ParseSeverity(s string) (Severity, error) { return parseEnum("severity", s, Severities) }

// Rank returns the ordinal of s (info = 0), or -1 if s is not valid.
func (s Severity) Rank() int { return slices.Index(Severities, s) }

// AtLeast reports whether s is at least as severe as min.
func (s Severity) AtLeast(min Severity) bool { return s.Rank() >= min.Rank() && s.Rank() >= 0 }

// UnmarshalText implements encoding.TextUnmarshaler with validation.
func (s *Severity) UnmarshalText(b []byte) error {
	v, err := ParseSeverity(string(b))
	*s = v
	return err
}

// Confidence expresses how sure Causewalk is about a finding or an edge.
type Confidence string

// Confidence levels, lowest first.
const (
	ConfidenceLow    Confidence = "low"
	ConfidenceMedium Confidence = "medium"
	ConfidenceHigh   Confidence = "high"
)

// Confidences lists all confidence levels in ascending order.
var Confidences = []Confidence{ConfidenceLow, ConfidenceMedium, ConfidenceHigh}

// ParseConfidence parses a confidence level.
func ParseConfidence(s string) (Confidence, error) { return parseEnum("confidence", s, Confidences) }

// Rank returns the ordinal of c (low = 0), or -1 if c is not valid.
func (c Confidence) Rank() int { return slices.Index(Confidences, c) }

// UnmarshalText implements encoding.TextUnmarshaler with validation.
func (c *Confidence) UnmarshalText(b []byte) error {
	v, err := ParseConfidence(string(b))
	*c = v
	return err
}

// ServiceKind is what a service physically is.
type ServiceKind string

// Service kinds.
const (
	KindContainer ServiceKind = "container"
	KindSystemd   ServiceKind = "systemd"
	KindProcess   ServiceKind = "process"
	KindEndpoint  ServiceKind = "endpoint"
	// KindHost is the machine itself; host-level findings (disk, memory) attach to it.
	KindHost ServiceKind = "host"
	// KindWorkload is a Kubernetes workload (Deployment, StatefulSet,
	// DaemonSet, Job or bare Pod); its name is "<namespace>.<name>".
	KindWorkload ServiceKind = "workload"
)

// ServiceKinds lists all service kinds.
var ServiceKinds = []ServiceKind{KindContainer, KindSystemd, KindProcess, KindEndpoint, KindHost, KindWorkload}

// ParseServiceKind parses a service kind.
func ParseServiceKind(s string) (ServiceKind, error) {
	return parseEnum("service kind", s, ServiceKinds)
}

// UnmarshalText implements encoding.TextUnmarshaler with validation.
func (k *ServiceKind) UnmarshalText(b []byte) error {
	v, err := ParseServiceKind(string(b))
	*k = v
	return err
}

// TypeSource records how a service's technology type was determined.
type TypeSource string

// Type sources, in precedence order (see ARCHITECTURE.md §4).
const (
	TypeFromLabel     TypeSource = "label"
	TypeFromUser      TypeSource = "user"
	TypeFromImage     TypeSource = "image"
	TypeFromHeuristic TypeSource = "heuristic"
	TypeUnknown       TypeSource = "unknown"
)

// TypeSources lists all type sources in precedence order.
var TypeSources = []TypeSource{TypeFromLabel, TypeFromUser, TypeFromImage, TypeFromHeuristic, TypeUnknown}

// ParseTypeSource parses a type source.
func ParseTypeSource(s string) (TypeSource, error) { return parseEnum("type source", s, TypeSources) }

// UnmarshalText implements encoding.TextUnmarshaler with validation.
func (t *TypeSource) UnmarshalText(b []byte) error {
	v, err := ParseTypeSource(string(b))
	*t = v
	return err
}

// EdgeSource records where a dependency edge came from.
type EdgeSource string

// Edge sources.
const (
	EdgeFromUser             EdgeSource = "user"
	EdgeFromLabel            EdgeSource = "label"
	EdgeFromComposeDependsOn EdgeSource = "compose_depends_on"
	EdgeFromNginxUpstream    EdgeSource = "nginx_upstream"
	EdgeFromEnvVar           EdgeSource = "env_var"
	EdgeFromTCPObserved      EdgeSource = "tcp_observed"
	EdgeFromNetwork          EdgeSource = "network"
)

// EdgeSources lists all edge sources.
var EdgeSources = []EdgeSource{
	EdgeFromUser, EdgeFromLabel, EdgeFromComposeDependsOn, EdgeFromNginxUpstream,
	EdgeFromEnvVar, EdgeFromTCPObserved, EdgeFromNetwork,
}

// ParseEdgeSource parses an edge source.
func ParseEdgeSource(s string) (EdgeSource, error) { return parseEnum("edge source", s, EdgeSources) }

// DefaultConfidence is the confidence an edge from this source gets (ARCHITECTURE.md §6).
func (e EdgeSource) DefaultConfidence() Confidence {
	switch e {
	case EdgeFromUser, EdgeFromLabel, EdgeFromComposeDependsOn, EdgeFromNginxUpstream:
		return ConfidenceHigh
	case EdgeFromEnvVar, EdgeFromTCPObserved:
		return ConfidenceMedium
	default:
		return ConfidenceLow
	}
}

// UnmarshalText implements encoding.TextUnmarshaler with validation.
func (e *EdgeSource) UnmarshalText(b []byte) error {
	v, err := ParseEdgeSource(string(b))
	*e = v
	return err
}

// ConnectionType is how Causewalk reaches a target.
type ConnectionType string

// Connection types.
const (
	ConnLocal         ConnectionType = "local"
	ConnSSH           ConnectionType = "ssh"
	ConnDockerContext ConnectionType = "docker-context"
)

// ConnectionTypes lists all connection types.
var ConnectionTypes = []ConnectionType{ConnLocal, ConnSSH, ConnDockerContext}

// ParseConnectionType parses a connection type.
func ParseConnectionType(s string) (ConnectionType, error) {
	return parseEnum("connection type", s, ConnectionTypes)
}

// UnmarshalText implements encoding.TextUnmarshaler with validation.
func (c *ConnectionType) UnmarshalText(b []byte) error {
	v, err := ParseConnectionType(string(b))
	*c = v
	return err
}

// Role tells correlation whether a finding is typically a cause or a symptom.
type Role string

// Roles.
const (
	RoleCause   Role = "cause"
	RoleSymptom Role = "symptom"
	RoleEither  Role = "either"
)

// Roles lists all roles.
var Roles = []Role{RoleCause, RoleSymptom, RoleEither}

// ParseRole parses a role.
func ParseRole(s string) (Role, error) { return parseEnum("role", s, Roles) }

// UnmarshalText implements encoding.TextUnmarshaler with validation.
func (r *Role) UnmarshalText(b []byte) error {
	v, err := ParseRole(string(b))
	*r = v
	return err
}

// LinkKind is why correlation linked a finding to a finding that likely explains it.
type LinkKind string

// Link kinds.
const (
	// LinkSameService: a role=cause finding on the same service.
	LinkSameService LinkKind = "same_service"
	// LinkDependency: a failing dependency, along a dependency edge.
	LinkDependency LinkKind = "dependency"
	// LinkHost: a host-level problem on the same target that began just before.
	LinkHost LinkKind = "host"
)

// LinkKinds lists all link kinds.
var LinkKinds = []LinkKind{LinkSameService, LinkDependency, LinkHost}

// ParseLinkKind parses a link kind.
func ParseLinkKind(s string) (LinkKind, error) { return parseEnum("link kind", s, LinkKinds) }

// UnmarshalText implements encoding.TextUnmarshaler with validation.
func (k *LinkKind) UnmarshalText(b []byte) error {
	v, err := ParseLinkKind(string(b))
	*k = v
	return err
}
