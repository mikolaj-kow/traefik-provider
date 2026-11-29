package internal

import (
	"fmt"
	"log"
	"regexp"
	"strings"

	"github.com/traefik/genconf/dynamic"
)

const (
	policyOff     = "off"
	policyWarn    = "warn"
	policyEnforce = "enforce"

	// DefaultMaxRouters bounds one endpoint snapshot before any filtering.
	DefaultMaxRouters = 500
)

// Policy is the publication policy evaluated against every router of a leaf.
// It is optional: without a policy block the provider keeps its old behaviour.
//
//nolint:lll // The config tag pattern needs four keys on every field.
type Policy struct {
	Mode               string   `json:"mode"               yaml:"mode"               toml:"mode"               mapstructure:"mode"`
	AllowedHosts       []string `json:"allowedHosts"       yaml:"allowedHosts"       toml:"allowedHosts"       mapstructure:"allowedHosts"`
	AllowedHostRegexp  []string `json:"allowedHostRegexp"  yaml:"allowedHostRegexp"  toml:"allowedHostRegexp"  mapstructure:"allowedHostRegexp"`
	AllowedEntryPoints []string `json:"allowedEntryPoints" yaml:"allowedEntryPoints" toml:"allowedEntryPoints" mapstructure:"allowedEntryPoints"`
	RequireHost        *bool    `json:"requireHost"        yaml:"requireHost"        toml:"requireHost"        mapstructure:"requireHost"`
	MaxPriority        int      `json:"maxPriority"        yaml:"maxPriority"        toml:"maxPriority"        mapstructure:"maxPriority"`
	MaxRouters         int      `json:"maxRouters"         yaml:"maxRouters"         toml:"maxRouters"         mapstructure:"maxRouters"`
}

func (p *Policy) mode() string {
	if p == nil || p.Mode == "" {
		return policyOff
	}

	return p.Mode
}

func (p *Policy) hostRequired() bool {
	return p == nil || p.RequireHost == nil || *p.RequireHost
}

func (p *Policy) maxRouters() int {
	if p == nil || p.MaxRouters <= 0 {
		return DefaultMaxRouters
	}

	return p.MaxRouters
}

func validateAllowedHost(entry string) error {
	suffix := strings.TrimPrefix(entry, "*.")

	if !strings.ContainsAny(suffix, " \t\r\n/?:#@[\\]") {
		if _, err := ValidateEndpoint(suffix, 1); err == nil {
			return nil
		}
	}

	return fmt.Errorf("invalid allowedHosts entry %q", entry)
}

// ValidatePolicy checks an explicit policy block: modes are a fixed set, every
// allowedHostRegexp must compile now rather than fail closed at poll time.
func ValidatePolicy(p *Policy) error {
	if p == nil {
		return nil
	}

	switch p.Mode {
	case "", policyOff, policyWarn, policyEnforce:
	default:
		return fmt.Errorf("wrong policy mode %q", p.Mode)
	}

	if p.MaxPriority < 0 {
		return fmt.Errorf("wrong policy maxPriority: %d", p.MaxPriority)
	}

	if p.MaxRouters < 0 {
		return fmt.Errorf("wrong policy maxRouters: %d", p.MaxRouters)
	}

	for _, entry := range p.AllowedHosts {
		if err := validateAllowedHost(entry); err != nil {
			return err
		}
	}

	for _, pattern := range p.AllowedHostRegexp {
		if _, err := regexp.Compile(pattern); err != nil {
			return fmt.Errorf("invalid allowedHostRegexp %q: %w", pattern, err)
		}
	}

	return nil
}

// hostAllowedPoints checks the entryPoints of a router against the allow list.
// An empty list leaves entryPoints unrestricted.
func (p *Policy) entryPointsAllowed(item *dynamic.Router) bool {
	if p == nil || len(p.AllowedEntryPoints) == 0 {
		return true
	}

	for _, ep := range item.EntryPoints {
		allowed := false
		for _, candidate := range p.AllowedEntryPoints {
			if ep == candidate {
				allowed = true

				break
			}
		}
		if !allowed {
			return false
		}
	}

	return true
}

// rejectRouter returns a reason when the router must not be published, or an
// empty string when it passes. It is only meaningful when the policy is
// enabled; a nil policy keeps the previous behaviour.
func (p *Policy) rejectRouter(item *dynamic.Router) string {
	if p == nil || p.mode() == policyOff {
		return ""
	}

	if p.MaxPriority > 0 && item.Priority > p.MaxPriority {
		return fmt.Sprintf("priority %d exceeds maxPriority %d", item.Priority, p.MaxPriority)
	}

	if !p.entryPointsAllowed(item) {
		return fmt.Sprintf("entryPoints %v are not allowed", item.EntryPoints)
	}

	if err := checkRule(item.Rule, p); err != nil {
		return err.Error()
	}

	return ""
}

// snapshotRejected counts the source routers of one leaf snapshot. The whole
// snapshot is rejected instead of publishing a truncated configuration, and
// FetchRaw treats the endpoint as failed so the fail-safe keeps the last good
// configuration.
func (p *Policy) snapshotRejected(key string, res *dynamic.Configuration) error {
	if p == nil || p.mode() == policyOff {
		return nil
	}

	routers := 0
	if res != nil && res.HTTP != nil {
		routers = len(res.HTTP.Routers)
	}

	if routers <= p.maxRouters() {
		return nil
	}

	log.Printf(
		"WARN: endpoint %s snapshot rejected: %d routers exceed maxRouters %d",
		key,
		routers,
		p.maxRouters(),
	)

	return fmt.Errorf(
		"%w: too many routers from %s (%d > %d)",
		ErrPolicyRejected,
		key,
		routers,
		p.maxRouters(),
	)
}

// copyPolicy duplicates a policy block and validates it.
func copyPolicy(p *Policy) (*Policy, error) {
	if p == nil {
		return nil, nil
	}

	clone := *p
	if err := ValidatePolicy(&clone); err != nil {
		return nil, err
	}

	return &clone, nil
}
