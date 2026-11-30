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

const noEntryPointsReason = "router without entryPoints; allowedEntryPoints set"

// hostAllowedPoints checks the entryPoints of a router against the allow list.
// An empty list leaves entryPoints unrestricted. A router without entryPoints
// is served by every entry point of the instance that hosts it, so it can
// never satisfy an allow list: it is rejected instead of slipping through an
// empty loop.
func (p *Policy) entryPointsAllowed(item *dynamic.Router) bool {
	if p == nil || len(p.AllowedEntryPoints) == 0 {
		return true
	}

	if len(item.EntryPoints) == 0 {
		return false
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

// effectivePriority is the priority Traefik gives a router: the explicit
// value when it is set, otherwise the length of the rule (the longer rule
// wins). maxPriority has to be compared against this value, not against the
// raw field, or every router that relies on the default would go unchecked.
func effectivePriority(item *dynamic.Router) int {
	if item.Priority != 0 {
		return item.Priority
	}

	return len(item.Rule)
}

// priorityReason reports a router whose effective priority is above
// maxPriority, or an empty string. A maxPriority of 0 disables the check.
func (p *Policy) priorityReason(item *dynamic.Router) string {
	if p.MaxPriority <= 0 {
		return ""
	}

	priority := effectivePriority(item)
	if priority <= p.MaxPriority {
		return ""
	}
	if item.Priority == 0 {
		return fmt.Sprintf(
			"priority %d (rule length, no explicit priority) exceeds maxPriority %d",
			priority,
			p.MaxPriority,
		)
	}

	return fmt.Sprintf("priority %d exceeds maxPriority %d", priority, p.MaxPriority)
}

// rejectRouter returns a reason when the router must not be published, or an
// empty string when it passes. It is only meaningful when the policy is
// enabled; a nil policy keeps the previous behaviour. Every leaf-controlled
// value quoted in a reason is formatted with %q: the reason reaches the log
// through %s, and a raw newline in an entry point name would forge a line.
func (p *Policy) rejectRouter(item *dynamic.Router) string {
	if p == nil || p.mode() == policyOff {
		return ""
	}

	if reason := p.priorityReason(item); reason != "" {
		return reason
	}

	if !p.entryPointsAllowed(item) {
		if len(item.EntryPoints) == 0 {
			return noEntryPointsReason
		}

		return fmt.Sprintf("entryPoints %q are not allowed", item.EntryPoints)
	}

	if err := checkRule(item.Rule, p); err != nil {
		return err.Error()
	}

	return ""
}

// snapshotRejected counts the source routers of one leaf snapshot against
// maxRouters. The whole snapshot is rejected instead of publishing a
// truncated configuration, and FetchRaw treats the endpoint as failed so the
// fail-safe keeps the last good configuration.
//
// Routers whose bare name ends in @internal are not counted (N2): the plugin
// skips them unconditionally (api@internal, noop@internal, ping@internal),
// so an honest leaf carrying many of them must not lose its whole snapshot
// at the next upgrade. Routers the policy would filter DO count: the plugin
// still processes them.
//
// The limit holds in EVERY policy mode, including off and a missing policy
// block: it bounds what one leaf can push into the hub's memory and routing
// table, which does not depend on whether the operator filters by host.
//
// The WARN goes through the endpoint's warn dedupe (N3): a snapshot that
// stays over the limit would otherwise repeat the same line on every poll.
// warns is the endpoint's warnDedupe, as held by the polling client; the
// dedupe key is pruned by the next accepted snapshot, which re-arms the
// warning (see warnDedupe.prune in prepareResponseWithStats). A nil warns
// keeps the old unconditional logging for direct policy checks.
func (p *Policy) snapshotRejected(
	key string,
	res *dynamic.Configuration,
	warns *warnDedupe,
) error {
	routers := countedSnapshotRouters(res)
	limit := p.maxRouters()

	if routers <= limit {
		return nil
	}

	if warns != nil {
		warns.once(
			nil,
			"snapshot-rejected:"+key,
			"endpoint %s snapshot rejected: %d routers exceed maxRouters %d",
			key,
			routers,
			limit,
		)
	} else {
		log.Printf(
			"WARN: endpoint %s snapshot rejected: %d routers exceed maxRouters %d",
			key,
			routers,
			limit,
		)
	}

	return fmt.Errorf(
		"%w: too many routers from %s (%d > %d)",
		ErrPolicyRejected,
		key,
		routers,
		limit,
	)
}

// countedSnapshotRouters counts the routers of a snapshot against maxRouters:
// everything except the @internal routers the plugin skips unconditionally.
func countedSnapshotRouters(res *dynamic.Configuration) int {
	if res == nil || res.HTTP == nil {
		return 0
	}

	routers := 0
	for name := range res.HTTP.Routers {
		if strings.HasSuffix(name, "@internal") {
			continue
		}
		routers++
	}

	return routers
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
