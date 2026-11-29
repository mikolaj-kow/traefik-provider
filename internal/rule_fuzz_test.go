package internal

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// FuzzCheckRule asserts the rule parser never panics on arbitrary input and
// always fails closed: a parsed rule either passes the host conditions or the
// caller gets an error.
func FuzzCheckRule(f *testing.F) {
	seeds := []string{
		"Host(`app.example.com`)",
		"Host(`app.example.com`) && PathPrefix(`/x`)",
		"Host(`a.example.com`) || Host(`b.example.com`)",
		"!Host(`a.example.com`)",
		"((Host(`a.example.com`) && !Path(`/x`)) || Host(`leaf.local`))",
		"Host (`a.example.com`)",
		`Host("a.example.com")`,
		"Host(`a",
		"Host()",
		"Threshold(`1`)",
		"",
		"Host(`a`) && ",
		"||",
		"!!!",
		"Host(§)",
	}
	for _, seed := range seeds {
		f.Add(seed)
	}

	pol := policyHosts(policyEnforce, "*.example.com")
	off := policyHosts(policyOff)

	f.Fuzz(func(t *testing.T, rule string) {
		require.NotPanics(t, func() {
			err := checkRule(rule, pol)
			if err == nil {
				// A rule that passes the enforced policy is at least valid
				// syntax, so the disabled policy must accept it too.
				require.NoError(t, checkRule(rule, off))
			}
		})
	})
}
