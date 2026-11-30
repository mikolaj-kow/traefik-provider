package internal

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
)

var (
	ErrPinMismatch = errors.New("certificate pin mismatch")

	// errOneTrustAnchor is the S6b startup rule: a sha256 pin replaces the
	// CA chain check, so the two must never be configured together.
	errOneTrustAnchor = errors.New(
		"tls: pinSha256 and ca/caFile are mutually exclusive: configure exactly one trust anchor",
	)
)

// TLS configures the identity of a leaf. ignoreInsecure stays as a legacy
// alias of insecureSkipVerify. Secrets can come from files or the environment;
// no value is ever included in an error or a log line.
//
//nolint:lll // The config tag pattern needs four keys on every field.
type TLS struct {
	IgnoreInsecure     bool   `json:"ignoreInsecure"     yaml:"ignoreInsecure"     toml:"ignoreInsecure"     mapstructure:"ignoreInsecure"`
	InsecureSkipVerify bool   `json:"insecureSkipVerify" yaml:"insecureSkipVerify" toml:"insecureSkipVerify" mapstructure:"insecureSkipVerify"`
	PinSha256          string `json:"pinSha256"          yaml:"pinSha256"          toml:"pinSha256"          mapstructure:"pinSha256"`
	CA                 string `json:"ca"                 yaml:"ca"                 toml:"ca"                 mapstructure:"ca"`
	CAFile             string `json:"caFile"             yaml:"caFile"             toml:"caFile"             mapstructure:"caFile"`
	ServerName         string `json:"serverName"         yaml:"serverName"         toml:"serverName"         mapstructure:"serverName"`
	Cert               string `json:"cert"               yaml:"cert"               toml:"cert"               mapstructure:"cert"`
	CertFile           string `json:"certFile"           yaml:"certFile"           toml:"certFile"           mapstructure:"certFile"`
	CertEnv            string `json:"certEnv"            yaml:"certEnv"            toml:"certEnv"            mapstructure:"certEnv"`
	Key                string `json:"key"                yaml:"key"                toml:"key"                mapstructure:"key"`
	KeyFile            string `json:"keyFile"            yaml:"keyFile"            toml:"keyFile"            mapstructure:"keyFile"`
	KeyEnv             string `json:"keyEnv"             yaml:"keyEnv"             toml:"keyEnv"             mapstructure:"keyEnv"`
}

func (t *TLS) insecure() bool {
	return t != nil && (t.IgnoreInsecure || t.InsecureSkipVerify)
}

// ignoresCA reports a block that names a trust anchor (ca or caFile) while
// insecureSkipVerify/ignoreInsecure is set: InsecureSkipVerify skips the
// verification that would consult RootCAs, so the CA is silently demoted to
// a no-op. Unlike the pin + CA mixture this is not refused at startup; it is
// only reported, because it is insecure rather than invalid and existing
// configurations rely on it starting.
func (t *TLS) ignoresCA() bool {
	return t != nil && t.insecure() && (t.CA != "" || t.CAFile != "")
}

// ValidateTLS checks a TLS block without ever quoting a secret value.
func ValidateTLS(t *TLS) error {
	if t == nil {
		return nil
	}

	if t.IgnoreInsecure && t.InsecureSkipVerify {
		return errors.New("tls: ignoreInsecure conflicts with insecureSkipVerify")
	}

	if t.PinSha256 != "" {
		matched, err := regexp.MatchString(`^[0-9a-fA-F]{64}$`, t.PinSha256)
		if err != nil || !matched {
			return errors.New("tls: pinSha256 must be 64 hexadecimal characters")
		}
	}

	// One trust anchor per endpoint: the pin replaces the CA chain check
	// (it even sets InsecureSkipVerify internally), so combining them would
	// silently demote the configured CA to a no-op. That ambiguity is a
	// startup error instead.
	if t.PinSha256 != "" && (t.CA != "" || t.CAFile != "") {
		return errOneTrustAnchor
	}

	if t.CA != "" && t.CAFile != "" {
		return errors.New("tls: ca and caFile are mutually exclusive")
	}

	if countSet(t.Cert, t.CertFile, t.CertEnv) > 1 {
		return errors.New("tls: cert, certFile and certEnv are mutually exclusive")
	}
	if countSet(t.Key, t.KeyFile, t.KeyEnv) > 1 {
		return errors.New("tls: key, keyFile and keyEnv are mutually exclusive")
	}
	if (countSet(t.Cert, t.CertFile, t.CertEnv) == 0) != (countSet(t.Key, t.KeyFile, t.KeyEnv) == 0) {
		return errors.New("tls: cert and key must be configured together")
	}

	return nil
}

func countSet(values ...string) int {
	count := 0
	for _, value := range values {
		if value != "" {
			count++
		}
	}

	return count
}

func readTLSValue(inline, file, env string) (string, error) {
	switch {
	case inline != "":
		return inline, nil
	case file != "":
		data, err := os.ReadFile(
			file,
		) // #nosec G304 -- path comes from explicit operator configuration.
		if err != nil {
			return "", fmt.Errorf("could not read configured file: %w", err)
		}

		return string(data), nil
	case env != "":
		return secretFromEnv(env)
	default:
		return "", nil
	}
}

// buildTLSConfig clones the settings of the default transport and adds the
// trusted CA, the client certificate and the optional certificate pin.
func buildTLSConfig(t *TLS) (*tls.Config, error) {
	if t == nil {
		return nil, nil
	}

	base := http.DefaultTransport.(*http.Transport).Clone()
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if base.TLSClientConfig != nil {
		cfg.NextProtos = append([]string(nil), base.TLSClientConfig.NextProtos...)
	}
	cfg.InsecureSkipVerify = t.insecure() // #nosec G402 -- pin or explicit operator opt-in
	cfg.ServerName = t.ServerName

	// One trust anchor per endpoint: with a CA configured the pin would
	// silently replace chain verification further down, so refuse the
	// mixture before any file is read. ValidateTLS reports the same
	// conflict for operator configuration; this guard protects direct
	// callers.
	if t.PinSha256 != "" && (t.CA != "" || t.CAFile != "") {
		return nil, errOneTrustAnchor
	}

	caPEM := t.CA
	if t.CAFile != "" {
		var err error
		if caPEM, err = readTLSValue("", t.CAFile, ""); err != nil {
			return nil, fmt.Errorf("tls: could not load CA: %w", err)
		}
	}
	if caPEM != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(caPEM)) {
			return nil, errors.New("tls: could not parse CA certificate")
		}
		cfg.RootCAs = pool
	}

	certPEM, err := readTLSValue(t.Cert, t.CertFile, t.CertEnv)
	if err != nil {
		return nil, fmt.Errorf("tls: could not load client certificate: %w", err)
	}
	keyPEM, err := readTLSValue(t.Key, t.KeyFile, t.KeyEnv)
	if err != nil {
		return nil, fmt.Errorf("tls: could not load client key: %w", err)
	}
	if certPEM != "" {
		pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
		if err != nil {
			return nil, errors.New("tls: invalid client certificate or key")
		}
		cfg.Certificates = []tls.Certificate{pair}
	}

	if t.PinSha256 != "" {
		applyPin(cfg, t.PinSha256)
	}

	return cfg, nil
}

// applyPin makes the sha256 pin of the leaf certificate the only trust
// check: it replaces chain verification entirely, which is why a pin
// combined with a CA is refused before this point.
func applyPin(cfg *tls.Config, pin string) {
	expected, _ := hex.DecodeString(pin)
	cfg.InsecureSkipVerify = true // the pin replaces chain verification
	cfg.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 {
			return ErrPinMismatch
		}
		sum := sha256.Sum256(state.PeerCertificates[0].Raw)
		if !hmac.Equal(sum[:], expected) {
			return ErrPinMismatch
		}

		return nil
	}
}
