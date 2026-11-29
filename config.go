package traefik_provider

import (
	"errors"
	"fmt"
	"time"

	"github.com/mikolaj-kow/traefik-provider/internal"
)

// TLS is the public counterpart of internal.TLS. It is optional so existing
// configurations (without a tls block) keep working unchanged.
//
//nolint:lll // The public tag pattern needs four keys on every field.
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

type Basic struct {
	Username    string `json:"username"    yaml:"username"    toml:"username"    mapstructure:"username"`
	Password    string `json:"password"    yaml:"password"    toml:"password"    mapstructure:"password"`
	PasswordEnv string `json:"passwordEnv" yaml:"passwordEnv" toml:"passwordEnv" mapstructure:"passwordEnv"`
}

type Bearer struct {
	Token    string `json:"token"    yaml:"token"    toml:"token"    mapstructure:"token"`
	TokenEnv string `json:"tokenEnv" yaml:"tokenEnv" toml:"tokenEnv" mapstructure:"tokenEnv"`
}

type Header struct {
	Name     string `json:"name"     yaml:"name"     toml:"name"     mapstructure:"name"`
	Value    string `json:"value"    yaml:"value"    toml:"value"    mapstructure:"value"`
	ValueEnv string `json:"valueEnv" yaml:"valueEnv" toml:"valueEnv" mapstructure:"valueEnv"`
}

type Auth struct {
	Basic  *Basic  `json:"basic"  yaml:"basic"  toml:"basic"  mapstructure:"basic"`
	Bearer *Bearer `json:"bearer" yaml:"bearer" toml:"bearer" mapstructure:"bearer"`
	Header *Header `json:"header" yaml:"header" toml:"header" mapstructure:"header"`
}

type Endpoint struct {
	Host   string  `json:"host"    yaml:"host"    toml:"host"    mapstructure:"host"`
	API    int     `json:"apiPort" yaml:"apiPort" toml:"apiPort" mapstructure:"apiPort"`
	WEB    int     `json:"webPort" yaml:"webPort" toml:"webPort" mapstructure:"webPort"`
	TLS    *TLS    `json:"tls"     yaml:"tls"     toml:"tls"     mapstructure:"tls"`
	Auth   *Auth   `json:"auth"    yaml:"auth"    toml:"auth"    mapstructure:"auth"`
	Policy *Policy `json:"policy"  yaml:"policy"  toml:"policy"  mapstructure:"policy"`
}

// Policy is the public counterpart of internal.Policy. Without the block the
// provider keeps its previous behaviour: everything from a leaf is published.
//
//nolint:lll // The public tag pattern needs four keys on every field.
type Policy struct {
	Mode               string   `json:"mode"               yaml:"mode"               toml:"mode"               mapstructure:"mode"`
	AllowedHosts       []string `json:"allowedHosts"       yaml:"allowedHosts"       toml:"allowedHosts"       mapstructure:"allowedHosts"`
	AllowedHostRegexp  []string `json:"allowedHostRegexp"  yaml:"allowedHostRegexp"  toml:"allowedHostRegexp"  mapstructure:"allowedHostRegexp"`
	AllowedEntryPoints []string `json:"allowedEntryPoints" yaml:"allowedEntryPoints" toml:"allowedEntryPoints" mapstructure:"allowedEntryPoints"`
	RequireHost        *bool    `json:"requireHost"        yaml:"requireHost"        toml:"requireHost"        mapstructure:"requireHost"`
	MaxPriority        int      `json:"maxPriority"        yaml:"maxPriority"        toml:"maxPriority"        mapstructure:"maxPriority"`
	MaxRouters         int      `json:"maxRouters"         yaml:"maxRouters"         toml:"maxRouters"         mapstructure:"maxRouters"`
}

//nolint:lll // The public tag pattern needs four keys on every field.
type Config struct {
	ConnTimeout            string     `json:"connTimeout"            yaml:"connTimeout"            toml:"connTimeout"            mapstructure:"connTimeout"`
	PollInterval           string     `json:"pollInterval"           yaml:"pollInterval"           toml:"pollInterval"           mapstructure:"pollInterval"`
	MaxResponseBytes       int        `json:"maxResponseBytes"       yaml:"maxResponseBytes"       toml:"maxResponseBytes"       mapstructure:"maxResponseBytes"`
	MaxRedirects           *int       `json:"maxRedirects"           yaml:"maxRedirects"           toml:"maxRedirects"           mapstructure:"maxRedirects"`
	PassthroughMiddlewares []string   `json:"passthroughMiddlewares" yaml:"passthroughMiddlewares" toml:"passthroughMiddlewares" mapstructure:"passthroughMiddlewares"`
	Policy                 *Policy    `json:"policy"                 yaml:"policy"                 toml:"policy"                 mapstructure:"policy"`
	TLS                    *TLS       `json:"tls"                    yaml:"tls"                    toml:"tls"                    mapstructure:"tls"`
	Auth                   *Auth      `json:"auth"                   yaml:"auth"                   toml:"auth"                   mapstructure:"auth"`
	Endpoints              []Endpoint `json:"endpoints"              yaml:"endpoints"              toml:"endpoints"              mapstructure:"endpoints"`
	TLSResolver            *string    `json:"tlsResolver"            yaml:"tlsResolver"            toml:"tlsResolver"            mapstructure:"tlsResolver"`
	SecureEntryPoints      []string   `json:"secureEntryPoints"      yaml:"secureEntryPoints"      toml:"secureEntryPoints"      mapstructure:"secureEntryPoints"`
	StaleTimeout           string     `json:"staleTimeout"           yaml:"staleTimeout"           toml:"staleTimeout"           mapstructure:"staleTimeout"`

	*internal.Config `mapstructure:"-"`
}

func CreateConfig() *Config { return new(Config) }

func (c *Config) applyOptionDefaults() error {
	if c.MaxResponseBytes == 0 {
		c.MaxResponseBytes = internal.DefaultMaxResponseBytes
	}

	if c.MaxRedirects == nil {
		redirects := internal.DefaultMaxRedirects
		c.MaxRedirects = &redirects
	}

	return internal.ValidateOptions(c.MaxResponseBytes, *c.MaxRedirects)
}

func (c *Config) validateTLSAndAuth() error {
	if err := internal.ValidateTLS(convertTLS(c.TLS)); err != nil {
		return fmt.Errorf("invalid tls: %w", err)
	}

	if err := internal.ValidateAuth(convertAuth(c.Auth)); err != nil {
		return fmt.Errorf("invalid auth: %w", err)
	}

	return nil
}

func (c *Config) parseDurations() error {
	var err error
	if c.Config.ConnTimeout, err = time.ParseDuration(c.ConnTimeout); err != nil {
		return fmt.Errorf("wrong connection timeout(%q): %w", c.ConnTimeout, err)
	}

	if c.Config.PollInterval, err = time.ParseDuration(c.PollInterval); err != nil {
		return fmt.Errorf("wrong poll interval(%q): %w", c.PollInterval, err)
	}

	if c.Config.ConnTimeout < internal.MinConnTimeout {
		return fmt.Errorf("wrong connection timeout(%q): too short", c.ConnTimeout)
	}

	if c.Config.PollInterval < internal.MinPollInterval {
		return fmt.Errorf("wrong poll interval(%q): too short", c.PollInterval)
	}

	if c.StaleTimeout != "" {
		if c.Config.StaleTimeout, err = time.ParseDuration(c.StaleTimeout); err != nil {
			return fmt.Errorf("wrong stale timeout(%q): %w", c.StaleTimeout, err)
		}
	}

	return nil
}

func (c *Config) validate() error {
	if c == nil {
		return errors.New("empty config")
	}

	c.Config = new(internal.Config)

	if err := c.parseDurations(); err != nil {
		return err
	}

	if err := c.applyOptionDefaults(); err != nil {
		return err
	}

	if err := internal.ValidateMiddlewareTypes(c.PassthroughMiddlewares); err != nil {
		return err
	}

	if err := internal.ValidateSecureEntryPoints(c.SecureEntryPoints, c.TLSResolver); err != nil {
		return err
	}

	if err := internal.ValidatePolicy(convertPolicy(c.Policy)); err != nil {
		return fmt.Errorf("invalid policy: %w", err)
	}

	if err := c.validateTLSAndAuth(); err != nil {
		return err
	}

	c.Config.MaxResponseBytes = c.MaxResponseBytes
	c.Config.MaxRedirects = c.MaxRedirects
	if len(c.PassthroughMiddlewares) > 0 {
		c.Config.PassthroughMiddlewares = append([]string(nil), c.PassthroughMiddlewares...)
	}

	if err := c.convertEndpoints(); err != nil {
		return err
	}

	if c.Policy != nil {
		c.Config.Policy = convertPolicy(c.Policy)
	}
	if c.TLS != nil {
		c.Config.TLS = convertTLS(c.TLS)
	}
	if c.Auth != nil {
		c.Config.Auth = convertAuth(c.Auth)
	}

	if c.TLSResolver != nil {
		c.Config.TLSResolver = c.TLSResolver
	}
	if len(c.SecureEntryPoints) > 0 {
		c.Config.SecureEntryPoints = append([]string(nil), c.SecureEntryPoints...)
	}

	return c.Validate()
}

// convertEndpoints validates the public endpoint list and copies it into the
// internal configuration.
func (c *Config) convertEndpoints() error {
	if len(c.Endpoints) == 0 {
		return fmt.Errorf("empty endpoints: %d", len(c.Endpoints))
	}
	if len(c.Endpoints) > internal.MaxEndpoints {
		return fmt.Errorf("too many endpoints: %d", len(c.Endpoints))
	}

	seen := make(map[string]struct{}, len(c.Endpoints))
	for i, endpoint := range c.Endpoints {
		if err := validatePublicEndpoint(i, endpoint, seen); err != nil {
			return err
		}

		c.Config.Endpoints = append(c.Config.Endpoints, internal.Endpoint{
			Host:   endpoint.Host,
			API:    endpoint.API,
			WEB:    endpoint.WEB,
			Policy: convertPolicy(endpoint.Policy),
			TLS:    convertTLS(endpoint.TLS),
			Auth:   convertAuth(endpoint.Auth),
		})
	}

	return nil
}

func validatePublicEndpoint(i int, endpoint Endpoint, seen map[string]struct{}) error {
	if endpoint.Host == "" {
		return fmt.Errorf("empty #%d endpoint host", i)
	}

	if endpoint.API <= 0 {
		return fmt.Errorf("empty #%d endpoint apiPort: %d", i, endpoint.API)
	}
	if endpoint.API > 65535 {
		return fmt.Errorf("invalid #%d endpoint apiPort: %d", i, endpoint.API)
	}

	if endpoint.WEB <= 0 {
		return fmt.Errorf("empty #%d endpoint webPort: %d", i, endpoint.WEB)
	}
	if endpoint.WEB > 65535 {
		return fmt.Errorf("invalid #%d endpoint webPort: %d", i, endpoint.WEB)
	}

	key, err := internal.ValidateEndpoint(endpoint.Host, endpoint.API)
	if err != nil {
		return fmt.Errorf("invalid #%d endpoint host: %q: %w", i, endpoint.Host, err)
	}

	if err := internal.ValidatePolicy(convertPolicy(endpoint.Policy)); err != nil {
		return fmt.Errorf("invalid #%d endpoint policy: %w", i, err)
	}

	if err := internal.ValidateTLS(convertTLS(endpoint.TLS)); err != nil {
		return fmt.Errorf("invalid #%d endpoint tls: %w", i, err)
	}

	if err := internal.ValidateAuth(convertAuth(endpoint.Auth)); err != nil {
		return fmt.Errorf("invalid #%d endpoint auth: %w", i, err)
	}

	if _, ok := seen[key]; ok {
		return fmt.Errorf("duplicate #%d endpoint: %s:%d", i, endpoint.Host, endpoint.API)
	}
	seen[key] = struct{}{}

	return nil
}

func convertPolicy(p *Policy) *internal.Policy {
	if p == nil {
		return nil
	}

	return &internal.Policy{
		Mode:               p.Mode,
		AllowedHosts:       p.AllowedHosts,
		AllowedHostRegexp:  p.AllowedHostRegexp,
		AllowedEntryPoints: p.AllowedEntryPoints,
		RequireHost:        p.RequireHost,
		MaxPriority:        p.MaxPriority,
		MaxRouters:         p.MaxRouters,
	}
}

func convertTLS(t *TLS) *internal.TLS {
	if t == nil {
		return nil
	}

	return &internal.TLS{
		IgnoreInsecure:     t.IgnoreInsecure,
		InsecureSkipVerify: t.InsecureSkipVerify,
		PinSha256:          t.PinSha256,
		CA:                 t.CA,
		CAFile:             t.CAFile,
		ServerName:         t.ServerName,
		Cert:               t.Cert,
		CertFile:           t.CertFile,
		CertEnv:            t.CertEnv,
		Key:                t.Key,
		KeyFile:            t.KeyFile,
		KeyEnv:             t.KeyEnv,
	}
}

func convertAuth(a *Auth) *internal.Auth {
	if a == nil {
		return nil
	}

	out := new(internal.Auth)
	if a.Basic != nil {
		out.Basic = &internal.Basic{
			Username:    a.Basic.Username,
			Password:    a.Basic.Password,
			PasswordEnv: a.Basic.PasswordEnv,
		}
	}
	if a.Bearer != nil {
		out.Bearer = &internal.Bearer{Token: a.Bearer.Token, TokenEnv: a.Bearer.TokenEnv}
	}
	if a.Header != nil {
		out.Header = &internal.Header{
			Name:     a.Header.Name,
			Value:    a.Header.Value,
			ValueEnv: a.Header.ValueEnv,
		}
	}

	return out
}
