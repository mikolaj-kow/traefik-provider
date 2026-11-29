package traefik_provider

import (
	"errors"
	"fmt"
	"time"

	"github.com/mikolaj-kow/traefik-provider/internal"
)

// TLS is the public counterpart of internal.TLS. It is optional so existing
// configurations (without a tls block) keep working unchanged.
type TLS struct {
	IgnoreInsecure bool `json:"ignoreInsecure" yaml:"ignoreInsecure" toml:"ignoreInsecure" mapstructure:"ignoreInsecure"`
}

type Endpoint struct {
	Host string `json:"host"    yaml:"host"    toml:"host"    mapstructure:"host"`
	API  int    `json:"apiPort" yaml:"apiPort" toml:"apiPort" mapstructure:"apiPort"`
	WEB  int    `json:"webPort" yaml:"webPort" toml:"webPort" mapstructure:"webPort"`
	TLS  *TLS   `json:"tls"     yaml:"tls"     toml:"tls"     mapstructure:"tls"`
}

//nolint:lll // The public tag pattern needs four keys on every field.
type Config struct {
	ConnTimeout            string     `json:"connTimeout"            yaml:"connTimeout"            toml:"connTimeout"            mapstructure:"connTimeout"`
	PollInterval           string     `json:"pollInterval"           yaml:"pollInterval"           toml:"pollInterval"           mapstructure:"pollInterval"`
	MaxResponseBytes       int        `json:"maxResponseBytes"       yaml:"maxResponseBytes"       toml:"maxResponseBytes"       mapstructure:"maxResponseBytes"`
	MaxRedirects           *int       `json:"maxRedirects"           yaml:"maxRedirects"           toml:"maxRedirects"           mapstructure:"maxRedirects"`
	PassthroughMiddlewares []string   `json:"passthroughMiddlewares" yaml:"passthroughMiddlewares" toml:"passthroughMiddlewares" mapstructure:"passthroughMiddlewares"`
	Endpoints              []Endpoint `json:"endpoints"              yaml:"endpoints"              toml:"endpoints"              mapstructure:"endpoints"`
	TLSResolver            *string    `json:"tlsResolver"            yaml:"tlsResolver"            toml:"tlsResolver"            mapstructure:"tlsResolver"`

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

func (c *Config) validate() error {
	if c == nil {
		return errors.New("empty config")
	}

	c.Config = new(internal.Config)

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

	if err = c.applyOptionDefaults(); err != nil {
		return err
	}

	if err = internal.ValidateMiddlewareTypes(c.PassthroughMiddlewares); err != nil {
		return err
	}

	c.Config.MaxResponseBytes = c.MaxResponseBytes
	c.Config.MaxRedirects = c.MaxRedirects
	if len(c.PassthroughMiddlewares) > 0 {
		c.Config.PassthroughMiddlewares = append([]string(nil), c.PassthroughMiddlewares...)
	}

	if len(c.Endpoints) == 0 {
		return fmt.Errorf("empty endpoints: %d", len(c.Endpoints))
	}

	if len(c.Endpoints) > internal.MaxEndpoints {
		return fmt.Errorf("too many endpoints: %d", len(c.Endpoints))
	}

	seen := make(map[string]struct{}, len(c.Endpoints))
	for i, endpoint := range c.Endpoints {
		if err = validatePublicEndpoint(i, endpoint, seen); err != nil {
			return err
		}

		internalEndpoint := internal.Endpoint{
			Host: endpoint.Host,
			API:  endpoint.API,
			WEB:  endpoint.WEB,
		}

		if endpoint.TLS != nil {
			internalEndpoint.TLS = &internal.TLS{IgnoreInsecure: endpoint.TLS.IgnoreInsecure}
		}

		c.Config.Endpoints = append(c.Config.Endpoints, internalEndpoint)
	}

	if c.TLSResolver != nil {
		c.Config.TLSResolver = c.TLSResolver
	}

	return c.Validate()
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

	if _, ok := seen[key]; ok {
		return fmt.Errorf("duplicate #%d endpoint: %s:%d", i, endpoint.Host, endpoint.API)
	}
	seen[key] = struct{}{}

	return nil
}
