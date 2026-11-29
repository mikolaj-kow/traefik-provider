package internal

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
)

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

// Auth authenticates the polling request to the leaf. It authenticates the
// request only: without TLS with a pin or a trusted CA it does NOT protect the
// integrity of the response, which can still be substituted in transit.
type Auth struct {
	Basic  *Basic  `json:"basic"  yaml:"basic"  toml:"basic"  mapstructure:"basic"`
	Bearer *Bearer `json:"bearer" yaml:"bearer" toml:"bearer" mapstructure:"bearer"`
	Header *Header `json:"header" yaml:"header" toml:"header" mapstructure:"header"`
}

// ValidateAuth checks the shape of an auth block. Messages never contain a
// password, token or header value -- only field and environment variable names.
func ValidateAuth(a *Auth) error {
	if a == nil {
		return nil
	}

	methods := 0
	for _, set := range []bool{a.Basic != nil, a.Bearer != nil, a.Header != nil} {
		if set {
			methods++
		}
	}
	if methods > 1 {
		return errors.New("auth: only one of basic, bearer, header is allowed")
	}

	if a.Basic != nil {
		if a.Basic.Username == "" {
			return errors.New("auth.basic: username is required")
		}
		if (a.Basic.Password == "") == (a.Basic.PasswordEnv == "") {
			return errors.New("auth.basic: exactly one of password or passwordEnv is required")
		}
	}

	if a.Bearer != nil {
		if (a.Bearer.Token == "") == (a.Bearer.TokenEnv == "") {
			return errors.New("auth.bearer: exactly one of token or tokenEnv is required")
		}
	}

	if a.Header != nil {
		if !regexp.MustCompile(`^[A-Za-z0-9-]+$`).MatchString(a.Header.Name) {
			return errors.New("auth.header: invalid header name")
		}
		if (a.Header.Value == "") == (a.Header.ValueEnv == "") {
			return errors.New("auth.header: exactly one of value or valueEnv is required")
		}
	}

	return nil
}

type requestAuth struct {
	name  string
	value string
}

func secretFromEnv(name string) (string, error) {
	value, ok := os.LookupEnv(name)
	if !ok {
		return "", fmt.Errorf("environment variable %q is not set", name)
	}

	return value, nil
}

// resolveAuth reads secrets at startup. Errors name the environment variable,
// never its value, so they can be logged safely.
func resolveAuth(a *Auth) (*requestAuth, error) {
	if err := ValidateAuth(a); err != nil {
		return nil, err
	}
	if a == nil {
		return nil, nil
	}

	switch {
	case a.Basic != nil:
		password := a.Basic.Password
		if a.Basic.PasswordEnv != "" {
			var err error
			if password, err = secretFromEnv(a.Basic.PasswordEnv); err != nil {
				return nil, fmt.Errorf("auth.basic: %w", err)
			}
		}
		if password == "" {
			return nil, errors.New("auth.basic: empty password")
		}
		encoded := base64.StdEncoding.EncodeToString([]byte(a.Basic.Username + ":" + password))

		return &requestAuth{name: "Authorization", value: "Basic " + encoded}, nil
	case a.Bearer != nil:
		token := a.Bearer.Token
		if a.Bearer.TokenEnv != "" {
			var err error
			if token, err = secretFromEnv(a.Bearer.TokenEnv); err != nil {
				return nil, fmt.Errorf("auth.bearer: %w", err)
			}
		}
		if token == "" {
			return nil, errors.New("auth.bearer: empty token")
		}

		return &requestAuth{name: "Authorization", value: "Bearer " + token}, nil
	case a.Header != nil:
		value := a.Header.Value
		if a.Header.ValueEnv != "" {
			var err error
			if value, err = secretFromEnv(a.Header.ValueEnv); err != nil {
				return nil, fmt.Errorf("auth.header: %w", err)
			}
		}
		if value == "" {
			return nil, errors.New("auth.header: empty value")
		}

		return &requestAuth{name: http.CanonicalHeaderKey(a.Header.Name), value: value}, nil
	}

	return nil, nil
}
