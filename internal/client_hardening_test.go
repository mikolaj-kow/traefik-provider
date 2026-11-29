package internal

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/traefik/genconf/dynamic"
)

const hardenRaw = `{"routers":{"app@file":{"entryPoints":["web"],"service":"app@file",` +
	`"rule":"Host(app.example.com)","status":"enabled"}},` +
	`"services":{"app@file":{"loadBalancer":{"servers":[{"url":"http://127.0.0.1:1/"}]}}}}}`

func hardenClient(t *testing.T, srv *httptest.Server, maxRedirects int) *Client {
	t.Helper()

	addr, ok := srv.Listener.Addr().(*net.TCPAddr)
	require.True(t, ok)

	t.Cleanup(func() {
		srv.CloseClientConnections()
		srv.Close()
	})

	cli := srv.Client()
	cli.CheckRedirect = redirectPolicy(maxRedirects)

	return &Client{
		Client:   cli,
		endpoint: Endpoint{Host: addr.IP.String(), API: addr.Port, WEB: 80},
	}
}

func hardenFetch(t *testing.T, cli *Client) ([]*dynamic.Configuration, error) {
	t.Helper()

	out := make(chan *dynamic.Configuration, 2)
	err := cli.FetchRaw(context.Background(), out)
	close(out)

	var messages []*dynamic.Configuration
	for msg := range out {
		messages = append(messages, msg)
	}

	return messages, err
}

func TestClient_httpCallHeaders(t *testing.T) {
	var got http.Header

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()

		_, _ = w.Write([]byte(hardenRaw))
	}))

	cli := hardenClient(t, srv, 2)
	res, err := cli.httpCall(context.Background())
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Equal(t, "application/json", got.Get("Accept"))
	require.Equal(
		t,
		"traefik-provider (github.com/mikolaj-kow/traefik-provider)",
		got.Get("User-Agent"),
	)
}

func TestClient_redirectRefusedAcrossOrigins(t *testing.T) {
	var otherHits atomic.Int64
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		otherHits.Add(1)

		_, _ = w.Write([]byte(hardenRaw))
	}))
	t.Cleanup(func() {
		other.CloseClientConnections()
		other.Close()
	})

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusFound)
	}))

	cli := hardenClient(t, redirector, 2)
	messages, err := hardenFetch(t, cli)
	require.ErrorIs(t, err, ErrRedirectRefused)
	require.ErrorContains(t, err, "cross-origin")
	require.Equal(t, []*dynamic.Configuration{nil}, messages)
	require.Zero(t, otherHits.Load(), "the redirect target must never be contacted")
}

func TestClient_redirects(t *testing.T) {
	tests := []struct {
		name       string
		hops       int
		max        int
		wantErr    bool
		wantDetail string
	}{
		{name: "same origin two hops", hops: 2, max: 2},
		{
			name:       "one hop too many",
			hops:       3,
			max:        2,
			wantErr:    true,
			wantDetail: "too many redirects",
		},
		{
			name:       "zero redirects refuses first hop",
			hops:       1,
			max:        0,
			wantErr:    true,
			wantDetail: "too many redirects",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			redirects := make(map[string]string, tt.hops)
			for i := range tt.hops {
				from := "/hop" + strconv.Itoa(i)
				if i == 0 {
					from = defaultRawPath
				}
				redirects[from] = "/hop" + strconv.Itoa(i+1)
			}

			srv := httptest.NewServer(
				http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if next, ok := redirects[r.URL.Path]; ok {
						http.Redirect(w, r, next, http.StatusFound)

						return
					}

					_, _ = w.Write([]byte(hardenRaw))
				}),
			)

			cli := hardenClient(t, srv, tt.max)
			messages, err := hardenFetch(t, cli)

			if tt.wantErr {
				require.ErrorIs(t, err, ErrRedirectRefused)
				require.ErrorContains(t, err, tt.wantDetail)
				require.Equal(t, []*dynamic.Configuration{nil}, messages)

				return
			}

			require.NoError(t, err)
			require.Len(t, messages, 1)
			require.NotNil(t, messages[0])
			require.Contains(t, messages[0].HTTP.Routers, PrepareName("app", cli.Endpoint()))
		})
	}
}

func TestClient_nonSuccessStatus(t *testing.T) {
	for _, status := range []int{http.StatusNotFound, http.StatusInternalServerError, http.StatusForbidden} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			srv := httptest.NewServer(
				http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(status)

					_, _ = w.Write([]byte(hardenRaw))
				}),
			)

			cli := hardenClient(t, srv, 2)
			messages, err := hardenFetch(t, cli)
			require.ErrorContains(t, err, fmt.Sprintf("unexpected status %d", status))
			require.NotContains(t, err.Error(), "app@file", "error status body must not be echoed")
			require.Equal(t, []*dynamic.Configuration{nil}, messages)
		})
	}
}

func TestClient_responseBodyLimit(t *testing.T) {
	const limit = 65536

	t.Run("too large", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(hardenRaw + strings.Repeat(" ", limit)))
		}))

		cli := hardenClient(t, srv, 2)
		cli.maxResponseBytes = limit

		messages, err := hardenFetch(t, cli)
		require.ErrorIs(t, err, ErrResponseTooLarge)
		require.Equal(t, []*dynamic.Configuration{nil}, messages)
	})

	t.Run("exactly the limit", func(t *testing.T) {
		body := hardenRaw + strings.Repeat(" ", limit-len(hardenRaw))
		require.Len(t, body, limit)

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(body))
		}))

		cli := hardenClient(t, srv, 2)
		cli.maxResponseBytes = limit

		messages, err := hardenFetch(t, cli)
		require.NoError(t, err)
		require.Len(t, messages, 1)
		require.NotNil(t, messages[0])
		require.Contains(t, messages[0].HTTP.Routers, PrepareName("app", cli.Endpoint()))
	})
}

func TestClient_decodeErrorSnippet(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("<html>" + strings.Repeat("e", 64<<10) + "</html>"))
	}))

	cli := hardenClient(t, srv, 2)
	_, err := hardenFetch(t, cli)
	require.Error(t, err)
	require.Less(t, len(err.Error()), 600)
	require.NotContains(t, err.Error(), "\n")
	require.NotContains(
		t,
		err.Error(),
		strings.Repeat("e", 300),
		"the body must be truncated in the error",
	)
	require.Contains(t, err.Error(), "bytes")
}

func TestClient_bodyClosedOnDecodeError(t *testing.T) {
	var open atomic.Int64

	srv := httptest.NewUnstartedServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("<html>" + strings.Repeat("e", 64<<10) + "</html>"))
		}),
	)
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		switch state {
		case http.StateNew:
			open.Add(1)
		case http.StateClosed, http.StateHijacked:
			open.Add(-1)
		}
	}
	srv.Start()

	addr, ok := srv.Listener.Addr().(*net.TCPAddr)
	require.True(t, ok)

	cli := srv.Client()
	cli.CheckRedirect = redirectPolicy(2)

	t.Cleanup(func() {
		srv.CloseClientConnections()
		srv.Close()
	})

	client := &Client{
		Client:   cli,
		endpoint: Endpoint{Host: addr.IP.String(), API: addr.Port, WEB: 80},
	}

	for range 25 {
		_, err := hardenFetch(t, client)
		require.Error(t, err)
	}

	time.Sleep(200 * time.Millisecond)
	require.LessOrEqual(
		t,
		open.Load(),
		int64(2),
		"a decode error must not leak a connection per poll",
	)
}
