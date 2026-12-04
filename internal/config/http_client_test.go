// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

package config

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"
	"time"
)

// proxyTestTargetEnv switches TestAuthenticatedHTTPClient_HonorsProxyEnvironment
// into its subprocess role: issue one request to the given URL and exit.
const proxyTestTargetEnv = "GHQR_PROXY_TEST_TARGET"

// TestAuthenticatedHTTPClient_HonorsProxyEnvironment is a regression test for
// ghqr ignoring HTTPS_PROXY/NO_PROXY while the gh CLI honors them. net/http
// reads the proxy variables only once per process, so every case sends its
// request from a fresh subprocess of this test binary.
func TestAuthenticatedHTTPClient_HonorsProxyEnvironment(t *testing.T) {
	if target := os.Getenv(proxyTestTargetEnv); target != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		if resp, err := newAuthenticatedHTTPClient(ctx, "test-token").Do(req); err == nil {
			_ = resp.Body.Close()
		}
		return
	}

	const (
		target      = "https://api.ghqr-proxy-test.invalid/user"
		connectHost = "api.ghqr-proxy-test.invalid:443"
	)
	cases := []struct {
		name        string
		noProxy     string
		wantProxied bool
	}{
		{"routes through HTTPS_PROXY", "", true},
		{"bypasses hosts listed in NO_PROXY", ".ghqr-proxy-test.invalid", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			connects := make(chan string, 1)
			proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodConnect {
					select {
					case connects <- r.Host:
					default:
					}
				}
				w.WriteHeader(http.StatusBadGateway)
			}))
			defer proxy.Close()

			cmd := exec.Command(os.Args[0], "-test.run=^TestAuthenticatedHTTPClient_HonorsProxyEnvironment$") //nolint:gosec // re-executes this test binary
			cmd.Env = append(os.Environ(),
				proxyTestTargetEnv+"="+target,
				"HTTPS_PROXY="+proxy.URL, "https_proxy="+proxy.URL,
				"NO_PROXY="+c.noProxy, "no_proxy="+c.noProxy,
			)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("subprocess failed: %v\n%s", err, out)
			}

			var proxied string
			select {
			case proxied = <-connects:
			default:
			}
			if c.wantProxied && proxied != connectHost {
				t.Errorf("proxy received CONNECT %q, want %q", proxied, connectHost)
			}
			if !c.wantProxied && proxied != "" {
				t.Errorf("NO_PROXY=%q should bypass the proxy, but it received CONNECT %q", c.noProxy, proxied)
			}
		})
	}
}
