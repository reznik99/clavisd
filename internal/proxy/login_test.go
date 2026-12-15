package proxy

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/oauth2"

	"github.com/reznik99/clavisd/internal/oauth"
	"github.com/reznik99/clavisd/internal/prompt"
	"github.com/reznik99/clavisd/internal/store"
	"github.com/reznik99/clavisd/internal/vault"
)

func TestExpiredLoginIsRefreshedOnce(t *testing.T) {
	for name, agent := range oauth.Providers {
		name += "-login" // the fixture holds a static secret named github
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, prompt.AllowSession)
			ctx := t.Context()
			var refreshes atomic.Int64
			provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := refreshes.Add(1)
				if err := r.ParseForm(); err != nil {
					t.Error(err)
				}
				wantRefresh := "refresh-1"
				body := `{"access_token":"new-access","refresh_token":"refresh-2","id_token":"id-2","expires_in":3600}`
				if n > 1 {
					wantRefresh = "refresh-2"
					body = `{"access_token":"new-access","expires_in":3600}`
				}
				if r.PostForm.Get("grant_type") != "refresh_token" || r.PostForm.Get("refresh_token") != wantRefresh || r.PostForm.Get("client_id") != agent.Config.ClientID {
					t.Errorf("refresh form = %v", r.PostForm)
				}
				w.Header().Set("Content-Type", "application/json")
				if _, err := io.WriteString(w, body); err != nil {
					t.Error(err)
				}
			}))
			t.Cleanup(provider.Close)
			agent.Config = &oauth2.Config{
				ClientID: agent.Config.ClientID,
				Endpoint: agent.Config.Endpoint,
			}
			agent.Config.Endpoint.TokenURL = provider.URL
			agent.Hosts = []string{f.bound.Listener.Addr().String()}
			f.proxy.Providers = map[string]oauth.Provider{name: agent}
			login := oauth.Login{AccessToken: "old-access", RefreshToken: "refresh-1", IDToken: "id-1"}

			// First rotate both tokens, then omit them. Both results must survive in the database.
			for round := range 2 {
				login.ExpiresAt = time.Now().Add(time.Minute) // within the proxy's five-minute margin
				encoded, err := json.Marshal(login)
				if err != nil {
					t.Fatal(err)
				}
				if f.stub, err = f.proxy.Store.SaveSecret(ctx, store.KindOAuth, name, agent.Hosts, encoded); err != nil {
					t.Fatal(err)
				}
				var clients sync.WaitGroup
				for range 5 {
					clients.Go(func() {
						if status := f.get(t, f.bound.URL, false); status != http.StatusOK {
							t.Errorf("status = %d", status)
						}
					})
				}
				clients.Wait()
				if got := refreshes.Load(); got != int64(round+1) {
					t.Fatalf("the provider got %d refresh requests, want %d", got, round+1)
				}
				received := f.bound.received()
				if len(received) != 5*(round+1) || slices.ContainsFunc(received, func(bearer string) bool { return bearer != "Bearer new-access" }) {
					t.Fatalf("upstream received %q", received)
				}
				sec, err := f.proxy.Store.GetSecretByName(ctx, name)
				if err != nil {
					t.Fatal(err)
				}
				login, err = f.proxy.decryptLogin(sec)
				if err != nil || login.RefreshToken != "refresh-2" || login.IDToken != "id-2" || time.Until(login.ExpiresAt) < 50*time.Minute {
					t.Fatalf("stored login = %+v, %v", login, err)
				}
			}
		})
	}
}

func TestMCPRefreshAfterRestart(t *testing.T) {
	f := newFixture(t, prompt.AllowSession)
	var unlocks atomic.Int64
	var refreshes atomic.Int64
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := refreshes.Add(1)
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		wantRefresh := "refresh-1"
		if n > 1 {
			wantRefresh = "refresh-2"
		}
		if r.PostForm.Get("grant_type") != "refresh_token" || r.PostForm.Get("refresh_token") != wantRefresh || r.PostForm.Get("client_id") != "registered-client" {
			t.Errorf("refresh form = %v", r.PostForm)
		}
		// Expire the vault while the provider is responding, before Clavis can save the rotated token.
		f.proxy.Store.Vault.LockAfter(time.Nanosecond, nil)
		if _, err := f.proxy.Store.Vault.DecryptSecret(nil, nil); !errors.Is(err, vault.ErrLocked) {
			t.Errorf("new key use during an expired refresh: got %v, want ErrLocked", err)
		}
		w.Header().Set("Content-Type", "application/json")
		if _, err := io.WriteString(w, `{"access_token":"new-mcp-access","refresh_token":"refresh-2","expires_in":3600}`); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(provider.Close)
	login := oauth.Login{
		AccessToken: "expired-access", RefreshToken: "refresh-1", ExpiresAt: time.Now().Add(-time.Minute),
		MCP: &oauth2.Config{ClientID: "registered-client", Endpoint: oauth2.Endpoint{TokenURL: provider.URL, AuthStyle: oauth2.AuthStyleInParams}},
	}
	encoded, _ := json.Marshal(login)
	var err error
	f.stub, err = f.proxy.Store.SaveSecret(t.Context(), store.KindOAuth, "mcp", []string{f.bound.Listener.Addr().String()}, encoded)
	if err != nil {
		t.Fatal(err)
	}
	originalStub := f.stub
	if err := f.proxy.Store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := store.Open(f.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := reopened.Close(); err != nil {
			t.Error(err)
		}
	})
	// No provider registry and no retained refresh state survive the restart.
	if err := f.unlock(reopened); err != nil {
		t.Fatal(err)
	}
	f.proxy = &Proxy{Store: reopened, Approve: f.proxy.Approve, Transport: f.proxy.Transport}
	f.proxy.Unlock = func(context.Context) error {
		if unlocks.Add(1) == 3 {
			return errors.New("user declined unlock")
		}
		return f.unlock(reopened)
	}
	f.serve(t)
	for range 2 {
		if status := f.get(t, f.bound.URL+"/mcp", false); status != http.StatusOK {
			t.Fatalf("status = %d", status)
		}
		sec, err := reopened.GetSecretByName(t.Context(), "mcp")
		if err != nil || sec.Stub != originalStub {
			t.Fatalf("secret = %+v, %v", sec, err)
		}
		stored, err := f.proxy.decryptLogin(sec)
		if err != nil || stored.MCP == nil || stored.MCP.Endpoint.TokenURL != provider.URL || stored.RefreshToken != "refresh-2" {
			t.Fatalf("stored login = %+v, %v", stored, err)
		}
		// Expire the saved token to prove the second refresh uses the rotated token and saved metadata.
		stored.ExpiresAt = time.Now().Add(-time.Minute)
		encoded, _ := json.Marshal(stored)
		if _, err := reopened.SaveSecret(t.Context(), store.KindOAuth, "mcp", sec.Hosts, encoded); err != nil {
			t.Fatal(err)
		}
	}
	// On the third rotation, decline the unlock. The proxy must withhold the token.
	if status := f.get(t, f.bound.URL+"/mcp", false); status != http.StatusInternalServerError {
		t.Fatalf("declined unlock: got HTTP %d", status)
	}
	if refreshes.Load() != 3 || unlocks.Load() != 3 || reopened.Vault.Unlocked() || !slices.Equal(f.bound.received(), []string{"Bearer new-mcp-access", "Bearer new-mcp-access"}) {
		t.Fatalf("refreshes = %d, API received %v", refreshes.Load(), f.bound.received())
	}
}

func TestOAuthExpiryAndIsolation(t *testing.T) {
	for _, name := range []string{"anthropic", "openai", "mcp"} {
		for _, scenario := range []string{"no-expiry", "no-expiry-refresh", "no-refresh-valid", "no-refresh-expired", "refresh-rejected", "refresh-redirect", "denied", "other-host"} {
			t.Run(name+"/"+scenario, func(t *testing.T) {
				decision := prompt.AllowOnce
				if scenario == "denied" {
					decision = prompt.Deny
				}
				f := newFixture(t, decision)
				var refreshes atomic.Int64
				provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					refreshes.Add(1)
					if scenario == "refresh-redirect" {
						http.Redirect(w, r, f.bound.URL, http.StatusTemporaryRedirect)
						return
					}
					w.WriteHeader(http.StatusUnauthorized)
				}))
				t.Cleanup(provider.Close)
				login := oauth.Login{AccessToken: "test-access", ExpiresAt: time.Now().Add(-time.Minute)}
				if name == "mcp" {
					login.MCP = &oauth2.Config{ClientID: "client", Endpoint: oauth2.Endpoint{TokenURL: provider.URL, AuthStyle: oauth2.AuthStyleInParams}}
				} else {
					agent := oauth.Providers[name]
					agent.Config = &oauth2.Config{
						ClientID: agent.Config.ClientID,
						Endpoint: agent.Config.Endpoint,
					}
					agent.Config.Endpoint.TokenURL = provider.URL + "/token"
					f.proxy.Providers = map[string]oauth.Provider{name: agent}
				}
				switch scenario {
				case "no-expiry", "no-expiry-refresh":
					login.ExpiresAt = time.Time{}
					if scenario == "no-expiry-refresh" {
						login.RefreshToken = "refresh"
					}
				case "no-refresh-valid":
					login.ExpiresAt = time.Now().Add(time.Minute)
				case "refresh-rejected", "refresh-redirect", "denied", "other-host":
					login.RefreshToken = "refresh"
				}
				encoded, _ := json.Marshal(login)
				var err error
				f.stub, err = f.proxy.Store.SaveSecret(t.Context(), store.KindOAuth, name, []string{f.bound.Listener.Addr().String()}, encoded)
				if err != nil {
					t.Fatal(err)
				}
				target := f.bound
				if scenario == "other-host" {
					target = newUpstream(t)
				}
				status := f.get(t, target.URL, false)
				switch scenario {
				case "no-expiry", "no-expiry-refresh", "no-refresh-valid":
					if status != http.StatusOK || !slices.Equal(target.received(), []string{"Bearer test-access"}) {
						t.Fatalf("status = %d; received %v", status, target.received())
					}
				case "other-host":
					if status != http.StatusOK || !slices.Equal(target.received(), []string{"Bearer " + f.stub}) || f.asked != 0 {
						t.Fatalf("status = %d; received %v; prompts = %d", status, target.received(), f.asked)
					}
				default:
					wantStatus := http.StatusInternalServerError
					if scenario == "denied" {
						wantStatus = http.StatusForbidden
					}
					if status != wantStatus || len(target.received()) != 0 {
						t.Fatalf("status = %d; received %v", status, target.received())
					}
				}
				// Agent requests to the token endpoint use the same expiry rules as API requests.
				if name != "mcp" && (login.ExpiresAt.IsZero() || login.RefreshToken == "") {
					body := strings.NewReader(`{"grant_type":"refresh_token","refresh_token":"` + f.stub + `"}`)
					req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, provider.URL+"/token", body)
					if err != nil {
						t.Fatal(err)
					}
					resp, err := f.client.Do(req)
					if err != nil {
						t.Fatal(err)
					}
					answer, readErr := io.ReadAll(resp.Body)
					if err := resp.Body.Close(); err != nil {
						t.Fatal(err)
					}
					if readErr != nil {
						t.Fatal(readErr)
					}
					if resp.StatusCode != status {
						t.Fatalf("token endpoint status = %d, API status = %d", resp.StatusCode, status)
					}
					if resp.StatusCode == http.StatusOK {
						var stubbed struct {
							AccessToken string `json:"access_token"`
							ExpiresIn   int64  `json:"expires_in"`
						}
						if err := json.Unmarshal(answer, &stubbed); err != nil || stubbed.AccessToken != f.stub {
							t.Fatalf("token endpoint did not return the stub: %s, %v", answer, err)
						}
						if name == "anthropic" && stubbed.ExpiresIn <= 0 {
							t.Fatalf("Claude received no usable expiry: %s", answer)
						}
					}
				}
				wantRefreshes := int64(0)
				if scenario == "refresh-rejected" || scenario == "refresh-redirect" {
					wantRefreshes = 1
				}
				if refreshes.Load() != wantRefreshes {
					t.Fatalf("refreshes = %d, want %d", refreshes.Load(), wantRefreshes)
				}
			})
		}
	}
}

func TestTokenRefreshIsIntercepted(t *testing.T) {
	for _, name := range []string{"openai", "anthropic"} {
		t.Run(name, func(t *testing.T) { testAgentRefreshReply(t, name) })
	}
}

func testAgentRefreshReply(t *testing.T, name string) {
	t.Helper()
	f := newFixture(t, prompt.AllowOnce)
	ctx := t.Context()

	// The bound server is the API of the provider and also its token URL.
	host := f.bound.Listener.Addr().String()
	agent := oauth.Provider{
		Config: &oauth2.Config{
			Scopes: oauth.Providers[name].Config.Scopes,
			Endpoint: oauth2.Endpoint{
				TokenURL:  f.bound.URL + "/oauth/token",
				AuthStyle: oauth2.AuthStyleInParams,
			},
		},
		Hosts: []string{host},
	}
	f.proxy.Providers = map[string]oauth.Provider{name: agent}
	encode := base64.RawURLEncoding.EncodeToString
	accessClaims := encode([]byte(`{"alg":"RS256"}`)) + "." + encode([]byte(`{"sub":"user"}`))
	idClaims := encode([]byte(`{"alg":"RS256"}`)) + "." + encode([]byte(`{"email":"user@acme.test"}`))
	realAccess := accessClaims + ".real-signature"
	expiresAt := time.Now().UTC().Add(time.Hour)
	login, err := json.Marshal(oauth.Login{
		AccessToken: realAccess, RefreshToken: "real-refresh", IDToken: idClaims + ".real-id-signature", ExpiresAt: expiresAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	stub, err := f.proxy.Store.SaveSecret(ctx, store.KindOAuth, name, agent.Hosts, login)
	if err != nil {
		t.Fatal(err)
	}

	// The tool refreshes with the stub, which is all it holds.
	body := strings.NewReader(`{"grant_type":"refresh_token","refresh_token":"` + stub + `"}`)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, agent.Config.Endpoint.TokenURL, body)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := f.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	answer, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatal(err)
	}
	var stubbed struct {
		AccessToken  string          `json:"access_token"`
		RefreshToken string          `json:"refresh_token"`
		IDToken      string          `json:"id_token"`
		ExpiresAt    json.RawMessage `json:"expires_at"`
		ExpiresIn    *int64          `json:"expires_in"`
		Scope        string          `json:"scope"`
	}
	if err := json.Unmarshal(answer, &stubbed); err != nil {
		t.Fatalf("answer %q: %v", answer, err)
	}
	if stubbed.ExpiresAt != nil {
		t.Fatalf("unexpected expires_at in refresh reply: %s", answer)
	}
	if strings.Contains(string(answer), "real-") || len(f.bound.received()) != 0 {
		t.Fatalf("answer = %s, and the provider received %q", answer, f.bound.received())
	}
	if stubbed.AccessToken != accessClaims+"."+stub || stubbed.RefreshToken != stub || stubbed.IDToken != idClaims+".removed" {
		t.Fatalf("stub tokens = %+v", stubbed)
	}

	if name == "anthropic" {
		const wantSeconds = 3650 * 24 * 60 * 60
		if stubbed.ExpiresIn == nil || *stubbed.ExpiresIn != wantSeconds || stubbed.Scope != strings.Join(agent.Config.Scopes, " ") {
			t.Fatalf("Claude refresh metadata: %s", answer)
		}
	} else if stubbed.ExpiresIn != nil || stubbed.Scope != "" {
		t.Fatalf("unexpected change to Codex refresh metadata: %s", answer)
	}

	// The API gets the whole real token in place of the stub token.
	f.stub = stubbed.AccessToken
	if status := f.get(t, f.bound.URL, false); status != http.StatusOK {
		t.Fatalf("status = %d", status)
	}
	if got := f.bound.received(); len(got) != 1 || got[0] != "Bearer "+realAccess {
		t.Fatalf("API received %q", got)
	}
}
