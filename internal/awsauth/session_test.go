package awsauth

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (send roundTrip) RoundTrip(req *http.Request) (*http.Response, error) { return send(req) }

func TestRenewAWSProfile(t *testing.T) {
	for _, scenario := range []string{"role only", "rotate", "access rejected", "role error after rotation", "expired registration", "invalid grant", "expired token", "network error"} {
		t.Run(scenario, func(t *testing.T) {
			session := Session{Profile: Profile{SSORegion: "us-west-2", Account: "123456789012", Role: "dev"}, AccessToken: "old-access", RefreshToken: "old-refresh", RegistrationExpiry: time.Now().Add(time.Hour), ClientID: "client", ClientSecret: "secret"}
			if scenario == "role only" || scenario == "access rejected" {
				session.AccessExpiry = time.Now().Add(time.Hour)
			}
			if scenario == "expired registration" {
				session.RegistrationExpiry = time.Now().Add(-time.Hour)
			}
			var exchanges, roles int
			transport := roundTrip(func(req *http.Request) (*http.Response, error) {
				w := httptest.NewRecorder()
				switch req.URL.Path {
				case "/token":
					exchanges++
					body, err := io.ReadAll(req.Body)
					if err != nil {
						t.Fatal(err)
					}
					if !strings.Contains(string(body), `"refreshToken":"old-refresh"`) {
						t.Fatalf("wrong token exchange: %s", body)
					}
					switch scenario {
					case "invalid grant":
						w.Header().Set("X-Amzn-Errortype", "InvalidGrantException")
						w.WriteHeader(400)
						_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
					case "expired token":
						w.Header().Set("X-Amzn-Errortype", "ExpiredTokenException")
						w.WriteHeader(400)
					case "network error":
						return nil, context.DeadlineExceeded
					default:
						_, _ = io.WriteString(w, `{"accessToken":"new-access","refreshToken":"new-refresh","expiresIn":3600}`)
					}
				case "/federation/credentials":
					roles++
					if req.URL.Query().Get("account_id") != session.Profile.Account || req.URL.Query().Get("role_name") != "dev" {
						t.Fatal("wrong role requested")
					}
					switch {
					case scenario == "access rejected" && roles == 1:
						w.Header().Set("X-Amzn-Errortype", "UnauthorizedException")
						w.WriteHeader(401)
					case scenario == "role error after rotation":
						w.WriteHeader(403)
					default:
						if req.Header.Get("x-amz-sso_bearer_token") != session.AccessToken {
							t.Fatal("wrong SSO access token")
						}
						_, _ = fmt.Fprintf(w, `{"roleCredentials":{"accessKeyId":"id","secretAccessKey":"secret","sessionToken":"token","expiration":%d}}`, time.Now().Add(time.Hour).UnixMilli())
					}
				default:
					t.Fatalf("unexpected AWS URL %s", req.URL)
				}
				return w.Result(), nil
			})
			changed, err := session.Renew(t.Context(), transport)
			switch scenario {
			case "role only", "rotate", "access rejected":
				if err != nil || !changed || !session.RoleValid() {
					t.Fatalf("role renewal: changed=%v err=%v", changed, err)
				}
				if (exchanges == 0) != (scenario == "role only") {
					t.Fatalf("unexpected exchanges: %d", exchanges)
				}
			case "role error after rotation":
				if err == nil || !changed || session.RefreshToken != "new-refresh" || errors.Is(err, ErrLoginRequired) {
					t.Fatalf("lost rotated session: changed=%v err=%v", changed, err)
				}
			case "expired registration", "invalid grant", "expired token":
				if changed || !errors.Is(err, ErrLoginRequired) || roles != 0 {
					t.Fatalf("expected host login: changed=%v err=%v", changed, err)
				}
			case "network error":
				if changed || err == nil || errors.Is(err, ErrLoginRequired) {
					t.Fatalf("network failure invalidated login: %v", err)
				}
			}
		})
	}
}
