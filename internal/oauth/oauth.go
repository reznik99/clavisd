// Package oauth supplies credentials for the proxy and stubs for agents.
package oauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"golang.org/x/oauth2"
)

// Providers lists built-in agent logins; MCP logins use discovery.
var Providers = map[string]Provider{"anthropic": Anthropic, "github": GitHub, "openai": OpenAI}

// Provider describes how Clavis logs in on an agent's behalf.
type Provider struct {
	Config *oauth2.Config
	Hosts  []string // API hosts that receive the access token

	// Setup returns commands that configure the agent with stub credentials.
	Setup func(ctx context.Context, client *http.Client, stub string, login Login) (string, error)
}

// ExchangeCode obtains credentials after browser approval; the caller encrypts and stores them.
func (p Provider) ExchangeCode(ctx context.Context, client *http.Client, code, state, verifier string) (Login, error) {
	ctx = context.WithValue(ctx, oauth2.HTTPClient, tokenHTTPClient(client))
	token, err := p.Config.Exchange(ctx, code, oauth2.VerifierOption(verifier), oauth2.SetAuthURLParam("state", state))
	if err != nil {
		return Login{}, fmt.Errorf("exchange code: %w", tokenError(err))
	}
	return loginFromToken(token)
}

// DeviceLogin obtains credentials with a code that the user types into the provider's page. show receives the code.
func (p Provider) DeviceLogin(ctx context.Context, client *http.Client, show func(code, page string)) (Login, error) {
	ctx = context.WithValue(ctx, oauth2.HTTPClient, tokenHTTPClient(client))
	device, err := p.Config.DeviceAuth(ctx)
	if err != nil {
		return Login{}, fmt.Errorf("start device login: %w", tokenError(err))
	}
	show(device.UserCode, device.VerificationURI)
	token, err := p.Config.DeviceAccessToken(ctx, device)
	if err != nil {
		return Login{}, fmt.Errorf("wait for approval: %w", tokenError(err))
	}
	if token.Expiry.IsZero() && token.RefreshToken == "" {
		return Login{AccessToken: token.AccessToken}, nil // GitHub's default token never expires
	}
	return loginFromToken(token)
}

// Refresh renews credentials; the caller must save any rotated refresh token.
func (p Provider) Refresh(ctx context.Context, client *http.Client, login Login) (Login, error) {
	ctx = context.WithValue(ctx, oauth2.HTTPClient, tokenHTTPClient(client))
	// Omit the access token to force refresh at the proxy's expiry margin.
	token, err := p.Config.TokenSource(ctx, &oauth2.Token{RefreshToken: login.RefreshToken}).Token()
	if err != nil {
		return Login{}, fmt.Errorf("refresh token: %w", tokenError(err))
	}
	next, err := loginFromToken(token)
	if err != nil {
		return Login{}, fmt.Errorf("read refreshed token: %w", err)
	}
	// oauth2 preserves an omitted refresh token; keep the ID token too.
	if next.IDToken == "" {
		next.IDToken = login.IDToken
	}
	return next, nil
}

// Login is Clavis's credential record, stored as encrypted JSON in the database.
type Login struct {
	AccessToken  string         `json:"access_token"`       // replaces the stub in upstream requests
	RefreshToken string         `json:"refresh_token"`      // renews access without browser login
	IDToken      string         `json:"id_token,omitempty"` // account metadata for agent setup
	ExpiresAt    time.Time      `json:"expires_at"`         // determines when the proxy refreshes
	MCP          *oauth2.Config `json:"mcp,omitempty"`      // saved MCP refresh settings; nil for agent logins
}

// StubTokens holds the token fields agents receive during setup and refresh.
type StubTokens struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	IDToken      string `json:"id_token,omitempty"`
}

// StubTokens lets agents read account metadata without receiving usable provider tokens.
func (l Login) StubTokens(stub string) StubTokens {
	stubbed := StubTokens{AccessToken: stub, RefreshToken: stub}
	if readable, isJWT := trimSignature(l.AccessToken); isJWT {
		stubbed.AccessToken = readable + "." + stub
	}
	if readable, isJWT := trimSignature(l.IDToken); isJWT {
		stubbed.IDToken = readable + ".removed"
	}
	return stubbed
}

// loginFromToken prepares the database record, requiring an expiry for proxy refresh.
func loginFromToken(token *oauth2.Token) (Login, error) {
	idToken, _ := token.Extra("id_token").(string)
	login := Login{
		AccessToken:  token.AccessToken,
		RefreshToken: token.RefreshToken,
		IDToken:      idToken,
		ExpiresAt:    token.Expiry,
	}
	if login.ExpiresAt.IsZero() {
		var claims struct {
			Expiry int64 `json:"exp"`
		}
		if err := parseJWT(token.AccessToken, &claims); err != nil {
			return Login{}, fmt.Errorf("find expiry of access token: %w", err)
		}
		if claims.Expiry == 0 {
			return Login{}, errors.New("token answer has no expiry")
		}
		login.ExpiresAt = time.Unix(claims.Expiry, 0)
	}
	return login, nil
}

// tokenHTTPClient blocks redirects that could forward credentials to another server.
func tokenHTTPClient(client *http.Client) *http.Client {
	copy := *client
	copy.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &copy
}

// tokenError hides OAuth error bodies that could expose credentials in logs.
func tokenError(err error) error {
	if response, ok := errors.AsType[*oauth2.RetrieveError](err); ok {
		return fmt.Errorf("token request failed (%s); run login again if authorization expired", response.Response.Status)
	}
	return err
}

// trimSignature keeps readable JWT claims for stub credentials.
func trimSignature(token string) (string, bool) {
	var claims map[string]any
	if err := parseJWT(token, &claims); err != nil {
		return "", false
	}
	parts := strings.Split(token, ".")
	return parts[0] + "." + parts[1], true
}

// parseJWT reads account and expiry metadata, it does not authenticate tokens.
func parseJWT(token string, claims any) error {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return errors.New("token is not a JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return fmt.Errorf("decode JWT claims: %w", err)
	}
	if err := json.Unmarshal(payload, claims); err != nil {
		return fmt.Errorf("parse JWT claims: %w", err)
	}
	return nil
}
