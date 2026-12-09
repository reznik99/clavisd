package awsauth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sso"
	ssotypes "github.com/aws/aws-sdk-go-v2/service/sso/types"
	"github.com/aws/aws-sdk-go-v2/service/ssooidc"
	oidctypes "github.com/aws/aws-sdk-go-v2/service/ssooidc/types"
	"golang.org/x/oauth2"
)

const redirectURL = "http://127.0.0.1:8178/oauth/callback"

var ErrLoginRequired = errors.New("AWS session expired; run clavisd login --name aws on the host")

// Session is the entire encrypted value of one profile row, including its temporary role credentials.
type Session struct {
	Profile                   Profile
	ClientID, ClientSecret    string
	RegistrationExpiry        time.Time
	AccessToken, RefreshToken string
	AccessExpiry              time.Time
	Role                      aws.Credentials
	LoginRequired             bool
}

func (s *Session) config(transport http.RoundTripper) aws.Config {
	return aws.Config{Region: s.Profile.SSORegion, HTTPClient: &http.Client{
		Transport: transport, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// Login uses the CLI's state-checked browser callback, then verifies access to the configured role.
func Login(ctx context.Context, p Profile, callback func(context.Context, string, string) (url.Values, error)) (Session, error) {
	session := Session{Profile: p}
	oidc := ssooidc.NewFromConfig(session.config(nil))
	reg, err := oidc.RegisterClient(ctx, &ssooidc.RegisterClientInput{
		ClientName:   aws.String("Clavis"),
		ClientType:   aws.String("public"),
		IssuerUrl:    &p.StartURL,
		GrantTypes:   []string{"authorization_code", "refresh_token"},
		Scopes:       p.Scopes,
		RedirectUris: []string{"http://127.0.0.1/oauth/callback"},
	})
	if err != nil {
		return Session{}, fmt.Errorf("register AWS SSO client: %w", err)
	}
	session.ClientID, session.ClientSecret = aws.ToString(reg.ClientId), aws.ToString(reg.ClientSecret)
	session.RegistrationExpiry = time.Unix(reg.ClientSecretExpiresAt, 0)
	if session.ClientID == "" || session.ClientSecret == "" {
		return Session{}, errors.New("AWS returned an incomplete client registration")
	}
	auth := oauth2.Config{
		ClientID:    session.ClientID,
		RedirectURL: redirectURL,
		Endpoint:    oauth2.Endpoint{AuthURL: "https://oidc." + p.SSORegion + ".amazonaws.com/authorize"},
	}
	verifier, state := oauth2.GenerateVerifier(), oauth2.GenerateVerifier()
	address := auth.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier), oauth2.SetAuthURLParam("scopes", strings.Join(p.Scopes, " ")))
	query, err := callback(ctx, address, redirectURL)
	if err != nil {
		return Session{}, fmt.Errorf("AWS browser login: %w", err)
	}
	err = session.exchange(ctx, oidc, &ssooidc.CreateTokenInput{
		GrantType:    aws.String("authorization_code"),
		Code:         aws.String(query.Get("code")),
		CodeVerifier: &verifier,
		RedirectUri:  aws.String(redirectURL),
	})
	if err != nil {
		return Session{}, err
	}
	if err := session.fetchRole(ctx, nil); err != nil {
		return Session{}, err
	}
	return session, nil
}

func (s *Session) exchange(ctx context.Context, client *ssooidc.Client, grant *ssooidc.CreateTokenInput) error {
	grant.ClientId, grant.ClientSecret = &s.ClientID, &s.ClientSecret
	token, err := client.CreateToken(ctx, grant)
	if err != nil {
		return fmt.Errorf("exchange AWS token: %w", err)
	}
	if aws.ToString(token.AccessToken) == "" || token.ExpiresIn <= 0 {
		return errors.New("AWS returned an incomplete access token")
	}
	s.AccessToken = *token.AccessToken
	s.AccessExpiry = time.Now().Add(time.Duration(token.ExpiresIn) * time.Second)
	if rotated := aws.ToString(token.RefreshToken); rotated != "" {
		s.RefreshToken = rotated
	}
	return nil
}

func (s *Session) fetchRole(ctx context.Context, transport http.RoundTripper) error {
	client := sso.NewFromConfig(s.config(transport))
	out, err := client.GetRoleCredentials(ctx, &sso.GetRoleCredentialsInput{
		AccountId:   &s.Profile.Account,
		RoleName:    &s.Profile.Role,
		AccessToken: &s.AccessToken,
	})
	if err != nil {
		return fmt.Errorf("get AWS role credentials: %w", err)
	}
	role := out.RoleCredentials
	if role == nil || aws.ToString(role.AccessKeyId) == "" || aws.ToString(role.SecretAccessKey) == "" || aws.ToString(role.SessionToken) == "" || !time.UnixMilli(role.Expiration).After(time.Now()) {
		return errors.New("AWS returned incomplete or expired role credentials")
	}
	s.Role = aws.Credentials{
		AccessKeyID:     *role.AccessKeyId,
		SecretAccessKey: *role.SecretAccessKey,
		SessionToken:    *role.SessionToken,
		CanExpire:       true,
		Expires:         time.UnixMilli(role.Expiration),
	}
	return nil
}

func (s *Session) RoleValid() bool {
	return s.Role.HasKeys() && time.Until(s.Role.Expires) > time.Minute
}

// Renew reports whether the caller must save the session, even if the role lookup failed after token rotation.
func (s *Session) Renew(ctx context.Context, transport http.RoundTripper) (bool, error) {
	if time.Until(s.AccessExpiry) > time.Minute {
		err := s.fetchRole(ctx, transport)
		if _, unauthorized := errors.AsType[*ssotypes.UnauthorizedException](err); !unauthorized {
			return err == nil, err
		}
	}
	if s.RefreshToken == "" || !s.RegistrationExpiry.After(time.Now()) {
		slog.Warn("AWS token refresh skipped", "has_refresh_token", s.RefreshToken != "", "registration_expires", s.RegistrationExpiry)
		return false, ErrLoginRequired
	}
	err := s.exchange(ctx, ssooidc.NewFromConfig(s.config(transport)), &ssooidc.CreateTokenInput{GrantType: aws.String("refresh_token"), RefreshToken: &s.RefreshToken})
	if err != nil {
		_, invalidGrant := errors.AsType[*oidctypes.InvalidGrantException](err)
		_, invalidClient := errors.AsType[*oidctypes.InvalidClientException](err)
		_, expired := errors.AsType[*oidctypes.ExpiredTokenException](err)
		if expired || invalidGrant || invalidClient {
			slog.Warn("AWS token refresh failed", "error", err)
			return false, ErrLoginRequired
		}
		return false, err
	}
	return true, s.fetchRole(ctx, transport)
}
