package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/reznik99/clavisd/internal/awsauth"
	"github.com/reznik99/clavisd/internal/crypto"
	"github.com/reznik99/clavisd/internal/prompt"
	"github.com/reznik99/clavisd/internal/store"
	"github.com/reznik99/clavisd/internal/vault"
)

func (p *Proxy) awsSession(sec store.Secret) (awsauth.Session, error) {
	var session awsauth.Session
	value, err := p.Store.Decrypt(sec)
	if err != nil {
		return session, err
	}
	err = json.Unmarshal(value, &session)
	return session, err
}

func (p *Proxy) signAWS(req *http.Request, sec store.Secret, credential awsauth.Credential, body []byte) error {
	session, err := p.awsSession(sec)
	if err != nil {
		return err
	}
	if err := session.Profile.CheckDestination(req, credential); err != nil {
		return fmt.Errorf("%w: %w", errDenied, err)
	}
	if !session.LoginRequired && !session.RoleValid() {
		// A re-login can change the hosts while keeping the stub. Only share a renewal
		// between requests that approved the same binding.
		binding := string(crypto.SecretAAD(sec.Name, sec.Stub, sec.Hosts))
		var notify bool
		result, err, _ := p.awsRenewals.Do(binding, func() (any, error) {
			current, err := p.renewAWS(req.Context(), sec)
			notify = errors.Is(err, awsauth.ErrLoginRequired)
			return current, err
		})
		if notify {
			p.dialogMu.Lock()
			promptErr := prompt.Message(context.WithoutCancel(req.Context()), err.Error())
			p.dialogMu.Unlock()
			if promptErr != nil {
				slog.Warn("Show AWS login prompt", "error", promptErr)
			}
		}
		if err != nil {
			return err
		}
		session = result.(awsauth.Session)
	}
	if session.LoginRequired {
		return awsauth.ErrLoginRequired
	}
	return session.Sign(req, credential.Service, body)
}

// renewAWS reloads the row because a previous request may have completed renewal during approval.
func (p *Proxy) renewAWS(ctx context.Context, approved store.Secret) (awsauth.Session, error) {
	// A VM disconnect must not cancel another caller's renewal or lose a rotated token.
	ctx = context.WithoutCancel(ctx)
	sec, err := p.Store.GetSecretByStub(ctx, approved.Stub)
	if err != nil {
		return awsauth.Session{}, fmt.Errorf("reload AWS profile: %w", err)
	}
	if sec.Kind != store.KindAWS || !slices.Equal(sec.Hosts, approved.Hosts) {
		return awsauth.Session{}, errors.New("AWS profile changed during approval")
	}
	session, err := p.awsSession(sec)
	if err != nil {
		return session, err
	}
	if session.LoginRequired || session.RoleValid() {
		return session, nil
	}

	renewCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	changed, renewErr := session.Renew(renewCtx, p.Transport)
	session.LoginRequired = errors.Is(renewErr, awsauth.ErrLoginRequired)
	if !changed && !session.LoginRequired {
		return session, renewErr
	}
	value, err := json.Marshal(session)
	if err != nil {
		return session, fmt.Errorf("encode AWS session: %w", err)
	}
	err = p.Store.UpdateOAuthSecret(ctx, sec, value)
	if errors.Is(err, vault.ErrLocked) {
		if err := p.unlocked(ctx); err != nil {
			return session, err
		}
		err = p.Store.UpdateOAuthSecret(ctx, sec, value)
	}
	if err != nil {
		return session, fmt.Errorf("save AWS session: %w", err)
	}
	return session, renewErr
}

// awsLoginError uses the service's wire format so the AWS CLI displays the host login instruction.
func awsLoginError(w http.ResponseWriter, req *http.Request) {
	message := awsauth.ErrLoginRequired.Error()
	switch service, _, _ := strings.Cut(req.URL.Hostname(), "."); service {
	case "sts", "s3":
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = fmt.Fprint(w, "<ErrorResponse><Error><Code>ExpiredToken</Code><Message>", message, "</Message></Error></ErrorResponse>")
	default:
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Amzn-Errortype", "ExpiredTokenException")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"__type": "ExpiredTokenException", "message": message})
	}
}
