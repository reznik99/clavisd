package proxy

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/reznik99/clavisd/internal/awsauth"
	"github.com/reznik99/clavisd/internal/prompt"
	"github.com/reznik99/clavisd/internal/store"
)

func TestAWSStubRequiresApprovalAndSigV4(t *testing.T) {
	f := newFixture(t, prompt.AllowOnce)
	profile := awsauth.Profile{Region: "us-west-2", Account: "111111111111"}
	session := awsauth.Session{Profile: profile, Role: aws.Credentials{
		AccessKeyID: "test-role-id", SecretAccessKey: "test-role-secret", SessionToken: "test-session-token", Expires: time.Now().Add(time.Hour),
	}}
	value, err := json.Marshal(session)
	if err != nil {
		t.Fatal(err)
	}
	stub, err := f.proxy.Store.SaveSecret(t.Context(), store.KindAWS, "aws-dev", profile.Hosts(), value)
	if err != nil {
		t.Fatal(err)
	}
	other, err := f.proxy.Store.SaveSecret(t.Context(), store.KindAWS, "aws-alt", profile.Hosts(), []byte("unused"))
	if err != nil {
		t.Fatal(err)
	}
	const host = "sts.us-west-2.amazonaws.com"
	auth := "AWS4-HMAC-SHA256 Credential=" + stub + "/20261209/us-west-2/sts/aws4_request, SignedHeaders=host;x-amz-date, Signature=" + strings.Repeat("0", 64)

	for _, scenario := range []string{"denied", "bearer", "wrong host", "allowed"} {
		t.Run(scenario, func(t *testing.T) {
			address := "https://" + host
			if scenario == "wrong host" {
				address = "https://example.org"
			}
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, address, strings.NewReader("Action=GetCallerIdentity"))
			req.Header.Set("Authorization", auth)
			req.Header.Set("X-Other-Profile", other)
			if scenario == "bearer" {
				req.Header.Set("Authorization", "Bearer "+stub)
			}
			f.proxy.Approve = func(_ context.Context, request prompt.Request) (prompt.Decision, error) {
				if !strings.Contains(request.Question, "aws-dev") || scenario == "wrong host" || scenario == "bearer" {
					t.Fatalf("unexpected approval for %s", request.Question)
				}
				if scenario == "denied" {
					return prompt.Deny, nil
				}
				return prompt.AllowOnce, nil
			}
			release, err := f.proxy.handleRequest(req)
			defer release()
			header := req.Header.Get("Authorization")
			if scenario != "allowed" {
				if (err != nil) != (scenario == "denied") || strings.Contains(header, "test-role-id") || req.Header.Get("X-Amz-Security-Token") != "" {
					t.Fatal("signed a rejected request")
				}
				return
			}
			if err != nil || !strings.Contains(header, "Credential=test-role-id/") || req.Header.Get("X-Amz-Security-Token") != "test-session-token" {
				t.Fatalf("expected signed request: %v", err)
			}
			body, err := io.ReadAll(req.Body)
			if err != nil || string(body) != "Action=GetCallerIdentity" {
				t.Fatalf("signing changed the request body: %v", err)
			}
		})
	}
}
