package awsauth

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSigningDestinationAndPlacement(t *testing.T) {
	profile := Profile{Region: "us-west-2", Account: "123456789012"}
	const stub = "clavis_stub_aws-dev_0123456789abcdef"
	const host = "sts.us-west-2.amazonaws.com"
	auth := "AWS4-HMAC-SHA256 Credential=" + stub + "/20261209/us-west-2/sts/aws4_request, SignedHeaders=host;x-amz-date, Signature=" + strings.Repeat("0", 64)
	tests := []struct {
		name, address, auth string
		valid               bool
	}{
		{"regional STS", "https://" + host, auth, true},
		{"different region", "https://" + host, strings.Replace(auth, "us-west-2", "us-east-1", 1), false},
		{"different service", "https://" + host, strings.Replace(auth, "/sts/", "/s3/", 1), false},
		{"wrong stub", "https://" + host, strings.Replace(auth, stub, "other", 1), false},
		{"http", "http://" + host, auth, false},
		{"outside AWS", "https://" + host + ".example.org", auth, false},
		{"unbound AWS host", "https://customer.execute-api.us-west-2.amazonaws.com", auth, false},
		{"custom port", "https://" + host + ":8443", auth, false},
		{"bearer", "https://" + host, "Bearer " + stub, false},
		{"presigned query", "https://" + host + "?X-Amz-Credential=" + stub, auth, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, tt.address, nil)
			req.Header.Set("Authorization", tt.auth)
			credential := ParseCredential(tt.auth)
			err := profile.CheckDestination(req, credential)
			if (err == nil && credential.AccessKeyID == stub) != tt.valid {
				t.Fatalf("credential=%v err=%v", credential, err)
			}
		})
	}
}
