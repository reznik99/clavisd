package awsauth

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws/signer/v4"
)

// Credential identifies the profile and signing scope from the CLI's SigV4 header.
type Credential struct {
	AccessKeyID, Region, Service string
}

func ParseCredential(header string) (credential Credential) {
	fields, ok := strings.CutPrefix(header, "AWS4-HMAC-SHA256 ")
	if !ok {
		return Credential{}
	}
	for field := range strings.SplitSeq(fields, ",") {
		value, ok := strings.CutPrefix(strings.TrimSpace(field), "Credential=")
		if !ok {
			continue
		}
		// SigV4 uses key/date/region/service/aws4_request. Clavis signs with today's
		// date and the real key; only the stub, region and service select the destination.
		scope := strings.SplitN(value, "/", 5)
		if len(scope) != 5 || scope[0] == "" || scope[4] != "aws4_request" || credential.AccessKeyID != "" {
			return Credential{}
		}
		credential = Credential{AccessKeyID: scope[0], Region: scope[2], Service: scope[3]}
	}
	return credential
}

// CheckDestination binds the signing scope to the profile and its HTTPS endpoint.
func (p Profile) CheckDestination(req *http.Request, credential Credential) error {
	if req.URL.Scheme != "https" || req.Host != req.URL.Host || req.URL.User != nil || (req.URL.Port() != "" && req.URL.Port() != "443") {
		return errors.New("AWS signing scope does not match the destination")
	}
	if len(req.Header.Values("Authorization")) != 1 || req.URL.Query().Has("X-Amz-Credential") || strings.Contains(req.Header.Get("Content-Encoding"), "aws-chunked") {
		return errors.New("multiple signatures, presigning and AWS chunk signing are unsupported")
	}
	prefix, regional := strings.CutSuffix(req.URL.Hostname(), "."+p.Region+".amazonaws.com")
	if regional && credential.Region == p.Region {
		for _, endpoint := range p.endpoints() {
			if endpoint.prefix == prefix && endpoint.service == credential.Service {
				return nil
			}
		}
	}
	return errors.New("AWS signing scope does not match the destination")
}

func (s *Session) Sign(req *http.Request, service string, bufferedBody []byte) error {
	hash := req.Header.Get("X-Amz-Content-Sha256")
	switch {
	case hash == "":
		if bufferedBody == nil && req.Body != nil && req.Body != http.NoBody && req.ContentLength != 0 {
			return errors.New("AWS streaming request requires a payload hash")
		}
		digest := sha256.Sum256(bufferedBody)
		hash = hex.EncodeToString(digest[:])
	case hash == "UNSIGNED-PAYLOAD" && service == "s3":
	default:
		if decoded, err := hex.DecodeString(hash); err != nil || len(decoded) != sha256.Size {
			return errors.New("unsupported AWS payload signature")
		}
	}
	err := v4.NewSigner().SignHTTP(req.Context(), s.Role, req, hash, service, s.Profile.Region, time.Now(), func(o *v4.SignerOptions) {
		o.DisableURIPathEscaping = service == "s3" // S3 object keys already have their wire escaping.
	})
	if err != nil {
		return fmt.Errorf("sign AWS request: %w", err)
	}
	return nil
}
