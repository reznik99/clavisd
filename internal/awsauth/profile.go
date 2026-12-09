// Package awsauth implements host-side IAM Identity Center login and AWS request signing.
package awsauth

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/ini.v1"
)

type Profile struct {
	Region, SSORegion, Account, Role string
	StartURL                         string   `json:"-"`
	Scopes                           []string `json:"-"`
}

var (
	// The region and account go into hostnames that may receive role credentials.
	regionName = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]+$`)
	accountID  = regexp.MustCompile(`^[0-9]{12}$`)
)

// ReadProfile reads only the AWS configuration file. The daemon never reads AWS credential caches.
func ReadProfile(name string) (Profile, error) {
	path := os.Getenv("AWS_CONFIG_FILE")
	if path == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return Profile{}, fmt.Errorf("find AWS config: %w", err)
		}
		path = filepath.Join(home, ".aws", "config")
	}
	config, err := ini.LoadSources(ini.LoadOptions{AllowNestedValues: true}, path)
	if err != nil {
		return Profile{}, fmt.Errorf("read AWS config: %w", err)
	}
	sectionName := "profile " + name
	if name == "default" {
		sectionName = name
	}
	profile, err := config.GetSection(sectionName)
	if err != nil {
		return Profile{}, fmt.Errorf("find AWS profile: %w", err)
	}
	session, err := config.GetSection("sso-session " + profile.Key("sso_session").String())
	if err != nil {
		return Profile{}, fmt.Errorf("find profile's SSO session: %w", err)
	}
	ssoRegion := session.Key("sso_region").String()
	p := Profile{
		Region:    profile.Key("region").MustString(ssoRegion),
		Account:   profile.Key("sso_account_id").String(),
		Role:      profile.Key("sso_role_name").String(),
		SSORegion: ssoRegion,
		StartURL:  session.Key("sso_start_url").String(),
		Scopes:    strings.Fields(strings.ReplaceAll(session.Key("sso_registration_scopes").String(), ",", " ")),
	}
	if len(p.Scopes) == 0 {
		p.Scopes = []string{"sso:account:access"}
	}
	start, err := url.Parse(p.StartURL)
	if err != nil || start.Scheme != "https" || start.Hostname() == "" || start.User != nil ||
		!regionName.MatchString(p.Region) || !regionName.MatchString(p.SSORegion) || !accountID.MatchString(p.Account) || p.Role == "" {
		return Profile{}, errors.New("AWS profile requires a region, SSO region, HTTPS start URL, account ID and role name")
	}
	return p, nil
}

// Both VM setup and signing use this list. ECR and account-specific DynamoDB hosts
// use a different DNS prefix from their SigV4 service name.
func (p Profile) endpoints() []struct{ prefix, service string } {
	return []struct{ prefix, service string }{
		{"sts", "sts"}, {"ecs", "ecs"}, {"lambda", "lambda"}, {"logs", "logs"},
		{"s3", "s3"}, {"ssm", "ssm"}, {"secretsmanager", "secretsmanager"},
		{"api.ecr", "ecr"}, {"dynamodb", "dynamodb"}, {p.Account + ".ddb", "dynamodb"},
	}
}

func (p Profile) Hosts() []string {
	var hosts []string
	for _, endpoint := range p.endpoints() {
		hosts = append(hosts, endpoint.prefix+"."+p.Region+".amazonaws.com")
	}
	slices.Sort(hosts)
	return hosts
}
