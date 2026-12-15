package oauth

import (
	"context"
	"net/http"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/endpoints"
)

// GitHub is the login of the GitHub CLI. Its device login needs no client secret.
var GitHub = Provider{
	Config: &oauth2.Config{
		ClientID: "178c6fc778ccc68e1d6a",
		// offline_access asks for a token that expires and a refresh token, as gh --expiring does.
		Scopes: []string{"repo", "read:org", "gist", "offline_access"},
		Endpoint: oauth2.Endpoint{
			DeviceAuthURL: endpoints.GitHub.DeviceAuthURL,
			TokenURL:      endpoints.GitHub.TokenURL,
			AuthStyle:     oauth2.AuthStyleInParams,
		},
	},
	Hosts: []string{"api.github.com", "github.com", "uploads.github.com"},
	Setup: func(_ context.Context, _ *http.Client, stub string, _ Login) (string, error) {
		return "export GH_TOKEN=" + stub, nil
	},
}
