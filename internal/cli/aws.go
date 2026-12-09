package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/reznik99/clavisd/internal/awsauth"
	"github.com/reznik99/clavisd/internal/store"
)

// LoginAWS reads the host profile and prints the matching stub configuration for the VM.
func (a App) LoginAWS(ctx context.Context, name string) error {
	name, err := a.fill(ctx, name, "profile", "AWS profile")
	if err != nil {
		return err
	}
	// The name goes into a stub and into a printed AWS CLI argument.
	if !store.ValidName(name) || strings.HasPrefix(name, "-") {
		return errors.New("AWS profile names must start with a lowercase letter or digit and contain only lowercase letters, digits or hyphens")
	}
	profile, err := awsauth.ReadProfile(name)
	if err != nil {
		return fmt.Errorf("read AWS profile: %w", err)
	}
	if err := a.unlock(ctx); err != nil {
		return fmt.Errorf("unlock database: %w", err)
	}
	session, err := awsauth.Login(ctx, profile, a.readLoginCallback)
	if err != nil {
		return fmt.Errorf("log in to AWS: %w", err)
	}
	value, err := json.Marshal(session)
	if err != nil {
		return fmt.Errorf("encode AWS session: %w", err)
	}
	stub, err := a.Store.SaveSecret(ctx, store.KindAWS, "aws-"+name, profile.Hosts(), value)
	if err != nil {
		return fmt.Errorf("save AWS session: %w", err)
	}
	_, err = fmt.Fprintf(a.Out, "Run in the VM with a new credentials-only profile:\n\n"+
		"aws configure set aws_access_key_id %s --profile %s\n"+
		"aws configure set aws_secret_access_key clavis-placeholder --profile %s\n"+
		"aws configure set region %s --profile %s\n"+
		"aws configure set s3.addressing_style path --profile %s\n", stub, name, name, profile.Region, name, name)
	if err != nil {
		return fmt.Errorf("print AWS setup: %w", err)
	}
	return nil
}
