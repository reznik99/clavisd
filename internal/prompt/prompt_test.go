package prompt

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestEnvironment(t *testing.T) {
	t.Setenv("CLAVIS_TEST_KEEP", "kept")
	t.Setenv("CLAVIS_TEST_DROP", "dropped")
	got := environment([]string{"CLAVIS_TEST_KEEP", "CLAVIS_TEST_UNSET"}, "EXTRA=1")
	want := []string{"CLAVIS_TEST_KEEP=kept", "EXTRA=1"}
	if !slices.Equal(got, want) {
		t.Errorf("environment() = %q, want %q", got, want)
	}
}

func TestKeyPromptClosesWithTheKeyOrCancelsIt(t *testing.T) {
	for _, tt := range []struct {
		name   string
		script string
		cause  error
	}{
		{"key finishes", "exec sleep 30", nil},
		{"cancel", "exit 1", context.Canceled},
		{"timeout", "exit 5", context.Canceled},
		{"passphrase macOS", "echo 'Use passphrase'", ErrUsePassphrase},
		{"passphrase Linux", "echo 'Use passphrase'; exit 1", ErrUsePassphrase},
		{"failed dialog", "echo 'Use passphrase'; exit 5", context.Canceled},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			for _, tool := range []string{"zenity", "osascript"} {
				if err := os.WriteFile(filepath.Join(dir, tool), []byte("#!/bin/sh\n"+tt.script+"\n"), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			dismiss, err := Key(ctx, "Insert the test key", true, cancel)
			if err != nil {
				t.Fatal(err)
			}
			defer dismiss()
			if tt.cause != nil {
				select {
				case <-ctx.Done():
					if !errors.Is(context.Cause(ctx), tt.cause) {
						t.Fatalf("cause = %v, want %v", context.Cause(ctx), tt.cause)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("closing the prompt did not cancel the key operation")
				}
			} else if ctx.Err() != nil {
				t.Fatal("prompt cancelled before the key finished")
			}
		})
	}
}
