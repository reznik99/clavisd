package prompt

import (
	"context"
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

func TestTouchClosesWithTheKeyOrCancelsIt(t *testing.T) {
	for _, userCloses := range []bool{false, true} {
		name, script := "key finishes", "#!/bin/sh\nexec sleep 30\n"
		if userCloses {
			name, script = "user closes prompt", "#!/bin/sh\nexit 1\n"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			for _, tool := range []string{"zenity", "osascript"} {
				if err := os.WriteFile(filepath.Join(dir, tool), []byte(script), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			dismiss, err := Touch(ctx, "Touch the test key", cancel)
			if err != nil {
				t.Fatal(err)
			}
			defer dismiss()
			if userCloses {
				select {
				case <-ctx.Done():
				case <-time.After(5 * time.Second):
					t.Fatal("closing the prompt did not cancel the key operation")
				}
			} else if ctx.Err() != nil {
				t.Fatal("prompt cancelled before the key finished")
			}
		})
	}
}
