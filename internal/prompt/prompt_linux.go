package prompt

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

const (
	exitOK      = 0 // zenity exit code: the OK button
	exitOther   = 1 // zenity exit code: Deny, the extra button, or a closed window
	exitTimeout = 5 // zenity exit code: nobody answered
)

// zenityEnv is what zenity needs: the display, the session bus and directories GTK reads its settings from,
// and the locale. The two extras keep the dialog off the accessibility bus, through which any process of the
// same user could press its buttons. Screen readers cannot see it either.
var zenityEnv = []string{
	"DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "XDG_RUNTIME_DIR", "XDG_SESSION_TYPE", "DBUS_SESSION_BUS_ADDRESS",
	"HOME", "XDG_CONFIG_HOME", "XDG_DATA_DIRS", "XDG_CURRENT_DESKTOP", "PATH", "LANG", "LC_ALL",
}

// Password asks for a passphrase or PIN in a dialog, for a daemon with no terminal. label is the title:
// zenity's password dialog has no text of its own.
func Password(label string) ([]byte, error) {
	cmd := exec.CommandContext(context.Background(), "zenity", "--password", "--title="+label, "--timeout="+timeoutSeconds)
	cmd.Env = environment(zenityEnv, "NO_AT_BRIDGE=1", "GTK_A11Y=none")
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("password dialog: %w", err)
	}
	return bytes.TrimSuffix(out, []byte("\n")), nil
}

// Key stays visible until insertion or touch finishes. It can offer a button to use a passphrase instead.
func Key(ctx context.Context, text string, passphrase bool, cancel context.CancelCauseFunc) (func(), error) {
	cmd := exec.CommandContext(ctx, "zenity", "--info", "--title=Clavis", "--text="+text,
		"--no-markup", "--ok-label=Cancel", "--icon-name=dialog-password-symbolic", "--timeout="+timeoutSeconds)
	if passphrase {
		cmd.Args = append(cmd.Args, "--extra-button="+labelPassphrase)
	}
	cmd.Env = environment(zenityEnv, "NO_AT_BRIDGE=1", "GTK_A11Y=none")
	return startKeyPrompt(cmd, cancel)
}

// Notice shows text as a notification, for a daemon with no terminal. A notification takes no focus, so a
// keystroke meant for another window cannot close it. The returned function ends it.
func Notice(text string) func() {
	cmd := exec.CommandContext(context.Background(), "zenity", "--notification", "--text="+text)
	cmd.Env = environment(zenityEnv, "NO_AT_BRIDGE=1", "GTK_A11Y=none")
	if err := cmd.Start(); err != nil {
		return func() {}
	}
	return func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }
}

// Approve shows a GNOME dialog. The client's ctx closes it if the client gives up first.
func Approve(ctx context.Context, r Request) (Decision, error) {
	cmd := exec.CommandContext(ctx, "zenity", "--question",
		"--title=Clavis",
		"--text="+r.message(),
		"--no-markup",
		"--icon-name=dialog-password-symbolic", // Required by zenity 3. Zenity 4 accepts it with a deprecation notice.
		"--ok-label="+labelOnce,
		"--cancel-label="+labelDeny,
		"--extra-button="+labelSession,
		"--default-cancel",
		"--timeout="+timeoutSeconds,
	)
	cmd.Env = environment(zenityEnv, "NO_AT_BRIDGE=1", "GTK_A11Y=none")
	out, err := cmd.Output()

	exitCode := exitOK
	var exit *exec.ExitError
	switch {
	case errors.As(err, &exit):
		exitCode = exit.ExitCode()
	case err != nil:
		return Deny, fmt.Errorf("run zenity: %w", err)
	}
	if exitCode != exitOK && exitCode != exitOther && exitCode != exitTimeout {
		return Deny, fmt.Errorf("zenity exited with %d: %s", exitCode, exit.Stderr)
	}
	return zenityDecision(exitCode, string(out)), nil
}

// zenityDecision reads the extra button from the output: zenity prints its label and exits 1.
func zenityDecision(exitCode int, output string) Decision {
	switch {
	case exitCode == exitOK:
		return AllowOnce
	case exitCode == exitTimeout:
		return Timeout
	case strings.TrimSpace(output) == labelSession:
		return AllowSession
	default:
		return Deny
	}
}

// Message shows an informational dialog with an OK button.
func Message(ctx context.Context, text string) error {
	cmd := exec.CommandContext(ctx, "zenity", "--info", "--no-markup", "--title=Clavis", "--text="+text, "--timeout="+timeoutSeconds)
	cmd.Env = environment(zenityEnv, "NO_AT_BRIDGE=1", "GTK_A11Y=none")
	return cmd.Run()
}
