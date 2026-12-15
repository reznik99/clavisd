package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"charm.land/huh/v2"
	"golang.org/x/term"

	"github.com/reznik99/clavisd/internal/fido2"
	"github.com/reznik99/clavisd/internal/store"
)

// fill returns the flag's value, or asks for it when a terminal is attached. Without one, a missing flag
// is an error, so a script fails instead of hanging on a prompt.
func (a App) fill(ctx context.Context, value, flag, label string) (string, error) {
	if value != "" {
		return value, nil
	}
	if !a.Interactive {
		return "", fmt.Errorf("missing --%s", flag)
	}
	answer, err := a.ReadLine(ctx, label, false)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", flag, err)
	}
	if value = strings.TrimSpace(string(answer)); value == "" {
		return "", fmt.Errorf("missing --%s", flag)
	}
	a.say("%s: %s", label, value)
	return value, nil
}

// choose offers a menu on the terminal. The first option is the default.
func (a App) choose(ctx context.Context, label string, options []string) (int, error) {
	if !a.Interactive {
		// Use the only option when no interactive terminal is available.
		if len(options) == 1 {
			return 0, nil
		}
		return 0, fmt.Errorf("%s: %d choices and no terminal to ask on", label, len(options))
	}
	choice, err := a.Select(ctx, label, options)
	if err != nil {
		return 0, fmt.Errorf("read choice: %w", err)
	}
	a.say("%s: %s", label, options[choice])
	return choice, nil
}

func enrollmentLabel(ctx context.Context, device fido2.Device, slots []store.Slot) string {
	name := device.DisplayName(ctx)
	status := ""
	for _, slot := range slots {
		if slot.Backend != store.BackendFIDO2 {
			continue
		}
		switch err := device.ProbeCredential(ctx, slot.Credential); {
		case err == nil:
			label := fmt.Sprintf("%s (enrolled, slot %d)", name, slot.ID)
			if slot.Label != "" && slot.Label != device.Name {
				label += " · " + slot.Label
			}
			return huh.ThemeBase(false).Focused.Option.Faint(true).Render(label)
		case !errors.Is(err, fido2.ErrNotFound):
			status = " (enrollment unknown)"
		}
	}
	return name + status
}

// printEntries prints audit entries as a table.
func (a App) printEntries(entries []store.AuditEntry) error {
	table := tabwriter.NewWriter(a.Out, 0, 0, 2, ' ', 0)
	if _, err := fmt.Fprintln(table, "TIME (UTC)\tSECRET\tDECISION\tMETHOD\tURL"); err != nil {
		return fmt.Errorf("print header: %w", err)
	}
	for _, e := range entries {
		_, err := fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%s\n", e.At.Format(time.DateTime), e.Secret, e.Decision, e.Method, e.URL)
		if err != nil {
			return fmt.Errorf("print entry: %w", err)
		}
	}
	if err := table.Flush(); err != nil {
		return fmt.Errorf("print table: %w", err)
	}
	return nil
}

// say prints guidance and diagnostics. A failed write does not fail the command.
func (a App) say(format string, args ...any) {
	_, _ = fmt.Fprintf(a.Err, format+"\n", args...)
}

// keyPrompt shows insertion or touch guidance until dismissed. Terminal commands print it instead.
func (a App) keyPrompt(ctx context.Context, text string, passphrase bool, cancel context.CancelCauseFunc) (func(), error) {
	if a.PromptKey == nil {
		a.say("%s", text)
		return func() {}, nil
	}
	return a.PromptKey(ctx, text, passphrase, cancel)
}

func readLine(ctx context.Context, label string, isHidden bool) ([]byte, error) {
	var answer string
	input := huh.NewInput().
		Title(label).
		Value(&answer)
	if isHidden {
		input.EchoMode(huh.EchoModePassword)
	}
	if err := runPrompt(ctx, input); err != nil {
		return nil, err
	}
	return []byte(answer), nil
}

func selectOption(ctx context.Context, label string, options []string) (int, error) {
	items := make([]huh.Option[int], len(options))
	for i, option := range options {
		items[i] = huh.NewOption(option, i)
	}
	var choice int
	input := huh.NewSelect[int]().
		Title(label).
		Options(items...).
		Value(&choice)
	err := runPrompt(ctx, input)
	return choice, err
}

// Huh reads from the terminal when stdin is a pipe, leaving a piped secret untouched.
func runPrompt(ctx context.Context, field huh.Field) error {
	// Accessible mode ignores context cancellation, including a completed browser callback.
	err := huh.NewForm(huh.NewGroup(field)).
		WithAccessible(false).
		RunWithContext(ctx)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return fmt.Errorf("prompt: %w", err)
	}
	return nil
}

// readSecret reads from stdin, never from an argument: arguments show in ps and in shell history.
func readSecret() ([]byte, error) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		return readLine(context.Background(), "Secret", true)
	}
	value, err := io.ReadAll(os.Stdin)
	if err != nil {
		return nil, fmt.Errorf("read stdin: %w", err)
	}
	return value, nil
}
