// Package prompt asks the person questions on the terminal, never on the
// record stream. It is opened only for resolve; check never asks anything.
package prompt

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/astr4liteEx/chainkit/cli"
	"github.com/astr4liteEx/chainkit/term"
)

// Prompter is the questions resolve may ask. Tests supply a scripted one.
type Prompter interface {
	// Choose shows numbered options and returns the chosen 0-based index.
	// answered is false when the person left it undecided.
	Choose(question string, options []string) (index int, answered bool, err error)
	// Yes asks a question that only an explicit yes answers.
	Yes(question string) (bool, error)
}

// Open opens the controlling terminal. Opening fails when there is no
// terminal, so a noninteractive run can fail clearly instead of guessing.
func Open() (Prompter, error) {
	f, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	if !cli.IsTerminal(f) {
		_ = f.Close()
		return nil, errors.New("/dev/tty is not a terminal")
	}
	return &terminal{f: f, r: bufio.NewReader(f)}, nil
}

type terminal struct {
	f *os.File
	r *bufio.Reader
}

func (t *terminal) Close() {
	if t != nil && t.f != nil {
		_ = t.f.Close()
	}
}

func (t *terminal) Choose(question string, options []string) (int, bool, error) {
	if len(options) == 0 {
		return 0, false, nil
	}
	fmt.Fprintf(t.f, "%s\n", term.CleanLine(question))
	for i, option := range options {
		fmt.Fprintf(t.f, "  %d. %s\n", i+1, term.CleanLine(option))
	}
	for {
		fmt.Fprintf(t.f, "Which one? [1-%d, or enter to leave it] ", len(options))
		line, err := t.r.ReadString('\n')
		if err != nil && line == "" {
			return 0, false, err
		}
		answer := strings.TrimSpace(line)
		if answer == "" {
			return 0, false, nil
		}
		n, parseErr := strconv.Atoi(answer)
		if parseErr == nil && n >= 1 && n <= len(options) {
			return n - 1, true, nil
		}
		fmt.Fprintf(t.f, "Please answer 1-%d, or press enter to leave it.\n", len(options))
	}
}

func (t *terminal) Yes(question string) (bool, error) {
	fmt.Fprintf(t.f, "%s [y/N] ", term.CleanLine(question))
	line, err := t.r.ReadString('\n')
	if err != nil && line == "" {
		return false, err
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true, nil
	}
	return false, nil
}
