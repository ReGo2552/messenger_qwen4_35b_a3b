// Package prompt reads secrets from the user: without echo on a terminal,
// or as a single line from stdin when input is piped (useful for scripts
// and tests).
package prompt

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"

	"golang.org/x/term"
)

var (
	stdinReader     *bufio.Reader
	stdinReaderOnce sync.Once
)

func stdin() *bufio.Reader {
	stdinReaderOnce.Do(func() {
		stdinReader = bufio.NewReader(os.Stdin)
	})
	return stdinReader
}

// ReadPassword prints prompt and reads one password. On a terminal the
// input is not echoed; when stdin is piped the first line is used.
func ReadPassword(prompt string) (string, error) {
	fmt.Fprint(os.Stdout, prompt)

	if term.IsTerminal(int(os.Stdin.Fd())) {
		pw, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stdout)
		if err != nil {
			return "", fmt.Errorf("read password: %w", err)
		}
		s := string(pw)
		if s == "" {
			return "", errors.New("empty password")
		}
		return s, nil
	}

	line, err := stdin().ReadString('\n')
	if err != nil && line == "" {
		return "", fmt.Errorf("read password from stdin: %w", err)
	}
	s := strings.TrimRight(line, "\r\n")
	if s == "" {
		return "", errors.New("empty password")
	}
	return s, nil
}
