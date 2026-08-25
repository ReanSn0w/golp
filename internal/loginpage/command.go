package loginpage

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/term"
)

// Run dispatches the login-page command line interface.
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer, version string) error {
	command := "serve"
	if len(args) > 0 {
		command = args[0]
		args = args[1:]
	}

	switch command {
	case "serve":
		if len(args) != 0 {
			return errors.New("serve does not accept arguments")
		}
		cfg, err := loadConfigFromEnv()
		if err != nil {
			return err
		}
		logger := slog.New(slog.NewTextHandler(stderr, nil))
		return serve(cfg, logger)
	case "hash-password":
		return hashPassword(args, stdin, stdout, stderr)
	case "version", "--version", "-version":
		fmt.Fprintln(stdout, version)
		return nil
	case "help", "--help", "-h":
		printUsage(stdout)
		return nil
	default:
		return fmt.Errorf("unknown command %q", command)
	}
}

func hashPassword(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("hash-password", flag.ContinueOnError)
	flags.SetOutput(stderr)
	cost := flags.Int("cost", 12, "bcrypt cost")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("password must be entered at the prompt or piped through stdin")
	}

	var password []byte
	if file, ok := stdin.(*os.File); ok && term.IsTerminal(int(file.Fd())) {
		fmt.Fprint(stderr, "Password: ")
		value, err := term.ReadPassword(int(file.Fd()))
		fmt.Fprintln(stderr)
		if err != nil {
			return fmt.Errorf("read password: %w", err)
		}
		password = value
	} else {
		value, err := io.ReadAll(io.LimitReader(stdin, 4097))
		if err != nil {
			return fmt.Errorf("read password: %w", err)
		}
		if len(value) > 4096 {
			return errors.New("password is too long")
		}
		password = []byte(strings.TrimSuffix(strings.TrimSuffix(string(value), "\n"), "\r"))
	}
	if len(password) == 0 {
		return errors.New("password must not be empty")
	}

	hash, err := bcrypt.GenerateFromPassword(password, *cost)
	if err != nil {
		return fmt.Errorf("hash password: %w", err)
	}
	fmt.Fprintln(stdout, string(hash))
	return nil
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `Usage:
  login-page serve                 Start the authentication proxy (default)
  login-page hash-password [-cost] Read a password and print its bcrypt hash
  login-page version               Print the build version`)
}
