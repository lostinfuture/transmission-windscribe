// Command ws-supervisor is PID 1 for the transmission-windscribe image.
package main

import (
	"fmt"
	"os"
	"os/exec"
	"strings"

	"transmission-windscribe/internal/supervisor"
)

var (
	version      = "dev"
	transmission = "4.1.4"
)

func main() {
	os.Exit(run(os.Args[1:], os.Environ()))
}

func run(args, env []string) int {
	cmd := "run"
	if len(args) > 0 {
		cmd = args[0]
	}
	switch cmd {
	case "version":
		if err := printVersions(); err != nil {
			fmt.Fprintf(os.Stderr, "version: %v\n", err)
			return 1
		}
		return 0
	case "run":
		cfg, err := supervisor.LoadFrom(env)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s\n", err.Error())
			return 1
		}
		if err := supervisor.Run(cfg); err != nil {
			fmt.Fprintf(os.Stderr, "%s\n", err.Error())
			return 1
		}
		return 0
	case "healthcheck":
		if err := supervisor.Healthcheck(); err != nil {
			fmt.Fprintf(os.Stderr, "healthcheck: %v\n", err)
			return 1
		}
		return 0
	case "drop-exec":
		if err := dropExec(args[1:]); err != nil {
			fmt.Fprintf(os.Stderr, "drop-exec: %v\n", err)
			return 1
		}
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", cmd)
		return 2
	}
}

func printVersions() error {
	fmt.Printf("ws-supervisor %s\n", version)
	out, err := exec.Command("/opt/windscribe/windscribe-cli").CombinedOutput()
	fmt.Print(string(out))
	if err != nil {
		return fmt.Errorf("windscribe-cli: %w", err)
	}
	verBytes, err := os.ReadFile("/etc/windscribe-cli.version")
	if err != nil {
		return fmt.Errorf("read /etc/windscribe-cli.version: %w", err)
	}
	windscribe := strings.TrimSpace(string(verBytes))
	if windscribe == "" {
		return fmt.Errorf("/etc/windscribe-cli.version is empty")
	}
	if !strings.Contains(string(out), windscribe) {
		return fmt.Errorf("windscribe-cli output %q does not contain %s", strings.TrimSpace(string(out)), windscribe)
	}
	if err := requireVersion("transmission-daemon", []string{"--version"}, "transmission-daemon "+transmission); err != nil {
		return err
	}
	return requireVersion("/usr/bin/rustnet", []string{"--version"}, "rustnet ")
}

func requireVersion(bin string, args []string, needle string) error {
	out, err := exec.Command(bin, args...).CombinedOutput()
	fmt.Print(string(out))
	if err != nil {
		return fmt.Errorf("%s: %w", bin, err)
	}
	if !strings.Contains(string(out), needle) {
		return fmt.Errorf("%s output %q does not contain %q", bin, strings.TrimSpace(string(out)), needle)
	}
	return nil
}
