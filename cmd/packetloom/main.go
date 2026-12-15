// Command packetloom composes and runs the Packetloom service.
//
// Subcommands:
//
//	packetloom serve --config PATH   starts the full service
//	packetloom recover --config PATH reconciles actions and allows abandoning
//	packetloom healthcheck --url URL checks readiness for healthchecks
//	packetloom version               prints version and pinned toolchains
//
// The concrete composition of modules lives in serve.go; this file only
// interprets the command line and translates errors into exit codes.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"
)

// Values injected with -ldflags in the image; "dev" is explicit and does not
// claim to be a published version.
var (
	version   = "dev"
	commit    = "unknown"
	buildDate = "unknown"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}

	switch args[0] {
	case "serve":
		if err := runServe(args[1:], stderr); err != nil {
			fmt.Fprintf(stderr, "packetloom: %v\n", err)
			return 1
		}
		return 0
	case "migrate":
		if err := runMigrate(args[1:], stderr); err != nil {
			fmt.Fprintf(stderr, "packetloom: migrate: %v\n", err)
			return 1
		}
		return 0
	case "recover":
		if err := runRecover(args[1:], stdout, stderr); err != nil {
			fmt.Fprintf(stderr, "packetloom: recover: %v\n", err)
			return 1
		}
		return 0
	case "healthcheck":
		if err := runHealthcheck(args[1:]); err != nil {
			fmt.Fprintf(stderr, "packetloom: healthcheck: %v\n", err)
			return 1
		}
		return 0
	case "keygen":
		if err := runKeygen(args[1:], stdout, stderr); err != nil {
			fmt.Fprintf(stderr, "packetloom: keygen: %v\n", err)
			return 1
		}
		return 0
	case "version", "--version", "-version":
		printVersion(stdout)
		return 0
	case "help", "--help", "-h":
		usage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "packetloom: unknown subcommand %q\n\n", args[0])
		usage(stderr)
		return 2
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `Usage:
packetloom serve [--config PATH]
packetloom migrate [--config PATH] (apply migrations + VACUUM and exit)
packetloom recover [--config PATH] [--project ID] [--abandon ACTION_ID] [--reason TEXT]
packetloom keygen
packetloom healthcheck [--url URL] [--cacert PATH] [--server-name NAME] [--timeout 3s]
packetloom version

serve composes store, capture, context and API/MCP from an optional strict JSON
file plus environment variables (or environment-only mode when no config file is
given). It writes only to the configured durable data directory and listens on
the configured proxy/API addresses.
`)
}

func printVersion(w io.Writer) {
	fmt.Fprintf(w, "packetloom %s\ncommit: %s\nbuild: %s\ngo: %s\n", version, commit, buildDate, runtime.Version())
}

// runHealthcheck queries a local HTTP endpoint and requires 200. It does not
// print bodies or secrets: only a bounded error for the operator.
func runHealthcheck(args []string) error {
	fs := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	url := fs.String("url", "", "local HTTP(S) URL to query (for example http://127.0.0.1:18081/readyz)")
	timeout := fs.Duration("timeout", 3*time.Second, "total query timeout")
	caCert := fs.String("cacert", "", "PEM CA/certificate file to trust HTTPS")
	serverName := fs.String("server-name", "", "expected TLS server name (optional; defaults to URL host)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*url) == "" {
		return errors.New("missing --url")
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	if *timeout <= 0 {
		return fmt.Errorf("--timeout must be positive")
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, *url, nil)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	// The healthcheck never follows redirects or sends credentials.
	transport := &http.Transport{}
	if *caCert != "" || *serverName != "" {
		tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
		if *serverName != "" {
			tlsConfig.ServerName = *serverName
		}
		if *caCert != "" {
			raw, err := os.ReadFile(*caCert)
			if err != nil {
				return fmt.Errorf("read --cacert: %w", err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(raw) {
				return errors.New("--cacert does not contain valid PEM certificates")
			}
			tlsConfig.RootCAs = pool
		}
		transport.TLSClientConfig = tlsConfig
	}
	client := &http.Client{
		Timeout:   *timeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s returned HTTP %d", req.URL.Path, resp.StatusCode)
	}
	return nil
}
