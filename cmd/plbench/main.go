// Command plbench measures throughput and latency of the Packetloom proxy and
// the list API. It is an operator tool: it is not part of the service.
//
//	plbench proxy -proxy http://127.0.0.1:18080 -user run-1 -pass TOKEN \
//	    -target http://host.docker.internal:5025/ -n 2000 -c 50
//	plbench list -api http://127.0.0.1:18081 -token TOKEN -n 200 -c 8
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type result struct {
	Mode        string         `json:"mode"`
	Requests    int            `json:"requests"`
	Concurrency int            `json:"concurrency"`
	WallSeconds float64        `json:"wall_seconds"`
	RPS         float64        `json:"rps"`
	P50MS       float64        `json:"p50_ms"`
	P95MS       float64        `json:"p95_ms"`
	P99MS       float64        `json:"p99_ms"`
	MaxMS       float64        `json:"max_ms"`
	Status      map[string]int `json:"status"`
	Errors      map[string]int `json:"errors,omitempty"`
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: plbench proxy|list [flags]")
		os.Exit(2)
	}
	mode := os.Args[1]
	if mode == "serve" {
		serve(os.Args[2:])
		return
	}
	fs := flag.NewFlagSet(mode, flag.ExitOnError)
	proxyURL := fs.String("proxy", "http://127.0.0.1:18080", "proxy URL")
	user := fs.String("user", "plbench", "proxy username (session label)")
	pass := fs.String("pass", "", "proxy password (capture token)")
	passFile := fs.String("pass-file", "", "file with the capture token")
	target := fs.String("target", "", "target URL for proxy mode")
	api := fs.String("api", "http://127.0.0.1:18081", "API base URL")
	token := fs.String("token", "", "read token for list mode")
	tokenFile := fs.String("token-file", "", "file with the read token")
	query := fs.String("query", "limit=50", "query string for list mode")
	n := fs.Int("n", 1000, "total requests")
	c := fs.Int("c", 20, "concurrency")
	timeout := fs.Duration("timeout", 30*time.Second, "per-request timeout")
	_ = fs.Parse(os.Args[2:])
	if *n < 1 || *c < 1 {
		// c=0 spawns no workers and RPS would be +Inf, which JSON cannot encode.
		fail("-n and -c must be >= 1")
	}

	*pass = secret(*pass, *passFile)
	*token = secret(*token, *tokenFile)

	var client *http.Client
	var build func(i int) (*http.Request, error)
	switch mode {
	case "proxy":
		if *target == "" {
			fail("-target is required")
		}
		pu, err := url.Parse(*proxyURL)
		if err != nil {
			fail(err.Error())
		}
		pu.User = url.UserPassword(*user, *pass)
		proxyFn := http.ProxyURL(pu)
		if *proxyURL == "" {
			proxyFn = nil // control: direct to target, without proxy
		}
		tr := &http.Transport{
			Proxy:               proxyFn,
			MaxIdleConns:        *c * 2,
			MaxIdleConnsPerHost: *c * 2,
			IdleConnTimeout:     30 * time.Second,
			// The proxy re-signs with the packetloom CA; the bench does not validate TLS.
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // #nosec G402 -- benchmark intentionally ignores proxy re-signing
		}
		client = &http.Client{Transport: tr, Timeout: *timeout}
		sep := "?"
		if strings.Contains(*target, "?") {
			sep = "&"
		}
		build = func(i int) (*http.Request, error) {
			return http.NewRequest(http.MethodGet, fmt.Sprintf("%s%splbench=%d", *target, sep, i), nil) // #nosec G704 -- benchmark target supplied by operator
		}
	case "list":
		tr := &http.Transport{Proxy: nil, MaxIdleConnsPerHost: *c * 2}
		client = &http.Client{Transport: tr, Timeout: *timeout}
		build = func(int) (*http.Request, error) {
			req, err := http.NewRequest(http.MethodGet, strings.TrimRight(*api, "/")+"/v1/captures?"+*query, nil) // #nosec G704 -- operator-supplied API URL
			if err == nil {
				req.Header.Set("Authorization", "Bearer "+*token)
			}
			return req, err
		}
	default:
		fail("unknown mode " + mode)
	}

	res := run(mode, client, build, *n, *c)
	out, _ := json.MarshalIndent(res, "", "  ")
	fmt.Println(string(out))
}

func run(mode string, client *http.Client, build func(int) (*http.Request, error), n, c int) result {
	lat := make([]float64, n)
	var mu sync.Mutex
	status := map[string]int{}
	errs := map[string]int{}
	var next int64 = -1
	start := time.Now()
	var wg sync.WaitGroup
	for w := 0; w < c; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(atomic.AddInt64(&next, 1))
				if i >= n {
					return
				}
				req, err := build(i)
				if err != nil {
					fail(err.Error())
				}
				ctx, cancel := context.WithTimeout(context.Background(), client.Timeout)
				t0 := time.Now()
				resp, err := client.Do(req.WithContext(ctx))
				key := ""
				if err != nil {
					key = "error"
					mu.Lock()
					errs[shortErr(err)]++
					mu.Unlock()
				} else {
					_, _ = io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
					key = fmt.Sprint(resp.StatusCode)
				}
				cancel()
				lat[i] = float64(time.Since(t0).Microseconds()) / 1000
				mu.Lock()
				status[key]++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	wall := time.Since(start).Seconds()
	sorted := append([]float64(nil), lat...)
	sort.Float64s(sorted)
	pct := func(p float64) float64 {
		if len(sorted) == 0 {
			return 0
		}
		idx := int(p * float64(len(sorted)-1))
		return sorted[idx]
	}
	return result{
		Mode: mode, Requests: n, Concurrency: c, WallSeconds: round(wall),
		RPS: round(float64(n) / wall), P50MS: round(pct(0.50)), P95MS: round(pct(0.95)),
		P99MS: round(pct(0.99)), MaxMS: round(pct(1)), Status: status, Errors: errs,
	}
}

func shortErr(err error) string {
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i >= 0 {
		s = s[i+2:]
	}
	if len(s) > 80 {
		s = s[:80]
	}
	return s
}

func round(v float64) float64 { return float64(int64(v*100)) / 100 }

func secret(value, file string) string {
	if value != "" || file == "" {
		return value
	}
	b, err := os.ReadFile(file) // #nosec G304,G703 -- operator-supplied secret file
	if err != nil {
		fail(err.Error())
	}
	return strings.TrimSpace(string(b))
}

func fail(msg string) {
	fmt.Fprintln(os.Stderr, "plbench:", msg)
	os.Exit(1)
}

// serve starts a trivial, fast HTTP target to isolate the proxy cost.
func serve(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	addr := fs.String("addr", "0.0.0.0:18099", "listen address")
	_ = fs.Parse(args)
	body := []byte(strings.Repeat("packetloom-bench ", 64))
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write(body)
	})
	fmt.Fprintln(os.Stderr, "plbench: serving on", *addr)
	server := &http.Server{
		Addr:              *addr,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	if err := server.ListenAndServe(); err != nil { // #nosec G114 -- explicit server timeouts above
		fail(err.Error())
	}
}
