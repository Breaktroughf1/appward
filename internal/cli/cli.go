// Package cli implements the appward command line.
package cli

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Breaktroughf1/appward/internal/detect"
	"github.com/Breaktroughf1/appward/internal/finding"
	"github.com/Breaktroughf1/appward/internal/probe"
	"github.com/Breaktroughf1/appward/internal/report"
	"github.com/Breaktroughf1/appward/internal/source"
	"github.com/Breaktroughf1/appward/internal/supabase"
)

// Exit codes.
const (
	ExitOK      = 0
	ExitPolicy  = 1
	ExitUsage   = 2
	ExitRuntime = 3
)

// Version is set at build time.
var Version = "dev"

// Env carries process dependencies for testing.
type Env struct {
	Stdout, Stderr io.Writer
	// ProbeClient overrides the HTTP client used for probes (tests).
	ProbeClient *http.Client
	// WebClient overrides the HTTP client used to fetch web targets (tests).
	WebClient *http.Client
	Now       func() time.Time
}

type usageError struct{ error }
type policyError struct{ error }

const topUsage = `appward: see what your shipped app gives away, and what each key can reach.

Usage:
  appward scan [flags] <path|app.apk|app.ipa|https://url>...
  appward rules
  appward version

Run "appward scan -h" for flags.
Exit codes: 0 ok, 1 findings at/above --fail-on, 2 usage error, 3 runtime error.
`

// Run executes the CLI.
func Run(args []string, env Env) int {
	if len(args) == 0 {
		fmt.Fprint(env.Stderr, topUsage)
		return ExitUsage
	}
	var err error
	switch args[0] {
	case "scan":
		err = cmdScan(args[1:], env)
	case "rules":
		err = cmdRules(env)
	case "version", "--version":
		fmt.Fprintln(env.Stdout, "appward", Version)
	case "help", "-h", "--help":
		fmt.Fprint(env.Stdout, topUsage)
	default:
		fmt.Fprintf(env.Stderr, "appward: unknown command %q\n\n%s", args[0], topUsage)
		return ExitUsage
	}
	var ue usageError
	var pe policyError
	switch {
	case err == nil, errors.Is(err, flag.ErrHelp):
		return ExitOK
	case errors.As(err, &ue):
		fmt.Fprintf(env.Stderr, "appward: %v\n", err)
		return ExitUsage
	case errors.As(err, &pe):
		fmt.Fprintf(env.Stderr, "appward: %v\n", err)
		return ExitPolicy
	default:
		fmt.Fprintf(env.Stderr, "appward: %v\n", err)
		return ExitRuntime
	}
}

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

func parseInterleaved(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, err
			}
			return nil, usageError{err}
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return pos, nil
		}
		if rest[0] == "--" {
			return append(pos, rest[1:]...), nil
		}
		pos, args = append(pos, rest[0]), rest[1:]
	}
}

func cmdScan(args []string, env Env) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	var migrations listFlag
	fs.Var(&migrations, "migrations", "Supabase migrations directory to analyse for RLS (repeatable; supabase/migrations inside scanned folders is found automatically)")
	doProbe := fs.Bool("probe", false, "run read-only, count-only checks against the backends found (requires --i-own-this)")
	owner := fs.Bool("i-own-this", false, "attest that you own, or are authorised to test, every backend the app uses")
	budget := fs.Int("probe-budget", 400, "maximum number of probe requests")
	format := fs.String("format", "text", "output format: "+strings.Join(report.Formats, ", "))
	output := fs.String("output", "", "write the report to a file")
	fs.StringVar(output, "o", "", "shorthand for --output")
	failOn := fs.String("fail-on", "high", "exit 1 at or above: info, low, medium, high, critical, none")
	ignoreFile := fs.String("ignore-file", ".appwardignore", "file of fingerprints or rule IDs to suppress, one per line")
	hideInfo := fs.Bool("hide-info", false, "omit info-level findings (public identifiers) from the report")
	allowHTTP := fs.Bool("allow-http", false, "allow plain-http web targets (local testing)")
	fs.Usage = func() {
		fmt.Fprint(env.Stderr, "Usage: appward scan [flags] <path|app.apk|app.ipa|https://url>...\n\nFlags:\n")
		fs.PrintDefaults()
	}
	targets, err := parseInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(targets) == 0 {
		return usageError{errors.New("scan needs at least one target")}
	}
	threshold, err := finding.ParseSeverity(*failOn)
	if err != nil {
		return usageError{err}
	}
	if *doProbe && !*owner {
		return usageError{errors.New("--probe sends requests to the backends your app uses; add --i-own-this to confirm you own them or are authorised to test them")}
	}
	if !validFormat(*format) {
		return usageError{fmt.Errorf("unknown format %q", *format)}
	}

	ctx := context.Background()
	fetcher := source.NewFetcher(*allowHTTP)
	if env.WebClient != nil {
		fetcher.Client = env.WebClient
	}
	w := &source.Walker{Limits: source.DefaultLimits, Fetcher: fetcher,
		Warn: func(s string) { fmt.Fprintf(env.Stderr, "warning: %s\n", s) }}
	sc := detect.NewScanner()
	for _, t := range targets {
		if err := w.Walk(ctx, t, func(a source.Artifact) error {
			sc.Add(detect.Prepare(a))
			return nil
		}); err != nil {
			return fmt.Errorf("%s: %w", t, err)
		}
		if st, err := os.Stat(t); err == nil && st.IsDir() {
			if m := filepath.Join(t, "supabase", "migrations"); isDir(m) && !contains(migrations, m) {
				migrations = append(migrations, m)
			}
		}
	}
	inv := sc.Finish()
	all := inv.Findings

	var migTables []string
	for _, dir := range migrations {
		a, err := supabase.AnalyzeDir(dir)
		if err != nil {
			return usageError{err}
		}
		all = append(all, a.Findings...)
		migTables = append(migTables, a.Tables...)
	}

	rep := &report.Report{Version: Version, Targets: targets, Artifacts: inv.Artifacts,
		Probed: *doProbe, Migrations: len(migrations) > 0}
	if *doProbe {
		fmt.Fprintln(env.Stderr, "probing with owner attestation (read-only, count-only)…")
		p := probe.New()
		p.Budget = *budget
		if env.ProbeClient != nil {
			p.Client, p.Delay = env.ProbeClient, 0
		}
		p.Log = func(s string) { rep.ProbeErrors = append(rep.ProbeErrors, s) }
		for _, proj := range inv.Supabase {
			fs, err := p.Supabase(ctx, proj, migTables)
			all = append(all, fs...)
			if err != nil {
				rep.ProbeErrors = append(rep.ProbeErrors, err.Error())
			}
		}
		fbFindings, err := p.Firebase(ctx, inv.Firebase)
		all = append(all, fbFindings...)
		if err != nil {
			rep.ProbeErrors = append(rep.ProbeErrors, err.Error())
		}
		// Bare-token checks run before AWS pairing: AWS search can try
		// many combinations, and must not consume the budget that token
		// checks would have had. AWS pairs are then checked separately
		// so the report can name the account and ARN type; Secrets is
		// given only the bare tokens so no pair is probed twice. This
		// whole block runs only with --probe.
		live, err := p.Secrets(ctx, withoutAWS(inv.Secrets))
		if err != nil {
			rep.ProbeErrors = append(rep.ProbeErrors, err.Error())
		}
		awsLive, awsIdent, err := p.AWS(ctx, inv.Secrets)
		if err != nil {
			rep.ProbeErrors = append(rep.ProbeErrors, err.Error())
		}
		for fp, lv := range awsLive {
			live[fp] = lv
		}
		for i := range all {
			if id, ok := awsIdent[all[i].Fingerprint]; ok {
				detail := "verified live: AWS STS accepted this key pair"
				switch {
				case id.AccountID != "" && id.ARNType != "":
					detail += fmt.Sprintf(" for account %s (%s)", id.AccountID, id.ARNType)
				case id.AccountID != "":
					detail += " for account " + id.AccountID
				case id.ARNType != "":
					detail += " (" + id.ARNType + ")"
				}
				all[i].Probed = true
				all[i].Detail = joinDetail(all[i].Detail, detail)
				continue
			}
			switch live[all[i].Fingerprint] {
			case probe.Live:
				all[i].Probed = true
				all[i].Detail = joinDetail(all[i].Detail, "verified live: the provider accepted this key")
			case probe.Rejected:
				if all[i].Provider == "aws" {
					// A failed guessed AWS pair does not prove either
					// member invalid; keep the static severity.
					continue
				}
				all[i].Probed = true
				all[i].SetSeverity(finding.Low)
				all[i].Detail = joinDetail(all[i].Detail, "rejected by the provider (revoked or invalid); remove it from the build")
			}
		}
		fmt.Fprintf(env.Stderr, "probe requests sent: %d\n", p.Used())
	}

	ignored, err := loadIgnore(*ignoreFile)
	if err != nil {
		return err
	}
	var kept []finding.Finding
	for _, f := range all {
		if ignored[f.Fingerprint] || ignored[f.RuleID] {
			rep.Suppressed++
			continue
		}
		if *hideInfo && f.Severity == finding.Info {
			continue
		}
		kept = append(kept, f)
	}
	if kept == nil {
		kept = []finding.Finding{} // JSON consumers get [] rather than null
	}
	finding.Sort(kept)
	rep.Findings = kept
	refs := make([]string, 0, len(inv.Supabase))
	for _, p := range inv.Supabase {
		refs = append(refs, p.Ref)
	}
	rep.Backends = report.BuildBackends(kept, refs, *doProbe, len(migrations) > 0)

	out := env.Stdout
	color := false
	if *output != "" {
		f, err := os.Create(*output)
		if err != nil {
			return err
		}
		defer f.Close()
		out = f
	} else if *format == "text" {
		color = isTerminal(env.Stdout)
	}
	if err := report.Write(out, rep, report.Options{Format: *format, Color: color}); err != nil {
		return err
	}
	if len(kept) > 0 && finding.Max(kept) >= threshold {
		return policyError{fmt.Errorf("findings at or above %q", *failOn)}
	}
	return nil
}

// withoutAWS returns only the secrets checked as bare bearer tokens; AWS
// credentials are checked as pairs by probe.Prober.AWS.
func withoutAWS(in []detect.Secret) []detect.Secret {
	out := make([]detect.Secret, 0, len(in))
	for _, s := range in {
		if s.Provider != "aws" {
			out = append(out, s)
		}
	}
	return out
}

func joinDetail(a, b string) string {
	if a == "" {
		return b
	}
	return a + "; " + b
}

func validFormat(f string) bool {
	for _, x := range report.Formats {
		if x == f {
			return true
		}
	}
	return f == "md"
}

func loadIgnore(path string) (map[string]bool, error) {
	out := map[string]bool{}
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		line, _, _ := strings.Cut(s.Text(), "#")
		if line = strings.TrimSpace(line); line != "" {
			out[line] = true
		}
	}
	return out, s.Err()
}

func cmdRules(env Env) error {
	ids := make([]string, 0, len(finding.Rules))
	for id := range finding.Rules {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		r := finding.Rules[id]
		fmt.Fprintf(env.Stdout, "%s  %-8s %-9s %s\n", r.ID, r.Severity, r.Kind, r.Name)
	}
	return nil
}

func isDir(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

func contains(xs []string, v string) bool {
	for _, x := range xs {
		if filepath.Clean(x) == filepath.Clean(v) {
			return true
		}
	}
	return false
}

func isTerminal(w io.Writer) bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}
