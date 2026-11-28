// Package report renders Appward results.
package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/Breaktroughf1/appward/internal/finding"
)

// Formats lists supported output formats.
var Formats = []string{"text", "json", "sarif", "markdown"}

// Report is everything a renderer needs.
type Report struct {
	Version     string            `json:"version"`
	Targets     []string          `json:"targets"`
	Artifacts   int               `json:"artifacts"`
	Probed      bool              `json:"probed"`
	Migrations  bool              `json:"migrationsAnalyzed"`
	Findings    []finding.Finding `json:"findings"`
	Backends    []Backend         `json:"blastRadius"`
	Suppressed  int               `json:"suppressed"`
	ProbeErrors []string          `json:"probeErrors,omitempty"`
}

// Backend groups what one backend exposes.
type Backend struct {
	ID          string            `json:"id"`
	Label       string            `json:"label"`
	Status      string            `json:"status"`
	Credentials []finding.Finding `json:"credentials"`
	Exposures   []finding.Finding `json:"exposures"`
}

// BuildBackends groups findings into blast-radius backends.
func BuildBackends(fs []finding.Finding, supabaseRefs []string, probed, migrations bool) []Backend {
	byID := map[string]*Backend{}
	get := func(id, label string) *Backend {
		b, ok := byID[id]
		if !ok {
			b = &Backend{ID: id, Label: label}
			byID[id] = b
		}
		return b
	}
	for _, ref := range supabaseRefs {
		get("supabase:"+ref, "Supabase project "+ref)
	}
	for _, f := range fs {
		id, label := f.Asset, ""
		switch {
		case strings.HasPrefix(id, "supabase:"):
			label = "Supabase project " + strings.TrimPrefix(id, "supabase:")
		case strings.HasPrefix(id, "table:"):
			id, label = "supabase:migrations", "Supabase schema (migrations)"
			if len(supabaseRefs) == 1 {
				id, label = "supabase:"+supabaseRefs[0], "Supabase project "+supabaseRefs[0]
			}
		case id == "firebase":
			label = "Firebase / Google Cloud"
		default:
			id, label = "provider:"+f.Provider, providerLabel(f.Provider)
		}
		b := get(id, label)
		if f.Kind == finding.KindSecret || f.Kind == finding.KindPublicID {
			b.Credentials = append(b.Credentials, f)
		} else {
			b.Exposures = append(b.Exposures, f)
		}
	}
	out := make([]Backend, 0, len(byID))
	for _, b := range byID {
		if b.Credentials == nil {
			b.Credentials = []finding.Finding{}
		}
		if b.Exposures == nil {
			b.Exposures = []finding.Finding{}
		}
		b.Status = status(b, probed, migrations)
		finding.Sort(b.Credentials)
		finding.Sort(b.Exposures)
		out = append(out, *b)
	}
	sort.Slice(out, func(i, j int) bool {
		mi, mj := worst(out[i]), worst(out[j])
		if mi != mj {
			return mi > mj
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func worst(b Backend) finding.Severity {
	return max(finding.Max(b.Credentials), finding.Max(b.Exposures))
}

func providerLabel(p string) string {
	names := map[string]string{"stripe": "Stripe", "razorpay": "Razorpay", "cashfree": "Cashfree", "phonepe": "PhonePe",
		"paytm": "Paytm", "openai": "OpenAI", "anthropic": "Anthropic", "groq": "Groq", "openrouter": "OpenRouter",
		"huggingface": "Hugging Face", "github": "GitHub", "slack": "Slack", "discord": "Discord", "sendgrid": "SendGrid",
		"twilio": "Twilio", "mailgun": "Mailgun", "msg91": "MSG91", "aws": "AWS", "gcp": "Google Cloud",
		"pem": "Embedded private keys", "mapbox": "Mapbox", "google": "Google", "supabase": "Supabase"}
	if n, ok := names[p]; ok {
		return n
	}
	return p
}

func status(b *Backend, probed, migrations bool) string {
	for _, c := range b.Credentials {
		if c.Kind == finding.KindSecret && c.Severity >= finding.High {
			return "Compromised: a privileged credential ships in the client. Rotate it now."
		}
	}
	if len(b.Exposures) > 0 {
		for _, e := range b.Exposures {
			if e.Probed && e.Severity >= finding.High {
				return "Exposed: verified reachable data without authentication."
			}
		}
		return "At risk: configuration allows access beyond what the app needs."
	}
	if strings.HasPrefix(b.ID, "supabase:") {
		switch {
		case probed:
			return "No anon-readable tables found by the probe."
		case migrations:
			return "Migrations show RLS on every public table with no permissive policies. Verify the live project with --probe."
		default:
			return "Unverified: data protection depends entirely on Row Level Security. Run with --migrations or --probe --i-own-this."
		}
	}
	if b.ID == "firebase" && !probed {
		return "Unverified: depends on Security Rules and API key restrictions. Run with --probe --i-own-this."
	}
	if len(b.Credentials) > 0 && finding.Max(b.Credentials) <= finding.Info {
		return "Public identifiers only (expected in clients)."
	}
	return "Review the credentials listed."
}

// Options controls rendering.
type Options struct {
	Format string
	Color  bool
}

// Write renders r.
func Write(w io.Writer, r *Report, o Options) error {
	switch o.Format {
	case "", "text":
		return writeText(w, r, o.Color)
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(r)
	case "sarif":
		return writeSARIF(w, r)
	case "markdown", "md":
		return writeMarkdown(w, r)
	}
	return fmt.Errorf("unknown format %q (want %s)", o.Format, strings.Join(Formats, ", "))
}

var colors = map[finding.Severity]string{finding.Critical: "\x1b[1;31m", finding.High: "\x1b[31m",
	finding.Medium: "\x1b[33m", finding.Low: "\x1b[36m", finding.Info: "\x1b[2m"}

func counts(fs []finding.Finding) string {
	c := map[finding.Severity]int{}
	for _, f := range fs {
		c[f.Severity]++
	}
	var parts []string
	for s := finding.Critical; s >= finding.Info; s-- {
		if c[s] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", c[s], s))
		}
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ", ")
}

func writeText(w io.Writer, r *Report, color bool) error {
	fmt.Fprintf(w, "Appward scanned %d artifact(s) from %s\n", r.Artifacts, strings.Join(r.Targets, ", "))
	if len(r.Backends) == 0 {
		fmt.Fprintln(w, "\nNo credentials or backend exposures found.")
	}
	for _, b := range r.Backends {
		fmt.Fprintf(w, "\n%s\n  %s\n", b.Label, b.Status)
		for _, f := range append(append([]finding.Finding{}, b.Credentials...), b.Exposures...) {
			lvl := strings.ToUpper(f.Level)
			if color {
				lvl = colors[f.Severity] + lvl + "\x1b[0m"
			}
			fmt.Fprintf(w, "  %-8s %s %s", lvl, f.RuleID, f.Title)
			if f.Redacted != "" {
				fmt.Fprintf(w, "  [%s]", f.Redacted)
			}
			fmt.Fprintln(w)
			if f.Detail != "" {
				fmt.Fprintf(w, "           %s\n", f.Detail)
			}
			for i, l := range f.Locations {
				if i == 3 {
					fmt.Fprintf(w, "           … and %d more location(s)\n", len(f.Locations)-3)
					break
				}
				fmt.Fprintf(w, "           at %s\n", l)
			}
		}
	}
	fmt.Fprintf(w, "\n%d finding(s): %s", len(r.Findings), counts(r.Findings))
	if r.Suppressed > 0 {
		fmt.Fprintf(w, " (%d suppressed by ignore file)", r.Suppressed)
	}
	fmt.Fprintln(w)
	for _, e := range r.ProbeErrors {
		fmt.Fprintf(w, "probe: %s\n", e)
	}
	return nil
}

func mdEscape(s string) string {
	return strings.NewReplacer("|", `\|`, "\n", " ", "<", "&lt;", ">", "&gt;").Replace(s)
}

func mermaidLabel(s string) string {
	s = strings.NewReplacer(`"`, "'", "\n", " ", "<", "‹", ">", "›", "[", "(", "]", ")").Replace(s)
	if len(s) > 70 {
		s = s[:67] + "..."
	}
	return s
}

var sevEmoji = map[finding.Severity]string{finding.Critical: "🟥", finding.High: "🟧", finding.Medium: "🟨",
	finding.Low: "🟦", finding.Info: "⬜"}

func writeMarkdown(w io.Writer, r *Report) error {
	fmt.Fprintf(w, "# Appward blast-radius report\n\n")
	fmt.Fprintf(w, "| | |\n|---|---|\n| Targets | %s |\n| Artifacts scanned | %d |\n| Findings | %s |\n| Migrations analysed | %v |\n| Live probes | %v |\n\n",
		mdEscape(strings.Join(r.Targets, ", ")), r.Artifacts, counts(r.Findings), r.Migrations, r.Probed)
	if len(r.Backends) == 0 {
		fmt.Fprintln(w, "No credentials or backend exposures found.")
		return nil
	}
	fmt.Fprintf(w, "## Blast radius\n\n")
	for bi, b := range r.Backends {
		fmt.Fprintf(w, "### %s\n\n**%s**\n\n", mdEscape(b.Label), mdEscape(b.Status))
		fmt.Fprintln(w, "```mermaid\nflowchart LR")
		fmt.Fprintf(w, "  app[\"Shipped app\"]\n  b%d[(\"%s\")]\n", bi, mermaidLabel(b.Label))
		for i, c := range b.Credentials {
			label := c.Title
			if c.Redacted != "" {
				label += " " + c.Redacted
			}
			fmt.Fprintf(w, "  app --> c%d_%d[\"%s %s\"] --> b%d\n", bi, i, sevEmoji[c.Severity], mermaidLabel(label), bi)
		}
		if len(b.Credentials) == 0 {
			fmt.Fprintf(w, "  app -.-> b%d\n", bi)
		}
		for i, e := range b.Exposures {
			label := e.Title
			if e.Detail != "" {
				label += ": " + e.Detail
			}
			fmt.Fprintf(w, "  b%d --> e%d_%d[\"%s %s\"]\n", bi, bi, i, sevEmoji[e.Severity], mermaidLabel(label))
		}
		fmt.Fprintln(w, "```")
		fmt.Fprintln(w)
		fmt.Fprintln(w, "| Severity | Rule | Finding | Where |\n|---|---|---|---|")
		for _, f := range append(append([]finding.Finding{}, b.Credentials...), b.Exposures...) {
			where := ""
			if len(f.Locations) > 0 {
				where = "`" + mdEscape(f.Locations[0].String()) + "`"
				if len(f.Locations) > 1 {
					where += fmt.Sprintf(" (+%d)", len(f.Locations)-1)
				}
			} else if f.Probed {
				where = "live probe"
			}
			title := f.Title
			if f.Redacted != "" {
				title += " `" + f.Redacted + "`"
			}
			if f.Detail != "" {
				title += ". " + f.Detail
			}
			fmt.Fprintf(w, "| %s %s | %s | %s | %s |\n", sevEmoji[f.Severity], f.Level, f.RuleID, mdEscape(title), where)
		}
		fmt.Fprintln(w)
	}
	fmt.Fprintf(w, "## How to fix\n\n")
	seen := map[string]bool{}
	for _, f := range r.Findings {
		if seen[f.RuleID] || f.Severity < finding.Low {
			continue
		}
		seen[f.RuleID] = true
		rule := finding.Rules[f.RuleID]
		fmt.Fprintf(w, "- **%s %s**: %s\n", rule.ID, rule.Name, mdEscape(rule.Help))
	}
	fmt.Fprintf(w, "\n<sub>Generated by Appward %s. Secrets are redacted; live probes are read-only and count-only.</sub>\n", r.Version)
	return nil
}

func level(s finding.Severity) string {
	switch {
	case s >= finding.High:
		return "error"
	case s == finding.Medium:
		return "warning"
	}
	return "note"
}

func writeSARIF(w io.Writer, r *Report) error {
	ids := make([]string, 0, len(finding.Rules))
	for id := range finding.Rules {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	index := map[string]int{}
	var rules []map[string]any
	for i, id := range ids {
		rule := finding.Rules[id]
		index[id] = i
		rules = append(rules, map[string]any{
			"id": rule.ID, "name": rule.Name,
			"shortDescription":     map[string]string{"text": rule.Name},
			"fullDescription":      map[string]string{"text": rule.Help},
			"help":                 map[string]string{"text": rule.Help},
			"defaultConfiguration": map[string]string{"level": level(rule.Severity)},
			"properties": map[string]any{"tags": []string{"security", string(rule.Kind)},
				"security-severity": map[finding.Severity]string{finding.Critical: "9.5", finding.High: "8.0",
					finding.Medium: "5.5", finding.Low: "3.0", finding.Info: "0.0"}[rule.Severity]},
		})
	}
	results := []map[string]any{}
	for _, f := range r.Findings {
		msg := f.Title
		if f.Redacted != "" {
			msg += " [" + f.Redacted + "]"
		}
		if f.Detail != "" {
			msg += ": " + f.Detail
		}
		var locs []map[string]any
		for _, l := range f.Locations {
			outer, inner, nested := strings.Cut(l.Artifact, "!")
			region := map[string]any{"startLine": max(l.Line, 1)}
			loc := map[string]any{"physicalLocation": map[string]any{
				"artifactLocation": map[string]string{"uri": outer}, "region": region}}
			if nested || l.Offset > 0 {
				loc["message"] = map[string]string{"text": strings.TrimPrefix(l.String(), outer)}
				if nested {
					loc["message"] = map[string]string{"text": "in " + inner + strings.TrimPrefix(l.String(), l.Artifact)}
				}
			}
			locs = append(locs, loc)
		}
		if len(locs) == 0 {
			locs = []map[string]any{{"physicalLocation": map[string]any{
				"artifactLocation": map[string]string{"uri": "appward-probe"}, "region": map[string]int{"startLine": 1}}}}
		}
		fp := sha256.Sum256([]byte(f.Fingerprint))
		results = append(results, map[string]any{
			"ruleId": f.RuleID, "ruleIndex": index[f.RuleID], "level": level(f.Severity),
			"message": map[string]string{"text": msg}, "locations": locs,
			"partialFingerprints": map[string]string{"appward/v1": hex.EncodeToString(fp[:16])},
		})
	}
	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
		"runs": []any{map[string]any{
			"tool": map[string]any{"driver": map[string]any{"name": "appward", "version": r.Version,
				"informationUri": "https://github.com/Breaktroughf1/appward", "rules": rules}},
			"results": results,
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}
