// Package finding defines Appward's findings, severities and rule catalogue.
package finding

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

// Severity orders findings.
type Severity int

// Severities, lowest first.
const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

var names = []string{"info", "low", "medium", "high", "critical"}

func (s Severity) String() string {
	if s < Info || s > Critical {
		return "unknown"
	}
	return names[s]
}

// ParseSeverity parses a severity; "none" is above every severity.
func ParseSeverity(s string) (Severity, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "none" {
		return Critical + 1, nil
	}
	for i, n := range names {
		if n == s {
			return Severity(i), nil
		}
	}
	return 0, fmt.Errorf("unknown severity %q (want info, low, medium, high, critical or none)", s)
}

// Kind says what a finding is about.
type Kind string

// Kinds.
const (
	KindSecret   Kind = "secret"   // must never ship in a client
	KindPublicID Kind = "public"   // designed to ship; safety depends on backend config
	KindExposure Kind = "exposure" // a verified or statically proven reachable resource
	KindConfig   Kind = "config"   // backend misconfiguration found statically
)

// Location is where something was found.
type Location struct {
	Artifact string `json:"artifact"` // e.g. app.apk!classes.dex or dist/main.js
	// ArtifactID uniquely identifies the scanned artifact instance. Display
	// names can repeat (e.g. duplicate archive entry names), so pairing
	// decisions use this ID, never Artifact alone. Empty for locations
	// constructed without source-walker identity; callers fall back to
	// Artifact. Not reported: it is scan-internal bookkeeping.
	ArtifactID string `json:"-"`
	Line       int    `json:"line,omitempty"`   // 1-based, text files only
	Offset     int64  `json:"offset,omitempty"` // byte offset, binary files
}

func (l Location) String() string {
	switch {
	case l.Line > 0:
		return fmt.Sprintf("%s:%d", l.Artifact, l.Line)
	case l.Offset > 0:
		return fmt.Sprintf("%s@0x%x", l.Artifact, l.Offset)
	}
	return l.Artifact
}

// Finding is one result.
type Finding struct {
	RuleID      string     `json:"ruleId"`
	Severity    Severity   `json:"-"`
	Level       string     `json:"severity"`
	Kind        Kind       `json:"kind"`
	Provider    string     `json:"provider"`
	Title       string     `json:"title"`
	Detail      string     `json:"detail"`
	Redacted    string     `json:"value,omitempty"`
	Asset       string     `json:"asset,omitempty"` // backend this belongs to, e.g. supabase:abcd…
	Locations   []Location `json:"locations,omitempty"`
	Fingerprint string     `json:"fingerprint"`
	Probed      bool       `json:"probed,omitempty"`
}

// SetSeverity sets Severity and Level together.
func (f *Finding) SetSeverity(s Severity) {
	f.Severity, f.Level = s, s.String()
}

// Fingerprint is stable across scans: rule + secret value (or subject).
func Fingerprint(ruleID, subject string) string {
	sum := sha256.Sum256([]byte(ruleID + "\x00" + subject))
	return hex.EncodeToString(sum[:10])
}

// Redact keeps a short prefix and suffix of a secret.
func Redact(v string) string {
	if len(v) <= 12 {
		if len(v) <= 4 {
			return "****"
		}
		return v[:2] + strings.Repeat("*", len(v)-4) + v[len(v)-2:]
	}
	keep := 6
	if i := strings.LastIndexAny(v[:min(len(v), 16)], "_-."); i >= 0 && i < 14 {
		keep = i + 1 // keep the provider prefix such as sk_live_
	}
	return v[:keep] + "…" + v[len(v)-4:]
}

// Rule documents a rule.
type Rule struct {
	ID       string
	Name     string
	Severity Severity
	Kind     Kind
	Help     string
}

// Rules is the catalogue.
var Rules = map[string]Rule{}

// Register adds a rule and returns its ID.
func Register(id, name string, sev Severity, kind Kind, help string) string {
	if _, dup := Rules[id]; dup {
		panic("duplicate rule " + id)
	}
	Rules[id] = Rule{ID: id, Name: name, Severity: sev, Kind: kind, Help: help}
	return id
}

// New builds a finding from a rule with its default severity.
func New(ruleID, provider, title, detail string) Finding {
	r, ok := Rules[ruleID]
	if !ok {
		panic("unknown rule " + ruleID)
	}
	f := Finding{RuleID: ruleID, Kind: r.Kind, Provider: provider, Title: title, Detail: detail}
	f.SetSeverity(r.Severity)
	return f
}

// Sort orders by severity (desc), then rule, then first location.
func Sort(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		return firstLoc(a) < firstLoc(b)
	})
}

func firstLoc(f Finding) string {
	if len(f.Locations) == 0 {
		return ""
	}
	return f.Locations[0].String()
}

// Max returns the highest severity, or -1 for none.
func Max(fs []Finding) Severity {
	m := Severity(-1)
	for _, f := range fs {
		if f.Severity > m {
			m = f.Severity
		}
	}
	return m
}
