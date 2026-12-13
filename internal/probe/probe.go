// Package probe checks, with the owner's permission, what client-side
// credentials can actually reach.
//
// Every probe is read-only and minimal:
//   - Supabase: HEAD with "Prefer: count=exact" and "Range: 0-0", which returns
//     a row count in Content-Range and no row data
//   - Firebase Realtime Database: "?shallow=true", reporting only the number of
//     top-level keys
//   - Firebase Storage: list with maxResults=1, reporting only whether objects exist
//   - Google API keys: list Gemini models (free, returns no user data)
//   - LLM and source-control tokens: list models / rate limit (free)
//   - AWS key pairs: a SigV4-signed GET to STS GetCallerIdentity on the fixed
//     sts.amazonaws.com host, reporting only the account ID and ARN type
//
// Response bodies are discarded after counting. Nothing is ever written.
// Probes only go to hosts matching strict provider patterns.
package probe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Breaktroughf1/appward/internal/detect"
	"github.com/Breaktroughf1/appward/internal/finding"
	"github.com/Breaktroughf1/appward/internal/supabase"
)

// Rules for verified exposures.
var (
	RuleSupabaseTable = finding.Register("AW301", "supabase-table-readable", finding.High, finding.KindExposure,
		"Verified: the anon key that ships in your app can read this table through the Supabase Data API. Enable RLS and add ownership-scoped policies, then re-run the probe.")
	RuleRTDB = finding.Register("AW302", "firebase-rtdb-readable", finding.Critical, finding.KindExposure,
		"Verified: the Realtime Database is readable without authentication. Replace \".read\": true rules with auth-scoped rules.")
	RuleStorage = finding.Register("AW303", "firebase-storage-listable", finding.High, finding.KindExposure,
		"Verified: objects in this Cloud Storage for Firebase bucket can be listed without authentication. Tighten storage.rules (allow read: if request.auth != null && ...).")
	RuleGemini = finding.Register("AW304", "google-key-can-call-gemini", finding.High, finding.KindExposure,
		"Verified: this client-side Google API key can call the Gemini API, so anyone can run billable model requests on your project. Add API restrictions to the key (only the APIs the app needs) and application restrictions (package/bundle/referrer).")
	RuleSchemaListing = finding.Register("AW305", "supabase-schema-listing", finding.Info, finding.KindExposure,
		"The Data API's OpenAPI description is readable with the anon key, revealing every exposed table and column. Consider restricting it if your schema is sensitive.")
)

// Prober runs probes within a request budget.
type Prober struct {
	Client *http.Client
	Budget int
	Delay  time.Duration
	UA     string
	Log    func(string)
	// AwsBudget caps the number of STS GetCallerIdentity attempts AWS may
	// make, independently of the general probe budget, so a slow or
	// unreachable STS endpoint cannot consume the entire budget and
	// withhold the report and exit result. Zero means uncapped (bounded
	// only by the general budget).
	AwsBudget int
	used      int
}

// New returns a Prober with conservative defaults.
func New() *Prober {
	return &Prober{Client: &http.Client{Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		Budget: 400, Delay: 150 * time.Millisecond, UA: "appward-probe (owner-attested; read-only)",
		AwsBudget: 40}
}

var errBudget = errors.New("probe request budget exhausted")

func (p *Prober) do(ctx context.Context, method, rawURL string, hdr map[string]string) (int, http.Header, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, rawURL, nil)
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("User-Agent", p.UA)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	return p.send(ctx, req)
}

// send runs one budgeted probe request. The caller sets the User-Agent and
// any other headers (for AWS, the SigV4 Authorization header) on req first.
func (p *Prober) send(ctx context.Context, req *http.Request) (int, http.Header, []byte, error) {
	if p.used >= p.Budget {
		return 0, nil, nil, errBudget
	}
	if p.used > 0 && p.Delay > 0 {
		select {
		case <-time.After(p.Delay):
		case <-ctx.Done():
			return 0, nil, nil, ctx.Err()
		}
	}
	p.used++
	resp, err := p.Client.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	// A body truncated before its declared Content-Length
	// (io.ErrUnexpectedEOF) must not be treated as a complete body, but the
	// status line is already decisive for callers that only read it: a 200
	// from the Gemini or Realtime Database checks proves readability even if
	// the count is unavailable. So the status is returned with the partial
	// body and the error, and only the STS caller, which must parse the
	// identity from the body, treats it as a failure (Unknown, stop AWS).
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		return resp.StatusCode, resp.Header, body, err
	}
	return resp.StatusCode, resp.Header, body, nil
}

func (p *Prober) logf(format string, a ...any) {
	if p.Log != nil {
		p.Log(fmt.Sprintf(format, a...))
	}
}

var (
	supabaseHost = regexp.MustCompile(`^https://[a-z0-9]{20}\.supabase\.(?:co|in)$`)
	rtdbHost     = regexp.MustCompile(`^https://[a-z0-9][a-z0-9-]{2,62}\.(?:firebaseio\.com|[a-z0-9-]+\.firebasedatabase\.app)$`)
	bucketName   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{4,60}\.(?:appspot\.com|firebasestorage\.app)$`)
	tableName    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,62}$`)
)

// Supabase counts rows the anon key can read in each table.
func (p *Prober) Supabase(ctx context.Context, proj *detect.SupabaseProject, extraTables []string) ([]finding.Finding, error) {
	if !supabaseHost.MatchString(proj.URL) {
		return nil, fmt.Errorf("refusing to probe unexpected Supabase URL %q", proj.URL)
	}
	if len(proj.AnonKeys) == 0 {
		p.logf("supabase %s: no anon/publishable key found in the app; nothing to probe", proj.Ref)
		return nil, nil
	}
	key := proj.AnonKeys[0]
	hdr := map[string]string{"apikey": key}
	if strings.HasPrefix(key, "eyJ") {
		hdr["Authorization"] = "Bearer " + key
	}
	set := map[string]bool{}
	for _, t := range append(append([]string{}, proj.Tables...), extraTables...) {
		if tableName.MatchString(t) {
			set[t] = true
		}
	}
	var out []finding.Finding
	// The OpenAPI root lists tables exposed to this role.
	status, _, body, err := p.do(ctx, http.MethodGet, proj.URL+"/rest/v1/", hdr)
	if err == nil && status == http.StatusOK {
		var spec struct {
			Paths map[string]any `json:"paths"`
		}
		if json.Unmarshal(body, &spec) == nil && len(spec.Paths) > 0 {
			n := 0
			for path := range spec.Paths {
				t := strings.TrimPrefix(path, "/")
				if tableName.MatchString(t) && !strings.HasPrefix(path, "/rpc/") {
					set[t] = true
					n++
				}
			}
			f := finding.New(RuleSchemaListing, "supabase", "Schema listing readable: "+proj.Ref,
				fmt.Sprintf("the anon role can enumerate %d exposed tables/views", n))
			f.Asset, f.Probed = "supabase:"+proj.Ref, true
			f.Fingerprint = finding.Fingerprint(RuleSchemaListing, proj.Ref)
			out = append(out, f)
		}
	}
	tables := make([]string, 0, len(set))
	for t := range set {
		tables = append(tables, t)
	}
	sort.Strings(tables)
	if len(tables) > 100 {
		tables = tables[:100]
	}
	for _, t := range tables {
		h := map[string]string{"Prefer": "count=exact", "Range-Unit": "items", "Range": "0-0"}
		for k, v := range hdr {
			h[k] = v
		}
		status, header, _, err := p.do(ctx, http.MethodHead, proj.URL+"/rest/v1/"+url.PathEscape(t)+"?select=*", h)
		if errors.Is(err, errBudget) {
			return out, err
		}
		if err != nil {
			p.logf("supabase %s/%s: %v", proj.Ref, t, err)
			continue
		}
		if status != http.StatusOK && status != http.StatusPartialContent {
			continue // 401/403: protected; 404: not exposed
		}
		rows := parseContentRange(header.Get("Content-Range"))
		f := finding.New(RuleSupabaseTable, "supabase", "Anon can read table: "+t, "")
		switch {
		case rows < 0:
			f.Detail = "readable by the anon role (row count unavailable)"
		case rows == 0:
			f.SetSeverity(finding.Medium)
			f.Detail = "readable by the anon role; currently empty, but any rows added will be exposed"
		default:
			f.Detail = fmt.Sprintf("%s rows readable by anyone holding the app's anon key", group(rows))
			if supabase.Sensitive(t) {
				f.SetSeverity(finding.Critical)
				f.Detail += "; the table name suggests personal or financial data"
			}
		}
		f.Asset, f.Probed = "supabase:"+proj.Ref, true
		f.Fingerprint = finding.Fingerprint(RuleSupabaseTable, proj.Ref+"/"+t)
		out = append(out, f)
	}
	return out, nil
}

func parseContentRange(v string) int64 {
	i := strings.LastIndexByte(v, '/')
	if i < 0 {
		return -1
	}
	n, err := strconv.ParseInt(v[i+1:], 10, 64)
	if err != nil {
		return -1
	}
	return n
}

func group(n int64) string {
	s := strconv.FormatInt(n, 10)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// Firebase checks the Realtime Database, Storage buckets and API keys.
func (p *Prober) Firebase(ctx context.Context, fb detect.FirebaseApp) ([]finding.Finding, error) {
	var out []finding.Finding
	for _, db := range fb.RTDB {
		if !rtdbHost.MatchString(db) {
			continue
		}
		status, _, body, err := p.do(ctx, http.MethodGet, db+"/.json?shallow=true", nil)
		if errors.Is(err, errBudget) {
			return out, err
		}
		// A 200 proves the database is readable even if the body was cut
		// short, so keep that result, record the read error, and fall back
		// to the uncounted detail below.
		if status != http.StatusOK {
			continue
		}
		if err != nil {
			p.logf("firebase rtdb %s: %v", db, err)
		}
		f := finding.New(RuleRTDB, "firebase", "Realtime Database readable: "+strings.TrimPrefix(db, "https://"), "")
		trimmed := strings.TrimSpace(string(body))
		var top map[string]any
		switch {
		case trimmed == "null":
			f.SetSeverity(finding.Medium)
			f.Detail = "read rules allow unauthenticated access; the database is currently empty"
		case json.Unmarshal(body, &top) == nil:
			f.Detail = fmt.Sprintf("%d top-level nodes readable without authentication", len(top))
		default:
			f.Detail = "readable without authentication"
		}
		f.Asset, f.Probed = "firebase", true
		f.Fingerprint = finding.Fingerprint(RuleRTDB, db)
		out = append(out, f)
	}
	for _, b := range fb.Buckets {
		if !bucketName.MatchString(b) {
			continue
		}
		status, _, body, err := p.do(ctx, http.MethodGet,
			"https://firebasestorage.googleapis.com/v0/b/"+url.PathEscape(b)+"/o?maxResults=1", nil)
		if errors.Is(err, errBudget) {
			return out, err
		}
		if status != http.StatusOK {
			continue
		}
		if err != nil {
			p.logf("firebase storage %s: %v", b, err)
		}
		var list struct {
			Items    []any `json:"items"`
			Prefixes []any `json:"prefixes"`
		}
		_ = json.Unmarshal(body, &list)
		f := finding.New(RuleStorage, "firebase", "Storage bucket listable: "+b, "objects can be listed without authentication")
		if len(list.Items)+len(list.Prefixes) == 0 {
			f.SetSeverity(finding.Medium)
			f.Detail = "listing is allowed without authentication; the bucket is currently empty"
		}
		f.Asset, f.Probed = "firebase", true
		f.Fingerprint = finding.Fingerprint(RuleStorage, b)
		out = append(out, f)
	}
	for _, k := range fb.APIKeys {
		status, _, _, err := p.do(ctx, http.MethodGet,
			"https://generativelanguage.googleapis.com/v1beta/models?pageSize=1", map[string]string{"x-goog-api-key": k})
		if errors.Is(err, errBudget) {
			return out, err
		}
		// The Gemini check ignores the body: a 200 means the key was
		// accepted, so a body-read error must not discard that result.
		if status != http.StatusOK {
			continue
		}
		if err != nil {
			p.logf("gemini key %s: %v", finding.Redact(k), err)
		}
		f := finding.New(RuleGemini, "google", "API key can call Gemini: "+finding.Redact(k), "the Generative Language API accepts this key")
		f.Redacted, f.Asset, f.Probed = finding.Redact(k), "firebase", true
		f.Fingerprint = finding.Fingerprint(RuleGemini, k)
		out = append(out, f)
	}
	return out, nil
}

// Liveness is the result of checking a token with its provider.
type Liveness int

// Liveness values.
const (
	Unknown Liveness = iota
	Live
	Rejected
)

type liveCheck struct {
	url string
	hdr func(v string) map[string]string
}

var liveChecks = map[string]liveCheck{
	"openai":      {url: "https://api.openai.com/v1/models", hdr: bearer},
	"groq":        {url: "https://api.groq.com/openai/v1/models", hdr: bearer},
	"openrouter":  {url: "https://openrouter.ai/api/v1/key", hdr: bearer},
	"huggingface": {url: "https://huggingface.co/api/whoami-v2", hdr: bearer},
	"anthropic": {url: "https://api.anthropic.com/v1/models", hdr: func(v string) map[string]string {
		return map[string]string{"x-api-key": v, "anthropic-version": "2023-06-01"}
	}},
	"github": {url: "https://api.github.com/rate_limit", hdr: func(v string) map[string]string {
		return map[string]string{"Authorization": "Bearer " + v, "Accept": "application/vnd.github+json"}
	}},
}

func bearer(v string) map[string]string { return map[string]string{"Authorization": "Bearer " + v} }

// Secrets checks whether bare tokens are accepted by their provider using
// free metadata endpoints. Results are keyed by fingerprint. AWS key pairs
// are not bare tokens: they are checked only via AWS (a signed STS
// GetCallerIdentity request), so there is exactly one code path for them
// and no pair is probed twice. AWS secrets simply have no entry in
// liveChecks and are ignored here.
func (p *Prober) Secrets(ctx context.Context, secrets []detect.Secret) (map[string]Liveness, error) {
	out := map[string]Liveness{}
	for _, s := range secrets {
		c, ok := liveChecks[s.Provider]
		if !ok {
			continue
		}
		status, _, _, err := p.do(ctx, http.MethodGet, c.url, c.hdr(s.Value))
		if errors.Is(err, errBudget) {
			return out, err
		}
		switch {
		case err != nil:
		case status == http.StatusOK:
			out[s.Fingerprint] = Live
		case status == http.StatusUnauthorized || status == http.StatusForbidden:
			out[s.Fingerprint] = Rejected
		}
	}
	return out, nil
}

// Used reports how many requests were sent.
func (p *Prober) Used() int { return p.used }
