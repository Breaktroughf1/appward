package cli

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Breaktroughf1/appward/internal/fixture"
)

type res struct {
	code     int
	out, err string
}

func run(t *testing.T, env Env, args ...string) res {
	t.Helper()
	var o, e bytes.Buffer
	env.Stdout, env.Stderr = &o, &e
	return res{Run(args, env), o.String(), e.String()}
}

func demo(t *testing.T) (string, fixture.Values) {
	t.Helper()
	dir := t.TempDir()
	v, err := fixture.WriteWebApp(filepath.Join(dir, "web"))
	if err != nil {
		t.Fatal(err)
	}
	apk, _, err := fixture.APK()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "demo.apk"), apk, 0o644); err != nil {
		t.Fatal(err)
	}
	return dir, v
}

type jsonReport struct {
	Findings []struct {
		RuleID   string `json:"ruleId"`
		Severity string `json:"severity"`
		Title    string `json:"title"`
		Detail   string `json:"detail"`
		Value    string `json:"value"`
		Probed   bool   `json:"probed"`
	} `json:"findings"`
	BlastRadius []struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	} `json:"blastRadius"`
	ProbeErrors []string `json:"probeErrors,omitempty"`
}

func parse(t *testing.T, s string) jsonReport {
	t.Helper()
	var r jsonReport
	if err := json.Unmarshal([]byte(s), &r); err != nil {
		t.Fatalf("bad JSON: %v\n%s", err, s)
	}
	return r
}

func (r jsonReport) has(rule, sev string) bool {
	for _, f := range r.Findings {
		if f.RuleID == rule && (sev == "" || f.Severity == sev) {
			return true
		}
	}
	return false
}

func TestStaticScan(t *testing.T) {
	dir, v := demo(t)
	r := run(t, Env{}, "scan", filepath.Join(dir, "web"), filepath.Join(dir, "demo.apk"), "--format", "json")
	if r.code != ExitPolicy {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
	rep := parse(t, r.out)
	for _, want := range [][2]string{
		{"AW001", "critical"}, // service_role in dex
		{"AW003", "critical"}, // stripe + razorpay secrets
		{"AW005", "critical"}, // OpenAI
		{"AW050", "info"},     // anon key is expected
		{"AW051", "low"},      // Google key from UTF-16 resources
		{"AW052", "info"},     // publishable / key IDs are not leaks
		{"AW201", "critical"}, // RLS off on profiles (auto-found migrations)
	} {
		if !rep.has(want[0], want[1]) {
			t.Errorf("missing %s/%s", want[0], want[1])
		}
	}
	if rep.has("AW202", "") || rep.has("AW204", "") {
		t.Error("ownership-scoped policy on orders reported as weak")
	}
	// Secrets never appear in full in any output format.
	for _, f := range []string{"json", "text", "sarif", "markdown"} {
		out := run(t, Env{}, "scan", dir, "--format", f).out
		for _, secret := range []string{v.ServiceJWT, v.StripeLive, v.RazorpaySecret, v.OpenAI, v.AnonJWT} {
			if strings.Contains(out, secret) {
				t.Errorf("%s output leaks a full secret", f)
			}
		}
	}
	if strings.Contains(r.out, "YOUR_RAZORPAY") {
		t.Error("placeholder reported")
	}
}

func TestProbeRequiresAttestation(t *testing.T) {
	dir, _ := demo(t)
	r := run(t, Env{}, "scan", dir, "--probe")
	if r.code != ExitUsage || !strings.Contains(r.err, "--i-own-this") {
		t.Fatalf("probe without attestation: %+v", r)
	}
}

// fakeBackends answers as Supabase, Firebase, Gemini and OpenAI would.
type fakeBackends struct {
	mu      sync.Mutex
	methods map[string]int
	srv     *httptest.Server
}

func newFake(t *testing.T) *fakeBackends {
	fb := &fakeBackends{methods: map[string]int{}}
	fb.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fb.mu.Lock()
		fb.methods[r.Method]++
		fb.mu.Unlock()
		switch r.Host {
		case fixture.SupabaseRef + ".supabase.co":
			if r.Header.Get("apikey") == "" {
				w.WriteHeader(401)
				return
			}
			switch r.URL.Path {
			case "/rest/v1/":
				w.Write([]byte(`{"paths":{"/":{},"/profiles":{},"/orders":{},"/countries":{},"/rpc/admin_stats":{}}}`))
			case "/rest/v1/profiles":
				if r.Header.Get("Prefer") != "count=exact" || r.Header.Get("Range") != "0-0" {
					t.Errorf("profiles probe not count-only: %v", r.Header)
				}
				w.Header().Set("Content-Range", "0-0/1204")
				w.WriteHeader(206)
			case "/rest/v1/countries":
				w.Header().Set("Content-Range", "*/0")
				w.WriteHeader(200)
			default:
				w.WriteHeader(401) // orders: protected by RLS
			}
		case "demo-app-default-rtdb.firebaseio.com":
			if r.URL.Query().Get("shallow") != "true" {
				t.Errorf("RTDB probe not shallow")
			}
			w.Write([]byte(`{"users":true,"chats":true,"payments":true}`))
		case "firebasestorage.googleapis.com":
			w.Write([]byte(`{"items":[{"name":"kyc/aadhaar-1.jpg"}]}`))
		case "generativelanguage.googleapis.com":
			w.Write([]byte(`{"models":[{"name":"models/gemini"}]}`))
		case "api.openai.com":
			w.WriteHeader(401) // the leaked key was already revoked
		default:
			t.Errorf("unexpected probe host %s", r.Host)
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(fb.srv.Close)
	return fb
}

type rewrite struct{ target *url.URL }

func (rw rewrite) RoundTrip(r *http.Request) (*http.Response, error) {
	r2 := r.Clone(r.Context())
	r2.Host = r.URL.Host
	r2.URL.Scheme, r2.URL.Host = rw.target.Scheme, rw.target.Host
	return http.DefaultTransport.RoundTrip(r2)
}

func TestProbe(t *testing.T) {
	dir, _ := demo(t)
	fb := newFake(t)
	u, _ := url.Parse(fb.srv.URL)
	env := Env{ProbeClient: &http.Client{Transport: rewrite{u}}}
	r := run(t, env, "scan", dir, "--probe", "--i-own-this", "--format", "json")
	if r.code != ExitPolicy {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
	rep := parse(t, r.out)
	check := func(rule, sev, contains string) {
		t.Helper()
		for _, f := range rep.Findings {
			if f.RuleID == rule && f.Severity == sev && strings.Contains(f.Title+" "+f.Detail, contains) {
				return
			}
		}
		t.Errorf("missing %s/%s containing %q", rule, sev, contains)
	}
	check("AW301", "critical", "1,204 rows")   // profiles: sensitive and populated
	check("AW301", "medium", "countries")      // readable but empty
	check("AW302", "critical", "3 top-level")  // RTDB open
	check("AW303", "high", "demo-app.appspot") // storage listable
	check("AW304", "high", "Gemini")           // key unrestricted
	check("AW305", "info", "3 exposed")        // schema listing (/ and /rpc/* excluded)
	check("AW005", "low", "rejected")          // OpenAI key revoked → downgraded
	for _, f := range rep.Findings {
		if f.RuleID == "AW301" && strings.Contains(f.Title, "orders") {
			t.Error("RLS-protected table reported as readable")
		}
	}
	for m := range fb.methods {
		if m != http.MethodGet && m != http.MethodHead {
			t.Errorf("probe used %s", m)
		}
	}
	md := run(t, env, "scan", dir, "--probe", "--i-own-this", "--format", "markdown").out
	if !strings.Contains(md, "```mermaid") || !strings.Contains(md, "Exposed: verified") {
		t.Errorf("markdown report missing blast radius:\n%s", md)
	}
}

func TestAWSProbeOnlyWithProbeFlag(t *testing.T) {
	dir := t.TempDir()
	accessKey := "AKIA" + "DEMO" + "1234" + "ABCD" + "5678"
	secretKey := strings.Repeat("aB3dE5gH7jK9mN2pQ8sT", 2) // 40 chars, high entropy
	content := "AWS_ACCESS_KEY_ID=" + accessKey + "\nAWS_SECRET_ACCESS_KEY=" + secretKey + "\n"
	if err := os.WriteFile(filepath.Join(dir, "aws.env"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	// Without --probe there is no STS call and no account is reported.
	static := run(t, Env{}, "scan", dir, "--format", "json", "--fail-on", "none")
	if strings.Contains(static.out, "123456789012") {
		t.Errorf("static scan reported an AWS account:\n%s", static.out)
	}
	staticRep := parse(t, static.out)
	for _, rule := range []string{"AW008", "AW004"} {
		found := false
		for _, f := range staticRep.Findings {
			if f.RuleID == rule {
				found = true
				if f.Probed {
					t.Errorf("static %s marked probed", rule)
				}
			}
		}
		if !found {
			t.Errorf("static scan missing %s: %s", rule, static.out)
		}
	}

	var stsHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		stsHits.Add(1)
		if r.Method != http.MethodGet || r.Host != "sts.amazonaws.com" {
			t.Errorf("unexpected STS request %s %s", r.Method, r.Host)
		}
		if r.URL.Query().Get("Action") != "GetCallerIdentity" {
			t.Errorf("STS query = %q", r.URL.RawQuery)
		}
		if authz := r.Header.Get("Authorization"); !strings.Contains(authz, accessKey+"/") ||
			!strings.Contains(authz, "/sts/aws4_request") {
			t.Errorf("STS Authorization = %q", authz)
		}
		_, _ = w.Write([]byte(`<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">` +
			`<GetCallerIdentityResult><Arn>arn:aws:iam::123456789012:user/demo-user</Arn>` +
			`<Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	env := Env{ProbeClient: &http.Client{Transport: rewrite{u}}}
	r := run(t, env, "scan", dir, "--probe", "--i-own-this", "--format", "json")
	if r.code != ExitPolicy {
		t.Fatalf("exit %d: %s %s", r.code, r.out, r.err)
	}
	rep := parse(t, r.out)
	seen := map[string]bool{}
	for _, f := range rep.Findings {
		if f.RuleID == "AW008" || f.RuleID == "AW004" {
			seen[f.RuleID] = true
			if !f.Probed {
				t.Errorf("%s not marked probed: %+v", f.RuleID, f)
			}
			if !strings.Contains(f.Detail, "account 123456789012 (user)") {
				t.Errorf("%s detail = %q, want account + ARN type only", f.RuleID, f.Detail)
			}
		}
	}
	for _, rule := range []string{"AW008", "AW004"} {
		if !seen[rule] {
			t.Errorf("probe scan missing %s: %s", rule, r.out)
		}
	}
	if strings.Contains(r.out, secretKey) || strings.Contains(r.out, accessKey) {
		t.Errorf("probe output leaks a full AWS key:\n%s", r.out)
	}
	if strings.Contains(r.out, "demo-user") {
		t.Errorf("probe output leaks the full ARN principal:\n%s", r.out)
	}
	if got := stsHits.Load(); got != 1 {
		t.Errorf("STS hits = %d, want 1 (no double probe)", got)
	}
}

// TestAWSProbeMultiArtifactPairing verifies a key ID first seen alone in
// one file is still paired with its secret when both occur together in a
// later file.
func TestAWSProbeMultiArtifactPairing(t *testing.T) {
	dir := t.TempDir()
	accessKey := "AKIA" + "DEMO" + "1234" + "ABCD" + "5678"
	secretKey := strings.Repeat("aB3dE5gH7jK9mN2pQ8sT", 2)
	if err := os.WriteFile(filepath.Join(dir, "a.env"), []byte("AWS_ACCESS_KEY_ID="+accessKey+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	content := "AWS_ACCESS_KEY_ID=" + accessKey + "\nAWS_SECRET_ACCESS_KEY=" + secretKey + "\n"
	if err := os.WriteFile(filepath.Join(dir, "b.env"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	var stsHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		stsHits.Add(1)
		if r.Host != "sts.amazonaws.com" {
			t.Errorf("unexpected STS request host %s", r.Host)
		}
		_, _ = w.Write([]byte(`<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">` +
			`<GetCallerIdentityResult><Arn>arn:aws:iam::123456789012:user/demo-user</Arn>` +
			`<Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	env := Env{ProbeClient: &http.Client{Transport: rewrite{u}}}
	r := run(t, env, "scan", dir, "--probe", "--i-own-this", "--format", "json")
	if r.code != ExitPolicy {
		t.Fatalf("exit %d: %s %s", r.code, r.out, r.err)
	}
	rep := parse(t, r.out)
	for _, rule := range []string{"AW008", "AW004"} {
		found := false
		for _, f := range rep.Findings {
			if f.RuleID == rule {
				found = true
				if !f.Probed || !strings.Contains(f.Detail, "account 123456789012 (user)") {
					t.Errorf("%s not verified via shared artifact: %+v", rule, f)
				}
			}
		}
		if !found {
			t.Errorf("probe scan missing %s: %s", rule, r.out)
		}
	}
	if got := stsHits.Load(); got != 1 {
		t.Errorf("STS hits = %d, want 1", got)
	}
}

func TestAWSProbeDoesNotStarveTokenChecks(t *testing.T) {
	// With a budget of 1, the existing bare-token check (OpenAI) must
	// run before AWS pairing, and the unprobed AWS findings must keep
	// their static severity.
	dir := t.TempDir()
	accessKey := "AKIA" + "DEMO" + "1234" + "ABCD" + "5678"
	secretKey := strings.Repeat("aB3dE5gH7jK9mN2pQ8sT", 2)
	openAI := "sk-proj-" + strings.Repeat("aB3dE5gH7jK9mN2pQ8sT", 3)
	content := "AWS_ACCESS_KEY_ID=" + accessKey + "\nAWS_SECRET_ACCESS_KEY=" + secretKey +
		"\nOPENAI_API_KEY=" + openAI + "\n"
	if err := os.WriteFile(filepath.Join(dir, "mixed.env"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	var stsHits, openAIHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Host {
		case "sts.amazonaws.com":
			stsHits.Add(1)
			_, _ = w.Write([]byte(`<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">` +
				`<GetCallerIdentityResult><Arn>arn:aws:iam::123456789012:user/demo-user</Arn>` +
				`<Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`))
		case "api.openai.com":
			openAIHits.Add(1)
			w.WriteHeader(401)
		default:
			t.Errorf("unexpected probe host %s", r.Host)
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	env := Env{ProbeClient: &http.Client{Transport: rewrite{u}}}
	r := run(t, env, "scan", dir, "--probe", "--i-own-this", "--probe-budget", "1", "--format", "json")
	if r.code != ExitPolicy {
		t.Fatalf("exit %d: %s %s", r.code, r.out, r.err)
	}
	rep := parse(t, r.out)
	if !rep.has("AW005", "low") {
		t.Errorf("OpenAI token not checked/rejected first: %s", r.out)
	}
	if !rep.has("AW008", "high") || !rep.has("AW004", "critical") {
		t.Errorf("unresolved AWS findings lost static severity: %s", r.out)
	}
	if openAIHits.Load() != 1 {
		t.Errorf("OpenAI hits = %d, want 1", openAIHits.Load())
	}
	if stsHits.Load() != 0 {
		t.Errorf("STS hits = %d, want 0 (budget spent on token check first)", stsHits.Load())
	}
}

// TestAWSProbeDuplicateArchiveEntryNamesNotPaired verifies two archive
// entries with the same display name but different content (one half of
// the pair in each) never trigger an STS request: pairing follows the
// unique artifact identity assigned by the walker, not the name.
func TestAWSProbeDuplicateArchiveEntryNamesNotPaired(t *testing.T) {
	dir := t.TempDir()
	accessKey := "AKIA" + "DEMO" + "1234" + "ABCD" + "5678"
	secretKey := strings.Repeat("aB3dE5gH7jK9mN2pQ8sT", 2)
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, content := range []string{
		"AWS_ACCESS_KEY_ID=" + accessKey + "\n",
		"AWS_SECRET_ACCESS_KEY=" + secretKey + "\n",
	} {
		w, err := zw.Create("dup.env")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "app.zip"), buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	var stsHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		stsHits.Add(1)
		_, _ = w.Write([]byte(callerIdentity))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	env := Env{ProbeClient: &http.Client{Transport: rewrite{u}}}
	r := run(t, env, "scan", dir, "--probe", "--i-own-this", "--format", "json")
	if r.code != ExitPolicy {
		t.Fatalf("exit %d: %s %s", r.code, r.out, r.err)
	}
	if got := stsHits.Load(); got != 0 {
		t.Errorf("STS hits = %d, want 0 (halves in distinct same-name entries)", got)
	}
	rep := parse(t, r.out)
	if !rep.has("AW008", "high") || !rep.has("AW004", "critical") {
		t.Errorf("duplicate-name entries lost static AWS findings: %s", r.out)
	}
	for _, f := range rep.Findings {
		if f.Probed {
			t.Errorf("finding from distinct same-name entry marked probed: %+v", f)
		}
	}
	if strings.Contains(r.out, "123456789012") {
		t.Errorf("report includes STS account for unpaired halves:\n%s", r.out)
	}
}

const callerIdentity = `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">` +
	`<GetCallerIdentityResult><Arn>arn:aws:iam::123456789012:user/demo-user</Arn>` +
	`<Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`

type failingRoundTripper struct{ calls *atomic.Int32 }

func (f failingRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	f.calls.Add(1)
	return nil, errors.New("dial boom")
}

// TestAWSProbeStopsAfterTransportError verifies a transport failure from
// STS stops the AWS phase after the first attempt, is recorded as a probe
// error in the report, and leaves the AWS findings at static severity.
func TestAWSProbeStopsAfterTransportError(t *testing.T) {
	dir := t.TempDir()
	content := "AWS_ACCESS_KEY_ID=" + "AKIA" + "DEMO" + "1234" + "ABCD" + "5678" + "\n" +
		"AWS_SECRET_ACCESS_KEY=" + strings.Repeat("aB3dE5gH7jK9mN2pQ8sT", 2) + "\n" +
		"AWS_ACCESS_KEY_ID=" + "AKIA" + "WXYZ" + "9876" + "DCBA" + "4321" + "\n" +
		"AWS_SECRET_ACCESS_KEY=" + strings.Repeat("zY9xW7vU5tS3rQ1pO8nM", 2) + "\n"
	if err := os.WriteFile(filepath.Join(dir, "a.env"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	env := Env{ProbeClient: &http.Client{Transport: failingRoundTripper{&calls}}}
	r := run(t, env, "scan", dir, "--probe", "--i-own-this", "--format", "json")
	if r.code != ExitPolicy {
		t.Fatalf("exit %d: %s %s", r.code, r.out, r.err)
	}
	if got := calls.Load(); got != 1 {
		t.Errorf("STS attempts = %d, want 1 (stop after transport error)", got)
	}
	rep := parse(t, r.out)
	if joined := strings.Join(rep.ProbeErrors, "; "); !strings.Contains(joined, "dial boom") {
		t.Errorf("probeErrors = %q, want dial boom: %s", rep.ProbeErrors, r.out)
	}
	if !rep.has("AW008", "high") || !rep.has("AW004", "critical") {
		t.Errorf("transport error changed AWS static severity: %s", r.out)
	}
	for _, f := range rep.Findings {
		if f.Probed {
			t.Errorf("unresolved AWS finding marked probed after transport error: %+v", f)
		}
	}
}

func TestIgnoreAndThreshold(t *testing.T) {
	dir, _ := demo(t)
	ignore := filepath.Join(dir, ".ignore")
	os.WriteFile(ignore, []byte("AW001\nAW003 # accepted for demo\nAW005\nAW201\n"), 0o644)
	r := run(t, Env{}, "scan", dir, "--ignore-file", ignore)
	if r.code != ExitOK || !strings.Contains(r.out, "suppressed") {
		t.Errorf("ignore file: %+v", r)
	}
	if r := run(t, Env{}, "scan", dir, "--fail-on", "none"); r.code != ExitOK {
		t.Errorf("--fail-on none: %d", r.code)
	}
	if r := run(t, Env{}, "scan", dir, "--format", "yaml"); r.code != ExitUsage {
		t.Errorf("bad format: %d", r.code)
	}
}

func TestWebTarget(t *testing.T) {
	dir, _ := demo(t)
	web := httptest.NewServer(http.FileServer(http.Dir(filepath.Join(dir, "web", "dist"))))
	defer web.Close()
	r := run(t, Env{}, "scan", web.URL+"/", "--allow-http", "--format", "json", "--fail-on", "none")
	if r.code != ExitOK {
		t.Fatalf("web scan: %+v", r)
	}
	rep := parse(t, r.out)
	if !rep.has("AW005", "critical") || !rep.has("AW050", "info") {
		t.Errorf("web scan missed bundle findings: %s", r.out)
	}
}

func TestRules(t *testing.T) {
	r := run(t, Env{}, "rules")
	if r.code != 0 || !strings.Contains(r.out, "AW301") {
		t.Fatalf("rules: %+v", r)
	}
}
