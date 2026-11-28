package detect

import (
	"encoding/base64"
	"encoding/binary"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/BreaktroughF1/appward/internal/finding"
	"github.com/BreaktroughF1/appward/internal/source"
)

func scan(t *testing.T, name, text string, binary bool) *Inventory {
	t.Helper()
	s := NewScanner()
	s.Add(Prepare(source.Artifact{Name: name, Data: []byte(text), Binary: binary}))
	return s.Finish()
}

func ids(inv *Inventory) string {
	var out []string
	for _, f := range inv.Findings {
		out = append(out, f.RuleID+"/"+f.Severity.String())
	}
	return strings.Join(out, ",")
}

func TestFalsePositives(t *testing.T) {
	for _, text := range []string{
		`const k = "sk_live_` + `YOUR_SECRET_KEY_GOES_HERE_xxxx"`,
		`razorpay: { key_secret: "` + strings.Repeat("a", 24) + `" }`,                                            // low entropy
		`const t = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4ifQ.abcdefghijklmnopqrstuv"`, // non-Supabase JWT
		`AKIAIOSFODNN7EXAMPLE`, // AWS documentation key
		`Array.from("abc")`,
	} {
		if inv := scan(t, "a.js", text, false); len(inv.Findings) != 0 {
			t.Errorf("false positive %s in %q", ids(inv), text)
		}
	}
}

func TestLineNumbersAndDedup(t *testing.T) {
	key := "gsk_" + strings.Repeat("Ab3dE5gH7j", 5) + "K9"
	inv := scan(t, "a.js", "x\ny = '"+key+"'\nz = '"+key+"'\n", false)
	if len(inv.Findings) != 1 {
		t.Fatalf("want 1 deduplicated finding, got %s", ids(inv))
	}
	f := inv.Findings[0]
	if len(f.Locations) != 2 || f.Locations[0].Line != 2 || f.Locations[1].Line != 3 {
		t.Errorf("locations: %+v", f.Locations)
	}
	if strings.Contains(f.Redacted, key[10:30]) {
		t.Errorf("redaction leaks: %s", f.Redacted)
	}
}

func TestUTF16Offsets(t *testing.T) {
	key := "AI" + "za" + strings.Repeat("Qx7_kP2-mZ", 3) + "AbCdE"
	var b []byte
	b = append(b, 0xff, 0xfe, 0x00, 0x01) // junk header
	for _, u := range utf16.Encode([]rune(key)) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	b = append(b, 0, 0, 0xff)
	inv := scan(t, "resources.arsc", string(b), true)
	if len(inv.Findings) != 1 || inv.Findings[0].RuleID != RuleFirebaseConfig {
		t.Fatalf("got %s", ids(inv))
	}
	if off := inv.Findings[0].Locations[0].Offset; off != 4 {
		t.Errorf("offset %d, want 4", off)
	}
	if len(inv.Firebase.APIKeys) != 1 {
		t.Error("key not added to Firebase inventory")
	}
}

func TestSupabaseInventory(t *testing.T) {
	enc := func(s string) string {
		return strings.TrimRight(strings.NewReplacer("+", "-", "/", "_").Replace(b64(s)), "=")
	}
	anon := enc(`{"alg":"HS256"}`) + "." + enc(`{"iss":"supabase","ref":"abcdefghijklmnopqrst","role":"anon"}`) + ".c2lnbmF0dXJlLXNpZ25hdHVyZS1zaWc"
	text := `createClient("https://abcdefghijklmnopqrst.supabase.co","` + anon + `"); db.from('invoices').select(); db.from("kyc_docs")`
	inv := scan(t, "app.js", text, false)
	if len(inv.Supabase) != 1 {
		t.Fatalf("projects: %d", len(inv.Supabase))
	}
	p := inv.Supabase[0]
	if len(p.AnonKeys) != 1 || strings.Join(p.Tables, ",") != "invoices,kyc_docs" || p.ServiceKey {
		t.Errorf("project: %+v", p)
	}
	if inv.Findings[0].Severity != finding.Info || inv.Findings[0].Asset != "supabase:abcdefghijklmnopqrst" {
		t.Errorf("anon key finding: %+v", inv.Findings[0])
	}
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func TestRedact(t *testing.T) {
	cases := map[string]string{
		"sk_" + "live_abcdefghijklmnopqrstuvwx": "sk_live_…uvwx",
		"short":                                 "sh*rt",
		"abc":                                   "****",
	}
	for in, want := range cases {
		if got := finding.Redact(in); got != want {
			t.Errorf("Redact(%q) = %q, want %q", in, got, want)
		}
	}
}
