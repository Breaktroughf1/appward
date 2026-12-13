package detect

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/Breaktroughf1/appward/internal/finding"
	"github.com/Breaktroughf1/appward/internal/source"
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

// TestSecretArtifactsPreserveAll verifies a credential seen in several
// artifacts records every artifact (not just the first), so AWS pairing
// can use the later co-occurrence.
func TestSecretArtifactsPreserveAll(t *testing.T) {
	keyID := "AKIA" + "DEMO" + "1234" + "ABCD" + "5678"
	secret := strings.Repeat("aB3dE5gH7jK9mN2pQ8sT", 2)
	s := NewScanner()
	s.Add(Prepare(source.Artifact{Name: "a.env", Data: []byte("AWS_ACCESS_KEY_ID=" + keyID + "\n")}))
	s.Add(Prepare(source.Artifact{Name: "b.env", Data: []byte("AWS_ACCESS_KEY_ID=" + keyID + "\nAWS_SECRET_ACCESS_KEY=" + secret + "\n")}))
	inv := s.Finish()
	var found *Secret
	for i := range inv.Secrets {
		if inv.Secrets[i].RuleID == RuleAWSKeyID {
			found = &inv.Secrets[i]
		}
	}
	if found == nil {
		t.Fatalf("AWS key ID secret not recorded: %s", ids(inv))
	}
	if found.Location.Artifact != "a.env" {
		t.Errorf("first location = %q, want a.env", found.Location.Artifact)
	}
	if got := strings.Join(found.Artifacts, ","); got != "a.env,b.env" {
		t.Errorf("artifacts = %q, want a.env,b.env", got)
	}
	if len(found.Locations) != 2 || found.Locations[1].Artifact != "b.env" {
		t.Errorf("locations = %+v, want a.env then b.env", found.Locations)
	}
}

// TestSecretArtifactIDsDistinguishSameName verifies distinct artifacts
// sharing a display name record distinct ArtifactIDs (one display entry),
// and that one key repeated across many artifacts records every identity
// in first-seen order without duplicating the repeated ones.
func TestSecretArtifactIDsDistinguishSameName(t *testing.T) {
	keyID := "AKIA" + "DEMO" + "1234" + "ABCD" + "5678"
	secret := strings.Repeat("aB3dE5gH7jK9mN2pQ8sT", 2)
	s := NewScanner()
	s.Add(Prepare(source.Artifact{ID: "art-1", Name: "dup.env", Data: []byte("AWS_ACCESS_KEY_ID=" + keyID + "\n")}))
	s.Add(Prepare(source.Artifact{ID: "art-2", Name: "dup.env", Data: []byte("AWS_SECRET_ACCESS_KEY=" + secret + "\n")}))
	// Third artifact repeats the key ID under a new identity, then again
	// under the same identity: identities must be [art-1 art-3].
	s.Add(Prepare(source.Artifact{ID: "art-3", Name: "c.env", Data: []byte("AWS_ACCESS_KEY_ID=" + keyID + "\n")}))
	s.Add(Prepare(source.Artifact{ID: "art-3", Name: "c.env", Data: []byte("AWS_ACCESS_KEY_ID=" + keyID + "\n")}))
	inv := s.Finish()
	byRule := map[string]Secret{}
	for _, sec := range inv.Secrets {
		byRule[sec.RuleID] = sec
	}
	idSec, ok := byRule[RuleAWSKeyID]
	if !ok {
		t.Fatalf("AWS key ID secret not recorded: %s", ids(inv))
	}
	if got := strings.Join(idSec.ArtifactIDs, ","); got != "art-1,art-3" {
		t.Errorf("key ID ArtifactIDs = %q, want art-1,art-3", got)
	}
	if got := strings.Join(idSec.Artifacts, ","); got != "dup.env,c.env" {
		t.Errorf("key ID Artifacts = %q, want dup.env,c.env", got)
	}
	if idSec.Locations[0].ArtifactID != "art-1" {
		t.Errorf("first location ArtifactID = %q, want art-1", idSec.Locations[0].ArtifactID)
	}
	secretSec := byRule[RuleCloudSecret]
	if got := strings.Join(secretSec.ArtifactIDs, ","); got != "art-2" {
		t.Errorf("secret ArtifactIDs = %q, want art-2 (distinct entry, same display name)", got)
	}
	if got := strings.Join(secretSec.Artifacts, ","); got != "dup.env" {
		t.Errorf("secret Artifacts = %q, want dup.env", got)
	}
}

// TestSecretArtifactsManyDistinct verifies one key repeated across many
// distinct artifacts records every identity in first-seen order (the
// membership sets keep this linear; a rescan-per-append would be
// quadratic in the number of artifacts).
func TestSecretArtifactsManyDistinct(t *testing.T) {
	keyID := "AKIA" + "DEMO" + "1234" + "ABCD" + "5678"
	const n = 5000
	s := NewScanner()
	for i := 0; i < n; i++ {
		s.Add(Prepare(source.Artifact{
			ID:   fmt.Sprintf("art-%d", i),
			Name: "same-display.env",
			Data: []byte("AWS_ACCESS_KEY_ID=" + keyID + "\n"),
		}))
	}
	inv := s.Finish()
	var found *Secret
	for i := range inv.Secrets {
		if inv.Secrets[i].RuleID == RuleAWSKeyID {
			found = &inv.Secrets[i]
		}
	}
	if found == nil {
		t.Fatalf("AWS key ID secret not recorded: %s", ids(inv))
	}
	if len(found.ArtifactIDs) != n {
		t.Errorf("ArtifactIDs = %d entries, want %d distinct", len(found.ArtifactIDs), n)
	}
	if len(found.Artifacts) != 1 || found.Artifacts[0] != "same-display.env" {
		t.Errorf("Artifacts = %v, want single deduplicated display name", found.Artifacts)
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
