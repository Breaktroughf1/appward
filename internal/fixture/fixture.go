// Package fixture builds a deliberately vulnerable demo app for tests and
// demos. Every credential is fake and assembled at runtime so that no
// secret-shaped literal exists in the repository.
package fixture

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf16"
)

// SupabaseRef is the demo project ref.
const SupabaseRef = "demoappxyzabcdefghij"

// Values are the fake credentials embedded in the demo app.
type Values struct {
	AnonJWT, ServiceJWT, StripeLive, StripePub, RazorpayID, RazorpaySecret string
	OpenAI, GoogleKey, RTDB, Bucket                                        string
}

func jwt(claims string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + enc([]byte(claims)) + "." +
		enc([]byte("demo-signature-not-real-0123456789"))
}

// Demo returns the fake credentials.
func Demo() Values {
	rep := func(s string, n int) string { return strings.Repeat(s, n) }
	return Values{
		AnonJWT:        jwt(`{"iss":"supabase","ref":"` + SupabaseRef + `","role":"anon","iat":1700000000,"exp":2000000000}`),
		ServiceJWT:     jwt(`{"iss":"supabase","ref":"` + SupabaseRef + `","role":"service_role","iat":1700000000,"exp":2000000000}`),
		StripeLive:     "sk_" + "live_" + "51Demo" + rep("Q7wX", 6),
		StripePub:      "pk_" + "live_" + "51Demo" + rep("Pk9z", 6),
		RazorpayID:     "rzp_" + "live_" + "Dm0Kx7Ab9QwErT",
		RazorpaySecret: "Xk2" + "Lm9Qp4Rt7Vw1Yz5Bc8Nd3", // 24 chars
		OpenAI:         "sk-" + "proj-" + "Demo" + rep("aB3dE5gH7jK9", 4),
		GoogleKey:      "AI" + "za" + "SyDemo" + rep("x1Y2z3", 4) + "AbCdE", // AIza + 35
		RTDB:           "https://demo-app-default-rtdb.firebaseio.com",
		Bucket:         "demo-app.appspot.com",
	}
}

// WriteWebApp writes dist/ and supabase/migrations/ under dir.
func WriteWebApp(dir string) (Values, error) {
	v := Demo()
	js := `import{createClient as c}from"@supabase/supabase-js";` +
		`const s=c("https://` + SupabaseRef + `.supabase.co","` + v.AnonJWT + `");` +
		`export async function load(){const{data:a}=await s.from("profiles").select("*");` +
		`const{data:b}=await s.from("orders").select("id,total");return[a,b]}` +
		`const stripe=Stripe("` + v.StripePub + `");` +
		`const rzp={key:"` + v.RazorpayID + `",razorpay_key_secret:"` + v.RazorpaySecret + `"};` +
		`const ai={apiKey:"` + v.OpenAI + `"};` +
		`// keep the placeholder below: it must not be reported` + "\n" +
		`const docs={razorpay_secret:"YOUR_RAZORPAY_SECRET_HERE_xxxx"};` + "\n"
	files := map[string]string{
		"dist/index.html":             `<!doctype html><script type="module" src="/assets/index-4f2a.js"></script>`,
		"dist/assets/index-4f2a.js":   js,
		"supabase/migrations/001.sql": migration,
	}
	for name, content := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			return v, err
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			return v, err
		}
	}
	return v, nil
}

const migration = `create table public.profiles (id uuid primary key, full_name text, phone text);
create table public.orders (id bigint primary key, user_id uuid, total numeric);
create table public.countries (code text primary key);
alter table public.orders enable row level security;
create policy "own orders" on public.orders for select to authenticated using ((select auth.uid()) = user_id);
alter table public.countries enable row level security;
`

// APK builds an Android package whose dex holds a service_role key and whose
// resource table holds Firebase settings as UTF-16LE strings, as aapt does.
func APK() ([]byte, Values, error) {
	v := Demo()
	var dex bytes.Buffer
	dex.WriteString("dex\n035\x00")
	for _, s := range []string{"Lcom/demo/Api;", "https://" + SupabaseRef + ".supabase.co", v.ServiceJWT, v.StripeLive, "onCreate"} {
		for n := uint(len(s)); ; n >>= 7 { // ULEB128 length, as in a real dex string_data_item
			if n < 0x80 {
				dex.WriteByte(byte(n))
				break
			}
			dex.WriteByte(byte(n&0x7f) | 0x80)
		}
		dex.WriteString(s)
		dex.WriteByte(0)
	}
	var arsc bytes.Buffer
	arsc.Write([]byte{2, 0, 12, 0})
	for _, s := range []string{"google_api_key", v.GoogleKey, "firebase_database_url", v.RTDB, "google_storage_bucket", v.Bucket} {
		u := utf16.Encode([]rune(s))
		_ = binary.Write(&arsc, binary.LittleEndian, uint16(len(u))) //nolint:gosec // fixture strings are short
		_ = binary.Write(&arsc, binary.LittleEndian, u)
		arsc.Write([]byte{0, 0})
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, data := range map[string][]byte{
		"AndroidManifest.xml":   {3, 0, 8, 0, 0, 0},
		"classes.dex":           dex.Bytes(),
		"resources.arsc":        arsc.Bytes(),
		"res/drawable/icon.png": {0x89, 'P', 'N', 'G'},
	} {
		w, err := zw.Create(name)
		if err != nil {
			return nil, v, err
		}
		if _, err := w.Write(data); err != nil {
			return nil, v, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, v, err
	}
	return buf.Bytes(), v, nil
}
