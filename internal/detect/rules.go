package detect

import (
	"encoding/base64"
	"encoding/json"
	"math"
	"regexp"
	"strings"

	"github.com/BreaktroughF1/appward/internal/finding"
)

// Rule IDs for credentials found in client code. AW0xx are secrets that must
// never ship; AW05x are identifiers designed to ship in clients, whose safety
// depends on backend configuration (see the AW2xx/AW3xx rules).
var (
	RuleSupabaseServiceRole = finding.Register("AW001", "supabase-service-role-key", finding.Critical, finding.KindSecret,
		"A Supabase service_role key bypasses Row Level Security entirely: anyone who extracts it can read, change and delete every row. Rotate the JWT secret / secret key now and move privileged calls to a server or Edge Function.")
	RuleSupabaseSecretKey = finding.Register("AW002", "supabase-secret-key", finding.Critical, finding.KindSecret,
		"sb_secret_ keys have service_role privileges. Revoke it in the Supabase dashboard (API Keys) and use the publishable key in clients.")
	RulePaymentSecret = finding.Register("AW003", "payment-secret-key", finding.Critical, finding.KindSecret,
		"A payment gateway secret lets anyone create refunds, payouts or read customer payment data on your account. Roll the key in the gateway dashboard; payment secrets belong only on your server.")
	RuleCloudSecret = finding.Register("AW004", "cloud-credential", finding.Critical, finding.KindSecret,
		"Cloud credentials in a client give attackers direct access to your infrastructure. Revoke them, review cloud audit logs for use, and use short-lived, scoped tokens issued by your backend.")
	RuleLLMKey = finding.Register("AW005", "llm-api-key", finding.Critical, finding.KindSecret,
		"LLM provider keys are billable bearer credentials. Anyone can run up your bill or read your organisation's data. Revoke the key and proxy model calls through your backend with per-user limits.")
	RulePrivateKey = finding.Register("AW006", "private-key", finding.Critical, finding.KindSecret,
		"A private key is embedded in the client. Treat it as compromised: revoke and reissue whatever it protects.")
	RuleSaaSToken = finding.Register("AW007", "saas-api-token", finding.High, finding.KindSecret,
		"A SaaS API token (source control, messaging, email, SMS) is embedded in the client. Revoke it; calls that need it must go through your backend.")
	RuleAWSKeyID = finding.Register("AW008", "aws-access-key-id", finding.High, finding.KindSecret,
		"An AWS access key ID ships in the client. The matching secret is often nearby; check the reported locations and deactivate the key in IAM.")
	RuleTestSecret = finding.Register("AW009", "test-mode-secret", finding.Low, finding.KindSecret,
		"A test-mode secret key ships in the client. It cannot move real money but exposes your sandbox and signals that live keys may be handled the same way.")
	RuleOAuthClientSecret = finding.Register("AW010", "oauth-client-secret", finding.High, finding.KindSecret,
		"OAuth client secrets cannot be kept secret in a distributed app. Use a public client with PKCE instead and rotate this secret.")
	RuleWebhook = finding.Register("AW011", "incoming-webhook-url", finding.Medium, finding.KindSecret,
		"Anyone holding this webhook URL can post messages into your workspace (phishing your own team). Rotate it and post from your backend.")
	RuleFCMServerKey = finding.Register("AW012", "fcm-server-key", finding.Critical, finding.KindSecret,
		"A Firebase Cloud Messaging server key lets anyone send push notifications to all your users. Revoke it and migrate to the HTTP v1 API with a service account held server-side.")

	RuleSupabaseAnon = finding.Register("AW050", "supabase-anon-key", finding.Info, finding.KindPublicID,
		"Supabase anon/publishable keys are designed to ship in clients. Your data is protected only by Row Level Security; see the AW2xx results for this project.")
	RuleFirebaseConfig = finding.Register("AW051", "google-api-key", finding.Low, finding.KindPublicID,
		"Google/Firebase API keys are identifiers, but an unrestricted key can be used against any enabled Google API and billed to you (including Gemini). Restrict it to your app's package/bundle/referrer and to the APIs it needs.")
	RulePaymentKeyID = finding.Register("AW052", "payment-public-key", finding.Info, finding.KindPublicID,
		"Payment gateway key IDs and publishable keys are meant for checkout in the client. Not a leak on its own; live mode is noted for context.")
	RuleMapsPublic = finding.Register("AW053", "public-map-token", finding.Info, finding.KindPublicID,
		"Public map tokens are designed for clients; restrict them by URL in the provider dashboard.")
)

// Rule is a detection pattern.
type Rule struct {
	ID       string
	Provider string
	Title    string
	Re       *regexp.Regexp
	Group    int // capture group holding the value; 0 = whole match
	// Check validates a candidate and may adjust severity/title. Returning
	// ok=false drops the candidate.
	Check func(v string) (sev finding.Severity, title string, ok bool)
	// Entropy, when >0, is the minimum Shannon entropy (bits/char).
	Entropy float64
	// Hints are literals at least one of which must occur (case-insensitively
	// when lower-case) for the regex to run. Derived automatically when empty.
	Hints []string
}

// hintsFor maps a rule's regex to cheap literal prefilters.
var hintsFor = map[string][]string{
	"eyJ": {"eyj"}, "sb_secret_": {"sb_secret_"}, "sb_publishable_": {"sb_publishable_"}, "AIza": {"aiza"},
	"APA91b": {"apa91b"}, "GOCSPX-": {"gocspx-"}, "service_account": {"service_account"},
	"AKIA|ASIA": {"akia", "asia"}, "aws.": {"aws"}, "sk_live_": {"sk_live_"}, "rk_live_": {"rk_live_"},
	"sk_test_": {"sk_test_"}, "pk_live_": {"pk_live_"}, "rzp_live_": {"rzp_live_"}, "rzp_test_": {"rzp_test_"},
	"razorpay": {"razorpay"}, "cfsk_ma_prod_": {"cfsk_ma_prod_"}, "cfsk_ma_test_": {"cfsk_ma_test_"},
	"phonepe": {"phonepe"}, "paytm": {"paytm"}, "sk-(?:proj": {"sk-proj-", "sk-svcacct-", "sk-admin-"},
	"T3BlbkFJ": {"t3blbkfj"}, "sk-ant-": {"sk-ant-"}, "gsk_": {"gsk_"}, "sk-or-v1-": {"sk-or-v1-"}, "hf_": {"hf_"},
	"gh[pousr]_": {"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"}, "xox[baprs]": {"xox"},
	"hooks\\.slack": {"hooks.slack.com"}, "discord": {"discord"}, "SG\\.": {"sg."}, "SK[0-9a-f]": {"sk"},
	"key-[0-9a-f]": {"key-"}, "msg91": {"msg91"}, "pk\\.eyJ": {"pk.eyj"}, "sk\\.eyJ": {"sk.eyj"},
	"PRIVATE KEY": {"private key"},
}

func init() {
	for i := range Patterns {
		if len(Patterns[i].Hints) > 0 {
			continue
		}
		src := Patterns[i].Re.String()
		best := ""
		for k := range hintsFor {
			if strings.Contains(src, strings.ReplaceAll(k, "\\\\", "\\")) && len(k) > len(best) {
				best = k
			}
		}
		if best == "" {
			panic("detect: no prefilter hint for rule " + Patterns[i].Title)
		}
		Patterns[i].Hints = hintsFor[best]
	}
}

func re(s string) *regexp.Regexp { return regexp.MustCompile(s) }

// Patterns is the rule list. Context-anchored patterns (provider name near a
// value) catch secrets that have no distinctive prefix.
var Patterns = []Rule{
	// Supabase.
	{ID: RuleSupabaseAnon, Provider: "supabase", Title: "Supabase JWT API key",
		Re: re(`eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}`), Check: checkSupabaseJWT},
	{ID: RuleSupabaseSecretKey, Provider: "supabase", Title: "Supabase secret key", Re: re(`\bsb_secret_[A-Za-z0-9_-]{20,}`)},
	{ID: RuleSupabaseAnon, Provider: "supabase", Title: "Supabase publishable key", Re: re(`\bsb_publishable_[A-Za-z0-9_-]{20,}`)},

	// Google / Firebase.
	{ID: RuleFirebaseConfig, Provider: "google", Title: "Google API key", Re: re(`\bAIza[0-9A-Za-z_-]{35}\b`)},
	{ID: RuleFCMServerKey, Provider: "firebase", Title: "FCM legacy server key", Re: re(`\bAAAA[A-Za-z0-9_-]{7}:APA91b[A-Za-z0-9_-]{130,}`)},
	{ID: RuleOAuthClientSecret, Provider: "google", Title: "Google OAuth client secret", Re: re(`\bGOCSPX-[A-Za-z0-9_-]{28}\b`)},
	{ID: RuleCloudSecret, Provider: "gcp", Title: "GCP service account key",
		Re: re(`"type"\s*:\s*"service_account"[\s\S]{0,1000}?"private_key"\s*:\s*"-----BEGIN`)},

	// AWS.
	{ID: RuleAWSKeyID, Provider: "aws", Title: "AWS access key ID", Re: re(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{ID: RuleCloudSecret, Provider: "aws", Title: "AWS secret access key",
		Re: re(`(?i)aws.{0,24}secret.{0,24}["'=:\s]([A-Za-z0-9/+]{40})(?:["'\s,;]|$)`), Group: 1, Entropy: 4.2},

	// Payments: international.
	{ID: RulePaymentSecret, Provider: "stripe", Title: "Stripe live secret key", Re: re(`\bsk_live_[0-9A-Za-z]{24,}`)},
	{ID: RulePaymentSecret, Provider: "stripe", Title: "Stripe live restricted key", Re: re(`\brk_live_[0-9A-Za-z]{24,}`),
		Check: func(string) (finding.Severity, string, bool) { return finding.High, "", true }},
	{ID: RuleTestSecret, Provider: "stripe", Title: "Stripe test secret key", Re: re(`\bsk_test_[0-9A-Za-z]{24,}`)},
	{ID: RulePaymentKeyID, Provider: "stripe", Title: "Stripe live publishable key", Re: re(`\bpk_live_[0-9A-Za-z]{24,}`)},

	// Payments: India.
	{ID: RulePaymentKeyID, Provider: "razorpay", Title: "Razorpay live key ID", Re: re(`\brzp_live_[A-Za-z0-9]{14}\b`)},
	{ID: RulePaymentKeyID, Provider: "razorpay", Title: "Razorpay test key ID", Re: re(`\brzp_test_[A-Za-z0-9]{14}\b`)},
	{ID: RulePaymentSecret, Provider: "razorpay", Title: "Razorpay key secret",
		Re: re(`(?i)razorpay.{0,40}?(?:key_?secret|secret_?key|secret)["']?\s*[:=,]\s*["']([A-Za-z0-9]{24})["']`), Group: 1, Entropy: 3.5},
	{ID: RulePaymentSecret, Provider: "cashfree", Title: "Cashfree production secret key", Re: re(`\bcfsk_ma_prod_[A-Za-z0-9_]{20,}`)},
	{ID: RuleTestSecret, Provider: "cashfree", Title: "Cashfree test secret key", Re: re(`\bcfsk_ma_test_[A-Za-z0-9_]{20,}`)},
	{ID: RulePaymentSecret, Provider: "phonepe", Title: "PhonePe salt key / client secret",
		Re: re(`(?i)phonepe.{0,40}?(?:salt_?key|client_?secret)["']?\s*[:=,]\s*["']([A-Za-z0-9-]{24,64})["']`), Group: 1, Entropy: 3.3},
	{ID: RulePaymentSecret, Provider: "paytm", Title: "Paytm merchant key",
		Re: re(`(?i)paytm.{0,40}?(?:merchant_?key|mkey)["']?\s*[:=,]\s*["']([A-Za-z0-9@#&_!%]{16})["']`), Group: 1, Entropy: 3.3},

	// LLM providers.
	{ID: RuleLLMKey, Provider: "openai", Title: "OpenAI API key", Re: re(`\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}`)},
	{ID: RuleLLMKey, Provider: "openai", Title: "OpenAI API key (legacy)", Re: re(`\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b`)},
	{ID: RuleLLMKey, Provider: "anthropic", Title: "Anthropic API key", Re: re(`\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,}`)},
	{ID: RuleLLMKey, Provider: "groq", Title: "Groq API key", Re: re(`\bgsk_[A-Za-z0-9]{52}\b`)},
	{ID: RuleLLMKey, Provider: "openrouter", Title: "OpenRouter API key", Re: re(`\bsk-or-v1-[a-f0-9]{64}\b`)},
	{ID: RuleLLMKey, Provider: "huggingface", Title: "Hugging Face token", Re: re(`\bhf_[A-Za-z0-9]{34,}\b`)},

	// SaaS.
	{ID: RuleSaaSToken, Provider: "github", Title: "GitHub token", Re: re(`\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82})\b`)},
	{ID: RuleSaaSToken, Provider: "slack", Title: "Slack token", Re: re(`\bxox[baprs]-[0-9A-Za-z-]{10,}`)},
	{ID: RuleWebhook, Provider: "slack", Title: "Slack incoming webhook", Re: re(`https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,}`)},
	{ID: RuleWebhook, Provider: "discord", Title: "Discord webhook", Re: re(`https://(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]{60,}`)},
	{ID: RuleSaaSToken, Provider: "sendgrid", Title: "SendGrid API key", Re: re(`\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b`)},
	{ID: RuleSaaSToken, Provider: "twilio", Title: "Twilio API key SID", Re: re(`\bSK[0-9a-f]{32}\b`)},
	{ID: RuleSaaSToken, Provider: "mailgun", Title: "Mailgun API key", Re: re(`\bkey-[0-9a-f]{32}\b`)},
	{ID: RuleSaaSToken, Provider: "msg91", Title: "MSG91 auth key",
		Re: re(`(?i)msg91.{0,40}?authkey["']?\s*[:=,]\s*["']([0-9A-Za-z]{20,32})["']`), Group: 1, Entropy: 3.3},
	{ID: RuleMapsPublic, Provider: "mapbox", Title: "Mapbox public token", Re: re(`\bpk\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}`)},
	{ID: RuleSaaSToken, Provider: "mapbox", Title: "Mapbox secret token", Re: re(`\bsk\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}`)},

	// Keys.
	{ID: RulePrivateKey, Provider: "pem", Title: "Private key",
		Re: re(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----`)},
}

// JWTClaims decodes a JWT payload without verifying it.
func JWTClaims(tok string) map[string]any {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return nil
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	return m
}

func checkSupabaseJWT(v string) (finding.Severity, string, bool) {
	c := JWTClaims(v)
	if c == nil {
		return 0, "", false
	}
	iss, _ := c["iss"].(string)
	role, _ := c["role"].(string)
	if !strings.Contains(iss, "supabase") {
		return 0, "", false // other JWTs (sessions, samples) are out of scope
	}
	switch role {
	case "service_role":
		return finding.Critical, "Supabase service_role key", true
	case "anon":
		return finding.Info, "Supabase anon key", true
	}
	return finding.Medium, "Supabase JWT with role " + role, true
}

// Entropy returns Shannon entropy in bits per character.
func Entropy(s string) float64 {
	if s == "" {
		return 0
	}
	counts := map[rune]float64{}
	for _, r := range s {
		counts[r]++
	}
	n := float64(len([]rune(s)))
	var h float64
	for _, c := range counts {
		p := c / n
		h -= p * math.Log2(p)
	}
	return h
}

var placeholder = re(`(?i)x{4,}|your|example|placeholder|dummy|sample|changeme|redacted|insert|0{8,}|1234567`)

// IsPlaceholder reports obvious documentation values.
func IsPlaceholder(v string) bool { return placeholder.MatchString(v) }
