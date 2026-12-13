package probe

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/Breaktroughf1/appward/internal/detect"
)

// AWS STS GetCallerIdentity is the only AWS call Appward makes. It needs no
// IAM permission, so signing it proves the key pair is live without touching
// any resource in the account. The global endpoint is signed for us-east-1.
const (
	stsEndpoint = "https://sts.amazonaws.com"
	stsRegion   = "us-east-1"
	stsService  = "sts"
)

// AWSIdentity is what a successful GetCallerIdentity call reports. Only the
// account ID and the ARN type (user, root, assumed-role, ...) are kept; the
// full ARN and the keys themselves are never reported.
type AWSIdentity struct {
	AccountID string
	ARNType   string
}

// AWS checks AWS key pairs found together (AW008 access key ID plus the AW004
// AWS secret access key) with a signed STS GetCallerIdentity request.
//
// Each access key ID is only tried against secrets found in a shared source
// artifact (using every artifact either credential appears in), so a scan
// authorized for one target cannot authenticate to STS with a stray
// credential pair from bundled or mixed inputs and include that
// account's identity in the report. Grouping is by unique artifact
// identity, not display name: an archive can hold two distinct entries
// with the same name, and halves from different entries never pair.
// Candidates are grouped by artifact
// before pairing, so unrelated artifacts never trigger a Cartesian-product
// scan. Results are keyed by fingerprint for both
// members of a live pair. A failed guessed pair (e.g. a signature mismatch)
// says nothing about either member individually — the two halves may simply
// not belong together — so members of a failed pair are left Unknown, never
// Rejected. Only a success proves both halves live. Temporary ASIA key IDs
// are skipped entirely: they need a session token this probe does not have,
// so they stay Unknown too.
//
// STS attempts are capped by Prober.AwsBudget independently of the general
// probe budget, so a slow or unreachable STS endpoint cannot consume the
// entire budget and withhold the report and exit result. A transport error
// from STS stops the AWS phase immediately (the error is returned for the
// probe report): a network failure says nothing about the credentials, so
// retrying every remaining pair would only stall the report.
//
// This runs only when the caller runs it; the CLI calls it solely under
// --probe --i-own-this.
func (p *Prober) AWS(ctx context.Context, secrets []detect.Secret) (map[string]Liveness, map[string]AWSIdentity, error) {
	return p.awsCheck(ctx, secrets)
}

func (p *Prober) awsCheck(ctx context.Context, secrets []detect.Secret) (map[string]Liveness, map[string]AWSIdentity, error) {
	// Group candidates by artifact first, using every artifact each
	// credential appears in. A credential in several artifacts joins each
	// of those groups, so pairing happens when the memberships intersect
	// regardless of scan order; artifacts with only one half never enter a
	// pairing loop at all.
	type group struct {
		keyIDs  []detect.Secret
		secrets []detect.Secret
	}
	groupsByArtifact := map[string]*group{}
	var groups []*group
	groupFor := func(artifact string) *group {
		g, ok := groupsByArtifact[artifact]
		if !ok {
			g = &group{}
			groupsByArtifact[artifact] = g
			groups = append(groups, g)
		}
		return g
	}
	for _, s := range secrets {
		if s.Provider != "aws" {
			continue
		}
		switch s.RuleID {
		case detect.RuleAWSKeyID:
			// ASIA key IDs are temporary credentials: AWS requires their
			// session token, which is neither stored nor signed here. Skip
			// them (leaving both members Unknown) and probe only AKIA pairs.
			if !strings.HasPrefix(s.Value, "AKIA") {
				continue
			}
			for _, artifact := range secretArtifactKeys(s) {
				g := groupFor(artifact)
				g.keyIDs = append(g.keyIDs, s)
			}
		case detect.RuleCloudSecret:
			for _, artifact := range secretArtifactKeys(s) {
				g := groupFor(artifact)
				g.secrets = append(g.secrets, s)
			}
		}
	}
	liveness := map[string]Liveness{}
	identities := map[string]AWSIdentity{}
	liveSecrets := map[string]bool{}
	type pairKey struct{ idFP, idValue, secretFP, secretValue string }
	tried := map[pairKey]bool{}
	awsAttempts := 0
	for _, g := range groups {
		if len(g.keyIDs) == 0 || len(g.secrets) == 0 {
			continue
		}
		for _, id := range g.keyIDs {
			if liveness[id.Fingerprint] == Live {
				continue
			}
			for _, secret := range g.secrets {
				if liveSecrets[secret.Fingerprint] {
					continue
				}
				// The same pair may share several artifacts; try it once.
				pair := pairKey{id.Fingerprint, id.Value, secret.Fingerprint, secret.Value}
				if tried[pair] {
					continue
				}
				tried[pair] = true
				if p.AwsBudget > 0 && awsAttempts >= p.AwsBudget {
					return liveness, identities, nil
				}
				status, identity, err := p.stsGetCallerIdentity(ctx, id.Value, secret.Value)
				awsAttempts++
				if errors.Is(err, errBudget) {
					return liveness, identities, err
				}
				if err != nil {
					// Transport failure (STS unreachable): it says
					// nothing about the credentials, so stop the AWS
					// phase now instead of stalling on every remaining
					// pair. The caller records this as a probe error;
					// both members stay Unknown.
					return liveness, identities, err
				}
				if status == http.StatusOK {
					liveness[id.Fingerprint] = Live
					liveness[secret.Fingerprint] = Live
					liveSecrets[secret.Fingerprint] = true
					if identity.AccountID != "" || identity.ARNType != "" {
						identities[id.Fingerprint] = identity
						identities[secret.Fingerprint] = identity
					}
				}
				// A non-200 (e.g. 403 SignatureDoesNotMatch) only condemns
				// this guessed pairing, not either member: the access
				// key ID and the secret may each be valid but belong
				// to different keys. Leave both Unknown so a later
				// pairing can still prove Live, and so the CLI keeps
				// their static severity.
				if liveness[id.Fingerprint] == Live {
					break // this key ID is paired; do not try it against other secrets
				}
			}
		}
	}
	return liveness, identities, nil
}

// secretArtifactKeys returns the grouping keys for every artifact a
// secret appears in, deduplicated in first-seen order. When the secret
// carries unique artifact identities (ArtifactIDs, or ArtifactID on any
// location) those IDs are the keys, so distinct archive entries that
// share a display name stay in different groups. Only secrets built
// without any artifact ID fall back to display names (Artifacts,
// Locations and the first-seen Location); secrets with no location
// information at all fall back to the single empty artifact, preserving
// the previous behaviour of pairing them with each other. A secret with
// IDs never groups by name, so it cannot pair with a name-only secret
// that merely shares a display label.
func secretArtifactKeys(s detect.Secret) []string {
	seen := map[string]bool{}
	var out []string
	add := func(a string) {
		if a != "" && !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	for _, id := range s.ArtifactIDs {
		add(id)
	}
	for _, loc := range s.Locations {
		add(loc.ArtifactID)
	}
	add(s.Location.ArtifactID)
	if len(out) > 0 {
		return out
	}
	for _, a := range s.Artifacts {
		add(a)
	}
	for _, loc := range s.Locations {
		add(loc.Artifact)
	}
	add(s.Location.Artifact)
	if len(out) == 0 {
		return []string{""}
	}
	return out
}

// stsGetCallerIdentity sends one signed GET to the fixed STS host.
func (p *Prober) stsGetCallerIdentity(ctx context.Context, accessKeyID, secretAccessKey string) (int, AWSIdentity, error) {
	q := url.Values{"Action": {"GetCallerIdentity"}, "Version": {"2011-06-15"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, stsEndpoint+"/?"+q.Encode(), nil)
	if err != nil {
		return 0, AWSIdentity{}, err
	}
	req.Header.Set("User-Agent", p.UA)
	signV4(req, accessKeyID, secretAccessKey, stsRegion, stsService, time.Now())
	status, _, body, err := p.send(ctx, req)
	if err != nil {
		return 0, AWSIdentity{}, err
	}
	if status != http.StatusOK {
		return status, AWSIdentity{}, nil
	}
	return status, parseCallerIdentity(body), nil
}

type stsResponse struct {
	Result struct {
		Account string `xml:"Account"`
		ARN     string `xml:"Arn"`
	} `xml:"GetCallerIdentityResult"`
}

func parseCallerIdentity(body []byte) AWSIdentity {
	var resp stsResponse
	if xml.Unmarshal(body, &resp) != nil {
		return AWSIdentity{}
	}
	id := AWSIdentity{AccountID: strings.TrimSpace(resp.Result.Account)}
	arn := strings.TrimSpace(resp.Result.ARN)
	if id.AccountID == "" {
		id.AccountID = arnAccount(arn)
	}
	id.ARNType = arnType(arn)
	return id
}

// arnAccount returns the account field of an ARN, or "" if it does not parse.
func arnAccount(arn string) string {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) != 6 || parts[0] != "arn" {
		return ""
	}
	return parts[4]
}

// arnType returns the resource type of an ARN: "user" for
// arn:aws:iam::123456789012:user/alice, "root" for ...:root, and
// "assumed-role" for an STS assumed-role ARN.
func arnType(arn string) string {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) != 6 || parts[0] != "arn" {
		return ""
	}
	if typ, _, ok := strings.Cut(parts[5], "/"); ok {
		return typ
	}
	return parts[5]
}

// --- AWS Signature Version 4 signing (standard library only) ---

// signV4 signs req in place. Headers already present (other than
// Authorization and User-Agent) are included in SignedHeaders, matching the
// AWS test vectors where e.g. Content-Type is signed.
func signV4(req *http.Request, accessKeyID, secretAccessKey, region, service string, now time.Time) {
	now = now.UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	scope := dateStamp + "/" + region + "/" + service + "/aws4_request"
	req.Header.Set("X-Amz-Date", amzDate)

	payloadHash := sha256Hex(payloadBytes(req))
	canonical, signedHeaders := canonicalRequest(req, payloadHash)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256", amzDate, scope, sha256Hex([]byte(canonical)),
	}, "\n")
	signature := hex.EncodeToString(hmacSHA256(signingKey(secretAccessKey, dateStamp, region, service), stringToSign))
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+accessKeyID+"/"+scope+
		", SignedHeaders="+signedHeaders+", Signature="+signature)
}

func payloadBytes(req *http.Request) []byte {
	if req.Body == nil || req.Body == http.NoBody {
		return nil
	}
	if req.GetBody != nil {
		if body, err := req.GetBody(); err == nil {
			defer body.Close() //nolint:errcheck // read-only fake transport body
			b, _ := io.ReadAll(body)
			return b
		}
	}
	b, _ := io.ReadAll(req.Body)
	req.Body = io.NopCloser(strings.NewReader(string(b)))
	return b
}

// canonicalRequest builds the SigV4 canonical request and the
// semicolon-separated SignedHeaders value for req.
func canonicalRequest(req *http.Request, payloadHash string) (string, string) {
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	values := map[string][]string{"host": {host}}
	for name, vals := range req.Header {
		lower := strings.ToLower(name)
		if lower == "authorization" || lower == "user-agent" {
			continue
		}
		for _, v := range vals {
			// SigV4: trim, and collapse runs of whitespace to one space.
			values[lower] = append(values[lower], strings.Join(strings.Fields(v), " "))
		}
	}
	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
	}
	sort.Strings(names)
	var canonHeaders strings.Builder
	for _, name := range names {
		canonHeaders.WriteString(name + ":" + strings.Join(values[name], ",") + "\n")
	}
	uri := req.URL.EscapedPath()
	if uri == "" {
		uri = "/"
	}
	canonical := strings.Join([]string{
		req.Method,
		uri,
		canonicalQuery(req.URL),
		canonHeaders.String(),
		strings.Join(names, ";"),
		payloadHash,
	}, "\n")
	return canonical, strings.Join(names, ";")
}

func canonicalQuery(u *url.URL) string {
	type pair struct{ key, val string }
	q := u.Query()
	pairs := make([]pair, 0, len(q))
	for k, vals := range q {
		for _, v := range vals {
			pairs = append(pairs, pair{uriEncode(k), uriEncode(v)})
		}
	}
	// SigV4 sorts by the encoded key, then the encoded value.
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].key != pairs[j].key {
			return pairs[i].key < pairs[j].key
		}
		return pairs[i].val < pairs[j].val
	})
	encoded := make([]string, len(pairs))
	for i, p := range pairs {
		encoded[i] = p.key + "=" + p.val
	}
	return strings.Join(encoded, "&")
}

// uriEncode encodes per RFC 3986 as SigV4 requires: unreserved characters
// (A-Z a-z 0-9 - _ . ~) pass through, everything else is %XX uppercase.
func uriEncode(s string) string {
	const hexDigits = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case 'A' <= c && c <= 'Z', 'a' <= c && c <= 'z', '0' <= c && c <= '9',
			c == '-', c == '_', c == '.', c == '~':
			b.WriteByte(c)
		default:
			b.WriteByte('%')
			b.WriteByte(hexDigits[c>>4])
			b.WriteByte(hexDigits[c&0x0f])
		}
	}
	return b.String()
}

func signingKey(secretAccessKey, dateStamp, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secretAccessKey), dateStamp)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, service)
	return hmacSHA256(kService, "aws4_request")
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(data))
	return mac.Sum(nil)
}

func sha256Hex(b []byte) string { sum := sha256.Sum256(b); return hex.EncodeToString(sum[:]) }
