package probe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Breaktroughf1/appward/internal/detect"
	"github.com/Breaktroughf1/appward/internal/finding"
)

// AWS's published SigV4 example (IAM ListUsers) from the AWS documentation,
// "Signature Version 4 signing process" worked example. Credentials are
// assembled from fragments; they are AWS's published example values.
func TestSignV4PublishedVector(t *testing.T) {
	accessKey := "AKID" + "EXAMPLE"
	secretKey := "wJalrXUtnFEMI/" + "K7MDENG+bPxRfiCY" + "EXAMPLEKEY"
	when := time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)

	newReq := func() *http.Request {
		req, err := http.NewRequest(http.MethodGet,
			"https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
		return req
	}

	// The published canonical request for this example.
	req := newReq()
	req.Header.Set("X-Amz-Date", "20150830T123600Z")
	canonical, signedHeaders := canonicalRequest(req, sha256Hex(nil))
	wantCanonical := "GET\n/\nAction=ListUsers&Version=2010-05-08\n" +
		"content-type:application/x-www-form-urlencoded; charset=utf-8\n" +
		"host:iam.amazonaws.com\nx-amz-date:20150830T123600Z\n\n" +
		"content-type;host;x-amz-date\n" +
		"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	if canonical != wantCanonical {
		t.Errorf("canonical request:\n got %q\nwant %q", canonical, wantCanonical)
	}
	if signedHeaders != "content-type;host;x-amz-date" {
		t.Errorf("signed headers: got %q", signedHeaders)
	}

	// The published Authorization header for this example.
	req = newReq()
	signV4(req, accessKey, secretKey, "us-east-1", "iam", when)
	wantAuthz := "AWS4-HMAC-SHA256 Credential=AKID" + "EXAMPLE/20150830/us-east-1/iam/aws4_request, " +
		"SignedHeaders=content-type;host;x-amz-date, " +
		"Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
	if got := req.Header.Get("Authorization"); got != wantAuthz {
		t.Errorf("Authorization:\n got %q\nwant %q", got, wantAuthz)
	}
	if got := req.Header.Get("X-Amz-Date"); got != "20150830T123600Z" {
		t.Errorf("X-Amz-Date: got %q", got)
	}
}

func TestSignV4STSRequestShape(t *testing.T) {
	// Query parameters supplied out of order must still canonicalise sorted.
	req, err := http.NewRequest(http.MethodGet,
		stsEndpoint+"/?Version=2011-06-15&Action=GetCallerIdentity", nil)
	if err != nil {
		t.Fatal(err)
	}
	id, secret := fakeAWSPair()
	signV4(req, id.Value, secret.Value, stsRegion, stsService,
		time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	authz := req.Header.Get("Authorization")
	for _, want := range []string{
		"Credential=" + id.Value + "/20260102/us-east-1/sts/aws4_request",
		"SignedHeaders=host;x-amz-date",
		"Signature=",
	} {
		if !strings.Contains(authz, want) {
			t.Errorf("Authorization %q missing %q", authz, want)
		}
	}
	canonical, _ := canonicalRequest(req, sha256Hex(nil))
	if !strings.Contains(canonical, "Action=GetCallerIdentity&Version=2011-06-15") {
		t.Errorf("canonical query not sorted: %q", canonical)
	}
}

// fakeAWSPair builds a fake AWS pair at runtime from fragments.
func fakeAWSPair() (detect.Secret, detect.Secret) {
	id := "AKIA" + "DEMO" + "1234" + "ABCD" + "5678" // 20 chars, AWS shape
	secret := strings.Repeat("aB3dE5gH7jK9mN2pQ8sT", 2)
	return detect.Secret{RuleID: detect.RuleAWSKeyID, Provider: "aws", Value: id, Fingerprint: "idfp"},
		detect.Secret{RuleID: detect.RuleCloudSecret, Provider: "aws", Value: secret, Fingerprint: "secretfp"}
}

type rewriteTransport struct{ target *url.URL }

func (rw rewriteTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r2 := r.Clone(r.Context())
	r2.Host = r.URL.Host
	r2.URL.Scheme, r2.URL.Host = rw.target.Scheme, rw.target.Host
	return http.DefaultTransport.RoundTrip(r2)
}

// fakeSTS serves GetCallerIdentity responses and records what it was sent.
func fakeSTS(t *testing.T, status int, body string) (*Prober, *atomic.Int32, *atomic.Value) {
	t.Helper()
	var hits atomic.Int32
	var lastMethod atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		lastMethod.Store(r.Method)
		if r.Method != http.MethodGet {
			t.Errorf("STS probe used %s, want GET", r.Method)
		}
		if r.Host != "sts.amazonaws.com" {
			t.Errorf("STS probe host = %q", r.Host)
		}
		if r.URL.Query().Get("Action") != "GetCallerIdentity" || r.URL.Query().Get("Version") != "2011-06-15" {
			t.Errorf("STS probe query = %q", r.URL.RawQuery)
		}
		if authz := r.Header.Get("Authorization"); !strings.Contains(authz, "/sts/aws4_request") ||
			!strings.Contains(authz, "SignedHeaders=host;x-amz-date") {
			t.Errorf("STS Authorization = %q", authz)
		}
		if r.Header.Get("X-Amz-Date") == "" {
			t.Error("STS probe missing X-Amz-Date")
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	p := New()
	p.Delay = 0
	p.Client = &http.Client{Transport: rewriteTransport{u}}
	return p, &hits, &lastMethod
}

const callerIdentityXML = `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">` +
	`<GetCallerIdentityResult><Arn>arn:aws:iam::123456789012:user/demo-user</Arn>` +
	`<UserId>AIDADEMOPRINCIPAL</UserId><Account>123456789012</Account></GetCallerIdentityResult>` +
	`<ResponseMetadata><RequestId>demo-request</RequestId></ResponseMetadata></GetCallerIdentityResponse>`

func TestAWSLivePair(t *testing.T) {
	p, hits, _ := fakeSTS(t, http.StatusOK, callerIdentityXML)
	id, secret := fakeAWSPair()
	live, identities, err := p.AWS(context.Background(), []detect.Secret{id, secret})
	if err != nil {
		t.Fatal(err)
	}
	for _, fp := range []string{"idfp", "secretfp"} {
		if live[fp] != Live {
			t.Errorf("%s liveness = %v, want Live", fp, live[fp])
		}
		want := AWSIdentity{AccountID: "123456789012", ARNType: "user"}
		if identities[fp] != want {
			t.Errorf("%s identity = %+v, want %+v", fp, identities[fp], want)
		}
	}
	if hits.Load() != 1 {
		t.Errorf("STS hits = %d, want 1", hits.Load())
	}
	// Only the account ID and ARN type are reported: the identity must not
	// carry the full ARN, principal name or either key.
	ident := identities["idfp"]
	if strings.Contains(ident.AccountID+ident.ARNType, "demo-user") ||
		strings.Contains(ident.AccountID+ident.ARNType, id.Value) ||
		strings.Contains(ident.AccountID+ident.ARNType, secret.Value) {
		t.Errorf("identity leaks more than account/type: %+v", ident)
	}
}

func TestAWSFailedPairLeavesUnknown(t *testing.T) {
	// A 403 SignatureDoesNotMatch for a guessed pair does not prove
	// either member invalid: the halves may simply not belong together.
	body := `<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">` +
		`<Error><Type>Sender</Type><Code>SignatureDoesNotMatch</Code>` +
		`<Message>signature mismatch</Message></Error>` +
		`<RequestId>demo-request</RequestId></ErrorResponse>`
	p, hits, _ := fakeSTS(t, http.StatusForbidden, body)
	id, secret := fakeAWSPair()
	live, identities, err := p.AWS(context.Background(), []detect.Secret{id, secret})
	if err != nil {
		t.Fatal(err)
	}
	for _, fp := range []string{"idfp", "secretfp"} {
		if live[fp] != Unknown {
			t.Errorf("%s liveness = %v, want Unknown", fp, live[fp])
		}
		if _, ok := identities[fp]; ok {
			t.Errorf("%s identity present for failed pair: %+v", fp, identities[fp])
		}
	}
	if hits.Load() != 1 {
		t.Errorf("STS hits = %d, want 1", hits.Load())
	}
}

func TestAWSASIAKeyIDSkipped(t *testing.T) {
	// ASIA temporary credentials need a session token this probe does
	// not have; they must be left Unknown with no request sent.
	p, hits, _ := fakeSTS(t, http.StatusOK, callerIdentityXML)
	id, secret := fakeAWSPair()
	id.Value = "ASIA" + id.Value[4:]
	live, identities, err := p.AWS(context.Background(), []detect.Secret{id, secret})
	if err != nil {
		t.Fatal(err)
	}
	if len(live) != 0 || len(identities) != 0 {
		t.Errorf("ASIA pair: got liveness %v identities %v, want empty (Unknown)", live, identities)
	}
	if hits.Load() != 0 {
		t.Errorf("STS hits = %d, want 0 for ASIA key ID", hits.Load())
	}
}

func TestAWSLiveAfterFailedPair(t *testing.T) {
	// First guessed secret fails; the correct pairing must still go Live,
	// and the wrong secret stays Unknown.
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if hits.Add(1) == 1 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte(callerIdentityXML))
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	p := New()
	p.Delay = 0
	p.Client = &http.Client{Transport: rewriteTransport{u}}

	id, good := fakeAWSPair()
	bad := good
	bad.Fingerprint = "badsecretfp"
	bad.Value = strings.Repeat("zY9xW7vU5tS3rQ1pO8nM", 2)
	live, _, err := p.AWS(context.Background(), []detect.Secret{id, bad, good})
	if err != nil {
		t.Fatal(err)
	}
	if live["idfp"] != Live || live["secretfp"] != Live {
		t.Errorf("correct pair liveness = %v secretfp, %v idfp; want Live", live["secretfp"], live["idfp"])
	}
	if live["badsecretfp"] != Unknown {
		t.Errorf("wrong secret liveness = %v, want Unknown", live["badsecretfp"])
	}
	if hits.Load() != 2 {
		t.Errorf("STS hits = %d, want 2", hits.Load())
	}
}

func TestAWSIncompletePairSendsNothing(t *testing.T) {
	p, hits, _ := fakeSTS(t, http.StatusOK, callerIdentityXML)
	id, secret := fakeAWSPair()
	for name, secrets := range map[string][]detect.Secret{
		"key id only":  {id},
		"secret only":  {secret},
		"no aws input": {{RuleID: detect.RuleLLMKey, Provider: "openai", Value: "x", Fingerprint: "other"}},
	} {
		live, identities, err := p.AWS(context.Background(), secrets)
		if err != nil {
			t.Fatal(err)
		}
		if len(live) != 0 || len(identities) != 0 {
			t.Errorf("%s: got liveness %v identities %v, want empty", name, live, identities)
		}
	}
	if hits.Load() != 0 {
		t.Errorf("STS hits = %d, want 0 for incomplete pairs", hits.Load())
	}
}

// TestSecretsDoesNotProbeAWS verifies Secrets handles bare tokens only:
// AWS pairs go through AWS(), the single AWS code path.
func TestSecretsDoesNotProbeAWS(t *testing.T) {
	p, hits, _ := fakeSTS(t, http.StatusOK, callerIdentityXML)
	id, secret := fakeAWSPair()
	live, err := p.Secrets(context.Background(), []detect.Secret{id, secret})
	if err != nil {
		t.Fatal(err)
	}
	if len(live) != 0 {
		t.Errorf("Secrets probed AWS pair: %v, want empty", live)
	}
	if hits.Load() != 0 {
		t.Errorf("STS hits = %d, want 0 from Secrets", hits.Load())
	}
	live, identities, err := p.AWS(context.Background(), []detect.Secret{id, secret})
	if err != nil {
		t.Fatal(err)
	}
	if live["idfp"] != Live || live["secretfp"] != Live {
		t.Errorf("AWS liveness = %v", live)
	}
	if len(identities) != 2 {
		t.Errorf("AWS identities = %d, want 2", len(identities))
	}
	if hits.Load() != 1 {
		t.Errorf("STS hits = %d, want 1", hits.Load())
	}
}

func TestARNTypeAndAccount(t *testing.T) {
	cases := []struct{ arn, account, typ string }{
		{"arn:aws:iam::123456789012:user/alice", "123456789012", "user"},
		{"arn:aws:iam::123456789012:root", "123456789012", "root"},
		{"arn:aws:sts::123456789012:assumed-role/Admin/session", "123456789012", "assumed-role"},
		{"arn:aws:sts::123456789012:federated-user/Bob", "123456789012", "federated-user"},
		{"not-an-arn", "", ""},
	}
	for _, c := range cases {
		if got := arnAccount(c.arn); got != c.account {
			t.Errorf("arnAccount(%q) = %q, want %q", c.arn, got, c.account)
		}
		if got := arnType(c.arn); got != c.typ {
			t.Errorf("arnType(%q) = %q, want %q", c.arn, got, c.typ)
		}
	}
}

// TestAWSBudgetCapsSTSAttempts verifies AwsBudget stops STS probing
// independently of the general probe budget so a slow STS endpoint cannot
// consume the entire budget and withhold the report.
func TestAWSBudgetCapsSTSAttempts(t *testing.T) {
	p, hits, _ := fakeSTS(t, http.StatusOK, callerIdentityXML)
	p.Delay = 0
	p.AwsBudget = 3
	var ids, secrets []detect.Secret
	for i := 0; i < 5; i++ {
		id, secret := fakeAWSPair()
		id.Fingerprint = fmt.Sprintf("id%d", i)
		secret.Fingerprint = fmt.Sprintf("sec%d", i)
		ids = append(ids, id)
		secrets = append(secrets, secret)
	}
	all := append(append([]detect.Secret{}, ids...), secrets...)
	live, identities, err := p.AWS(context.Background(), all)
	if err != nil {
		t.Fatalf("unexpected error at budget cap: %v", err)
	}
	if hits.Load() != 3 {
		t.Errorf("STS hits = %d, want 3 (AwsBudget cap)", hits.Load())
	}
	liveCount := 0
	for _, lv := range live {
		if lv == Live {
			liveCount++
		}
	}
	if liveCount != 6 { // 3 pairs x 2 members
		t.Errorf("live members = %d, want 6", liveCount)
	}
	if len(identities) != 6 {
		t.Errorf("identities = %d, want 6", len(identities))
	}
}

// TestAWSCrossArtifactNotPaired verifies AWS key pairs are only probed when
// they share an artifact, so a stray credential from another input is never
// sent to STS.
func TestAWSCrossArtifactNotPaired(t *testing.T) {
	p, hits, _ := fakeSTS(t, http.StatusOK, callerIdentityXML)
	p.Delay = 0
	idA, _ := fakeAWSPair()
	idA.Fingerprint = "idA"
	idA.Location.Artifact = "a.env"
	_, secretB := fakeAWSPair()
	secretB.Fingerprint = "secB"
	secretB.Location.Artifact = "b.env" // stray credential from another input
	idC, secretC := fakeAWSPair()
	idC.Fingerprint, secretC.Fingerprint = "idC", "secC"
	idC.Location.Artifact, secretC.Location.Artifact = "c.env", "c.env"
	live, _, err := p.AWS(context.Background(), []detect.Secret{idA, secretB, idC, secretC})
	if err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 1 {
		t.Errorf("STS hits = %d, want 1 (cross-artifact pair never probed)", hits.Load())
	}
	if live["idA"] != Unknown || live["secB"] != Unknown {
		t.Errorf("cross-artifact pair probed: %v", live)
	}
	if live["idC"] != Live || live["secC"] != Live {
		t.Errorf("same-artifact pair not live: %v", live)
	}
}

// TestAWSMultiArtifactPairing verifies a pair that only co-occurs in a
// later artifact is still probed: the key ID was first seen alone in a.env
// and again (with its secret) in b.env.
func TestAWSMultiArtifactPairing(t *testing.T) {
	p, hits, _ := fakeSTS(t, http.StatusOK, callerIdentityXML)
	p.Delay = 0
	id, _ := fakeAWSPair()
	id.Location = finding.Location{Artifact: "a.env"}
	id.Locations = []finding.Location{{Artifact: "a.env"}, {Artifact: "b.env"}}
	id.Artifacts = []string{"a.env", "b.env"}
	_, secret := fakeAWSPair()
	secret.Location = finding.Location{Artifact: "b.env"}
	secret.Locations = []finding.Location{{Artifact: "b.env"}}
	secret.Artifacts = []string{"b.env"}
	live, _, err := p.AWS(context.Background(), []detect.Secret{id, secret})
	if err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 1 {
		t.Errorf("STS hits = %d, want 1 (pair sharing only b.env)", hits.Load())
	}
	if live["idfp"] != Live || live["secretfp"] != Live {
		t.Errorf("multi-artifact pair not live: %v", live)
	}
}

// TestAWSUnrelatedArtifactsNoRequests verifies candidates in unrelated
// artifacts are excluded by grouping, without any pairing attempts.
func TestAWSUnrelatedArtifactsNoRequests(t *testing.T) {
	p, hits, _ := fakeSTS(t, http.StatusOK, callerIdentityXML)
	p.Delay = 0
	var secrets []detect.Secret
	for i := 0; i < 2000; i++ {
		id, secret := fakeAWSPair()
		id.Fingerprint = fmt.Sprintf("id%d", i)
		id.Location.Artifact = "a.env"
		secret.Fingerprint = fmt.Sprintf("sec%d", i)
		secret.Location.Artifact = "b.env"
		secrets = append(secrets, id, secret)
	}
	live, _, err := p.AWS(context.Background(), secrets)
	if err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 0 {
		t.Errorf("STS hits = %d, want 0 for unrelated artifacts", hits.Load())
	}
	if len(live) != 0 {
		t.Errorf("unrelated artifacts probed: %v", live)
	}
}

// TestAWSSameDisplayNameDifferentIDsNotPaired verifies grouping uses the
// unique artifact identity, not the display name: halves from two
// distinct artifacts that share a name never pair, while halves sharing
// one identity pair even under different display labels.
func TestAWSSameDisplayNameDifferentIDsNotPaired(t *testing.T) {
	p, hits, _ := fakeSTS(t, http.StatusOK, callerIdentityXML)
	p.Delay = 0
	id, _ := fakeAWSPair()
	id.Location = finding.Location{Artifact: "dup.env", ArtifactID: "art-1"}
	id.Artifacts = []string{"dup.env"}
	id.ArtifactIDs = []string{"art-1"}
	_, secret := fakeAWSPair()
	secret.Location = finding.Location{Artifact: "dup.env", ArtifactID: "art-2"}
	secret.Artifacts = []string{"dup.env"}
	secret.ArtifactIDs = []string{"art-2"}
	live, _, err := p.AWS(context.Background(), []detect.Secret{id, secret})
	if err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 0 {
		t.Errorf("STS hits = %d, want 0 (same display name, different artifacts)", hits.Load())
	}
	if len(live) != 0 {
		t.Errorf("same-name different-artifact pair probed: %v", live)
	}

	// Same identity, different display labels still pairs.
	id2, _ := fakeAWSPair()
	id2.Location = finding.Location{Artifact: "one.env", ArtifactID: "art-9"}
	id2.ArtifactIDs = []string{"art-9"}
	_, secret2 := fakeAWSPair()
	secret2.Location = finding.Location{Artifact: "two.env", ArtifactID: "art-9"}
	secret2.ArtifactIDs = []string{"art-9"}
	live, _, err = p.AWS(context.Background(), []detect.Secret{id2, secret2})
	if err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 1 {
		t.Errorf("STS hits = %d, want 1 (shared artifact identity)", hits.Load())
	}
	if live["idfp"] != Live || live["secretfp"] != Live {
		t.Errorf("shared-identity pair not live: %v", live)
	}
}

// TestAWSTruncatedBodyLeavesUnknown verifies an STS 200 whose body is cut
// short before the declared Content-Length surfaces as a read error: the
// interrupted pair stays Unknown, the AWS phase stops, and an earlier
// successful pair keeps its Live result and identity.
func TestAWSTruncatedBodyLeavesUnknown(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if hits.Add(1) == 1 {
			_, _ = w.Write([]byte(callerIdentityXML))
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Error("test server connection cannot be hijacked")
			return
		}
		conn, buf, err := hj.Hijack()
		if err != nil {
			t.Errorf("hijack: %v", err)
			return
		}
		// Promise more bytes than we send, then close: the client sees
		// io.ErrUnexpectedEOF while reading the body.
		fmt.Fprintf(buf, "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: %d\r\n\r\n%s",
			len(callerIdentityXML)+64, callerIdentityXML)
		_ = buf.Flush()
		_ = conn.Close()
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	p := New()
	p.Delay = 0
	p.Client = &http.Client{Transport: rewriteTransport{u}}

	id1, secret1 := fakeAWSPair()
	id1.Fingerprint, secret1.Fingerprint = "id1", "sec1"
	_, secret2 := fakeAWSPair()
	secret2.Fingerprint = "sec2"
	id2, _ := fakeAWSPair()
	id2.Fingerprint = "id2"
	live, identities, err := p.AWS(context.Background(), []detect.Secret{id1, secret1, id2, secret2})
	if err == nil {
		t.Fatal("want body-read error returned, got nil")
	}
	if !errors.Is(err, io.ErrUnexpectedEOF) && !strings.Contains(err.Error(), "unexpected EOF") {
		t.Errorf("error = %v, want unexpected EOF", err)
	}
	if live["id1"] != Live || live["sec1"] != Live {
		t.Errorf("earlier successful pair lost: %v", live)
	}
	if identities["id1"].AccountID != "123456789012" || identities["id1"].ARNType != "user" {
		t.Errorf("earlier identity lost: %+v", identities["id1"])
	}
	if live["id2"] != Unknown || live["sec2"] != Unknown {
		t.Errorf("truncated pair marked: %v, want Unknown", live)
	}
	if _, ok := identities["id2"]; ok {
		t.Errorf("truncated pair got identity: %+v", identities["id2"])
	}
	if hits.Load() != 2 {
		t.Errorf("STS hits = %d, want 2 (stop after read error)", hits.Load())
	}
}

type failingTransport struct{ calls *atomic.Int32 }

func (f failingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	f.calls.Add(1)
	return nil, errors.New("dial boom")
}

// interruptBody serves a 200 whose declared Content-Length is larger than
// the body it sends, then closes the connection: the client reads the status
// fine but hits io.ErrUnexpectedEOF while reading the body.
func interruptBody(t *testing.T, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Error("test server connection cannot be hijacked")
			return
		}
		conn, buf, err := hj.Hijack()
		if err != nil {
			t.Errorf("hijack: %v", err)
			return
		}
		fmt.Fprintf(buf, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
			len(body)+64, body)
		_ = buf.Flush()
		_ = conn.Close()
	}))
	t.Cleanup(srv.Close)
	return srv
}

// TestFirebaseInterruptedBodyKeepsReadableResult verifies a 200 with an
// unreadable body still reports the Realtime Database and the Gemini key as
// readable (the status is decisive), records the read error as a probe
// error, and falls back to the uncounted detail when the count is lost.
func TestFirebaseInterruptedBodyKeepsReadableResult(t *testing.T) {
	srv := interruptBody(t, `{"users":true,"cha`)
	u, _ := url.Parse(srv.URL)
	p := New()
	p.Delay = 0
	p.Client = &http.Client{Transport: rewriteTransport{u}}
	var logs []string
	p.Log = func(s string) { logs = append(logs, s) }

	fs, err := p.Firebase(context.Background(), detect.FirebaseApp{
		RTDB:    []string{"https://demo-app-default-rtdb.firebaseio.com"},
		APIKeys: []string{"AIzaSyDemoKeyInterruptedBody"},
	})
	if err != nil {
		t.Fatal(err)
	}
	gotRTDB, gotGemini := false, false
	for _, f := range fs {
		switch f.RuleID {
		case RuleRTDB:
			gotRTDB = true
			if f.Detail != "readable without authentication" {
				t.Errorf("RTDB detail = %q, want uncounted fallback", f.Detail)
			}
		case RuleGemini:
			gotGemini = true
		}
	}
	if !gotRTDB {
		t.Errorf("interrupted RTDB body dropped the readable result: %+v", fs)
	}
	if !gotGemini {
		t.Errorf("interrupted Gemini body dropped the accepted key: %+v", fs)
	}
	joined := strings.Join(logs, "; ")
	if !strings.Contains(joined, "firebase rtdb") || !strings.Contains(joined, "gemini key") {
		t.Errorf("probe logs = %q, want read errors recorded for rtdb and gemini", logs)
	}
}

// TestAWSStopsAfterTransportError verifies a transport failure from STS
// stops the AWS phase after the first attempt and surfaces as an error,
// instead of retrying every remaining pair.
func TestAWSStopsAfterTransportError(t *testing.T) {
	var calls atomic.Int32
	p := New()
	p.Delay = 0
	p.Client = &http.Client{Transport: failingTransport{&calls}}
	var secrets []detect.Secret
	for i := 0; i < 3; i++ {
		id, secret := fakeAWSPair()
		id.Fingerprint = fmt.Sprintf("id%d", i)
		secret.Fingerprint = fmt.Sprintf("sec%d", i)
		secrets = append(secrets, id, secret)
	}
	live, _, err := p.AWS(context.Background(), secrets)
	if err == nil {
		t.Fatal("want transport error returned, got nil")
	}
	if !strings.Contains(err.Error(), "dial boom") {
		t.Errorf("error = %v, want dial boom", err)
	}
	if calls.Load() != 1 {
		t.Errorf("STS attempts = %d, want 1 (stop after transport error)", calls.Load())
	}
	if len(live) != 0 {
		t.Errorf("transport-error pair marked: %v, want empty (Unknown)", live)
	}
}
