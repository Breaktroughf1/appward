package detect

import (
	"regexp"
	"sort"
	"strings"

	"github.com/Breaktroughf1/appward/internal/finding"
)

// MaxLocations caps how many locations a finding records.
const MaxLocations = 10

// Secret is a raw credential kept in memory for probes. It is never printed.
type Secret struct {
	RuleID      string
	Provider    string
	Value       string
	Fingerprint string
	// Location is where the secret was first detected.
	Location finding.Location
	// Locations records where the secret was detected (capped like finding
	// locations). AWS pairing uses every artifact in Artifacts, so a pair
	// that only co-occurs in a later artifact is still eligible.
	Locations []finding.Location
	// Artifacts is the deduplicated set of artifact display names the
	// secret appears in, in first-seen order. Unlike Locations it is not
	// capped, so pairing does not depend on scan order or on how often a
	// value repeats. Names are for display only: they can repeat for
	// distinct archive entries.
	Artifacts []string
	// ArtifactIDs is the deduplicated set of unique artifact identities
	// (source.Artifact.ID) the secret appears in, in first-seen order,
	// uncapped like Artifacts. AWS pairing groups by these IDs so two
	// distinct entries sharing a display name never pair. When a secret
	// was built from artifacts without IDs, the display name stands in
	// as the identity.
	ArtifactIDs []string
}

// SupabaseProject is a Supabase backend referenced by the app.
type SupabaseProject struct {
	Ref        string
	URL        string
	AnonKeys   []string // raw anon/publishable keys (probe use only)
	ServiceKey bool
	Tables     []string // from .from("table") calls in the bundle
	Locations  []finding.Location
}

// FirebaseApp collects Firebase identifiers.
type FirebaseApp struct {
	APIKeys  []string
	Projects []string
	RTDB     []string
	Buckets  []string
}

// Inventory is the result of a scan.
type Inventory struct {
	Findings  []finding.Finding
	Supabase  []*SupabaseProject
	Firebase  FirebaseApp
	Secrets   []Secret
	Artifacts int
}

// Scanner accumulates detections across artifacts.
type Scanner struct {
	order     []string
	hits      map[string]*finding.Finding
	secrets   map[string]Secret
	supa      map[string]*SupabaseProject
	anonNoRef []string
	tables    map[string]bool
	fb        map[string]map[string]bool
	artifacts int
	// Membership sets backing the ordered Artifacts/ArtifactIDs slices
	// (and the anon-key lists). They make each append decision O(1)
	// instead of scanning every prior entry, so one key repeated across
	// tens of thousands of files stays linear. Keyed by secret key
	// (rule + value) for the artifact sets.
	artifactIDSeen   map[string]map[string]bool // secret key -> artifact identity seen
	artifactNameSeen map[string]map[string]bool // secret key -> display name seen
	anonSeen         map[string]bool            // anonNoRef values seen
	projectAnonSeen  map[string]map[string]bool // supabase ref -> anon keys seen
}

// NewScanner returns an empty scanner.
func NewScanner() *Scanner {
	return &Scanner{hits: map[string]*finding.Finding{}, secrets: map[string]Secret{},
		supa: map[string]*SupabaseProject{}, tables: map[string]bool{},
		fb:               map[string]map[string]bool{"key": {}, "project": {}, "rtdb": {}, "bucket": {}},
		artifactIDSeen:   map[string]map[string]bool{},
		artifactNameSeen: map[string]map[string]bool{},
		anonSeen:         map[string]bool{},
		projectAnonSeen:  map[string]map[string]bool{},
	}
}

var (
	supabaseURL = regexp.MustCompile(`https://([a-z0-9]{20})\.supabase\.(?:co|in)\b`)
	fbProject   = regexp.MustCompile(`\b([a-z0-9][a-z0-9-]{4,28}[a-z0-9])\.firebaseapp\.com\b|"project_id"\s*:\s*"([a-z0-9-]{6,30})"|projectId["']?\s*:\s*["']([a-z0-9-]{6,30})["']`)
	fbRTDB      = regexp.MustCompile(`https://[a-z0-9][a-z0-9-]{2,62}\.(?:firebaseio\.com|[a-z0-9-]+\.firebasedatabase\.app)\b`)
	fbBucket    = regexp.MustCompile(`\b([a-z0-9][a-z0-9-]{4,60})\.(appspot\.com|firebasestorage\.app)\b`)
	sbTable     = regexp.MustCompile("\\.from\\(\\s*[\"'`]([A-Za-z_][A-Za-z0-9_]{0,62})[\"'`]\\s*\\)")
)

// Add scans one document.
func (s *Scanner) Add(d *Doc) {
	s.artifacts++
	lower := strings.ToLower(d.Text)
	for _, r := range Patterns {
		if !anyContains(lower, r.Hints) {
			continue
		}
		for _, m := range r.Re.FindAllStringSubmatchIndex(d.Text, -1) {
			start, end := m[0], m[1]
			if r.Group > 0 {
				start, end = m[2*r.Group], m[2*r.Group+1]
			}
			v := d.Text[start:end]
			if IsPlaceholder(v) || (r.Entropy > 0 && Entropy(v) < r.Entropy) {
				continue
			}
			sev := finding.Rules[r.ID].Severity
			title := r.Title
			if r.Check != nil {
				cs, ct, ok := r.Check(v)
				if !ok {
					continue
				}
				sev = cs
				if ct != "" {
					title = ct
				}
			}
			id := r.ID
			if r.ID == RuleSupabaseAnon && sev == finding.Critical {
				id = RuleSupabaseServiceRole
			}
			s.record(id, r.Provider, title, v, sev, d.Locate(start))
			if r.Provider == "supabase" {
				s.supabaseKey(v, id, d.Locate(start))
			}
			if r.ID == RuleFirebaseConfig {
				s.fb["key"][v] = true
			}
		}
	}
	hasSupa := strings.Contains(lower, "supabase")
	for _, m := range supabaseURL.FindAllStringSubmatchIndex(d.Text, -1) {
		ref := d.Text[m[2]:m[3]]
		p := s.project(ref)
		if len(p.Locations) < MaxLocations {
			p.Locations = append(p.Locations, d.Locate(m[0]))
		}
	}
	if (hasSupa || len(s.supa) > 0) && strings.Contains(d.Text, ".from(") {
		for _, m := range sbTable.FindAllStringSubmatch(d.Text, -1) {
			if len(s.tables) < 200 {
				s.tables[m[1]] = true
			}
		}
	}
	if !anyContains(lower, []string{"firebase", "appspot.com", "project_id", "projectid"}) {
		return
	}
	for _, m := range fbProject.FindAllStringSubmatch(d.Text, -1) {
		for _, g := range m[1:] {
			if g != "" {
				s.fb["project"][g] = true
			}
		}
	}
	for _, m := range fbRTDB.FindAllString(d.Text, -1) {
		s.fb["rtdb"][m] = true
	}
	for _, m := range fbBucket.FindAllStringSubmatch(d.Text, -1) {
		s.fb["bucket"][m[1]+"."+m[2]] = true
		if m[2] == "appspot.com" || m[2] == "firebasestorage.app" {
			s.fb["project"][m[1]] = true
		}
	}
}

func anyContains(s string, subs []string) bool {
	for _, x := range subs {
		if strings.Contains(s, x) {
			return true
		}
	}
	return false
}

func (s *Scanner) record(id, provider, title, v string, sev finding.Severity, loc finding.Location) {
	key := id + "\x00" + v
	f, ok := s.hits[key]
	if !ok {
		nf := finding.New(id, provider, title, "")
		nf.SetSeverity(sev)
		nf.Redacted = finding.Redact(v)
		nf.Fingerprint = finding.Fingerprint(id, v)
		s.hits[key] = &nf
		s.order = append(s.order, key)
		sec := Secret{RuleID: id, Provider: provider, Value: v, Fingerprint: nf.Fingerprint,
			Location: loc, Locations: []finding.Location{loc}}
		s.recordArtifact(key, &sec, loc)
		s.secrets[key] = sec
		f = &nf
	} else {
		sec := s.secrets[key]
		if len(sec.Locations) < MaxLocations {
			sec.Locations = append(sec.Locations, loc)
		}
		s.recordArtifact(key, &sec, loc)
		s.secrets[key] = sec
	}
	if len(f.Locations) < MaxLocations {
		f.Locations = append(f.Locations, loc)
	}
}

// recordArtifact adds loc's artifact to sec's ordered Artifacts (display
// names) and ArtifactIDs (unique identities), each in O(1) via the
// scanner-owned membership sets. First-seen order is preserved in the
// slices; the sets only answer "already recorded?". An artifact without
// a unique ID falls back to its display name as identity.
func (s *Scanner) recordArtifact(key string, sec *Secret, loc finding.Location) {
	if s.artifactNameSeen == nil {
		s.artifactNameSeen = map[string]map[string]bool{}
	}
	if s.artifactIDSeen == nil {
		s.artifactIDSeen = map[string]map[string]bool{}
	}
	if loc.Artifact != "" {
		seen := s.artifactNameSeen[key]
		if seen == nil {
			seen = map[string]bool{}
			s.artifactNameSeen[key] = seen
		}
		if !seen[loc.Artifact] {
			seen[loc.Artifact] = true
			sec.Artifacts = append(sec.Artifacts, loc.Artifact)
		}
	}
	artID := loc.ArtifactID
	if artID == "" {
		artID = loc.Artifact
	}
	if artID != "" {
		seen := s.artifactIDSeen[key]
		if seen == nil {
			seen = map[string]bool{}
			s.artifactIDSeen[key] = seen
		}
		if !seen[artID] {
			seen[artID] = true
			sec.ArtifactIDs = append(sec.ArtifactIDs, artID)
		}
	}
}

func (s *Scanner) project(ref string) *SupabaseProject {
	p, ok := s.supa[ref]
	if !ok {
		p = &SupabaseProject{Ref: ref, URL: "https://" + ref + ".supabase.co"}
		s.supa[ref] = p
	}
	return p
}

func (s *Scanner) supabaseKey(v, id string, loc finding.Location) {
	if strings.HasPrefix(v, "sb_") {
		if id == RuleSupabaseAnon {
			s.addAnonNoRef(v)
		}
		return
	}
	c := JWTClaims(v)
	ref, _ := c["ref"].(string)
	if ref == "" {
		if id == RuleSupabaseAnon {
			s.addAnonNoRef(v)
		}
		return
	}
	p := s.project(ref)
	if id == RuleSupabaseServiceRole {
		p.ServiceKey = true
	} else {
		s.addProjectAnonKey(p, v)
	}
	if len(p.Locations) < MaxLocations {
		p.Locations = append(p.Locations, loc)
	}
}

// addAnonNoRef appends v to anonNoRef once, in first-seen order, in O(1).
func (s *Scanner) addAnonNoRef(v string) {
	if s.anonSeen == nil {
		s.anonSeen = map[string]bool{}
	}
	if !s.anonSeen[v] {
		s.anonSeen[v] = true
		s.anonNoRef = append(s.anonNoRef, v)
	}
}

// addProjectAnonKey appends v to p.AnonKeys once, in first-seen order, in O(1).
func (s *Scanner) addProjectAnonKey(p *SupabaseProject, v string) {
	if s.projectAnonSeen == nil {
		s.projectAnonSeen = map[string]map[string]bool{}
	}
	seen := s.projectAnonSeen[p.Ref]
	if seen == nil {
		seen = map[string]bool{}
		s.projectAnonSeen[p.Ref] = seen
	}
	if !seen[v] {
		seen[v] = true
		p.AnonKeys = append(p.AnonKeys, v)
	}
}

// Finish returns the inventory.
func (s *Scanner) Finish() *Inventory {
	inv := &Inventory{Artifacts: s.artifacts}
	for _, k := range s.order {
		f := s.hits[k]
		if f.Asset == "" {
			switch f.Provider {
			case "supabase":
				if c := JWTClaims(s.secrets[k].Value); c != nil {
					if ref, _ := c["ref"].(string); ref != "" {
						f.Asset = "supabase:" + ref
					}
				}
			case "google", "firebase":
				f.Asset = "firebase"
			}
		}
		inv.Findings = append(inv.Findings, *f)
		inv.Secrets = append(inv.Secrets, s.secrets[k])
	}
	refs := make([]string, 0, len(s.supa))
	for r := range s.supa {
		refs = append(refs, r)
	}
	sort.Strings(refs)
	tables := sortedKeys(s.tables)
	for _, r := range refs {
		p := s.supa[r]
		if len(refs) == 1 {
			for _, k := range s.anonNoRef {
				s.addProjectAnonKey(p, k)
			}
		}
		p.Tables = tables
		inv.Supabase = append(inv.Supabase, p)
	}
	inv.Firebase = FirebaseApp{APIKeys: sortedKeys(s.fb["key"]), Projects: sortedKeys(s.fb["project"]),
		RTDB: sortedKeys(s.fb["rtdb"]), Buckets: sortedKeys(s.fb["bucket"])}
	return inv
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
