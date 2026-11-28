// Package supabase analyses Supabase projects: Row Level Security in SQL
// migrations (static) and anon-role reachability of tables (probe).
package supabase

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/BreaktroughF1/appward/internal/finding"
)

// Rules for static RLS analysis.
var (
	RuleRLSDisabled = finding.Register("AW201", "rls-disabled", finding.High, finding.KindConfig,
		"Tables in the public schema are served by the Data API. Without Row Level Security anyone holding the anon key (which ships in your app) can read and modify every row. Run: alter table <t> enable row level security; then add policies.")
	RuleWorldReadable = finding.Register("AW202", "policy-world-readable", finding.High, finding.KindConfig,
		"A SELECT policy for anon/public with a condition that is always true makes every row readable by anyone with the anon key. Scope it, e.g. using (auth.uid() = user_id).")
	RuleWorldWritable = finding.Register("AW203", "policy-world-writable", finding.Critical, finding.KindConfig,
		"An INSERT/UPDATE/DELETE policy for anon/public that is always true lets anyone modify or destroy data.")
	RuleAnyUser = finding.Register("AW204", "policy-any-signed-in-user", finding.Medium, finding.KindConfig,
		"The policy only checks that the caller is signed in. With open sign-ups that is everyone: any user can access all other users' rows. Compare ownership, e.g. auth.uid() = user_id.")
	RuleDefinerView = finding.Register("AW205", "security-definer-view", finding.Medium, finding.KindConfig,
		"Views run with their owner's privileges by default and bypass the RLS of the underlying tables. Create them with (security_invoker = true) or revoke access from anon/authenticated.")
	RuleDefinerFunction = finding.Register("AW206", "security-definer-function", finding.Low, finding.KindConfig,
		"SECURITY DEFINER functions in an exposed schema can be called through /rpc and bypass RLS. Make sure each one checks auth.uid() itself, set search_path, or move it to a private schema.")
	RuleRLSDisabledExplicit = finding.Register("AW207", "rls-explicitly-disabled", finding.High, finding.KindConfig,
		"A migration disables Row Level Security on a public table.")
)

var sensitiveName = regexp.MustCompile(`(?i)user|profile|account|customer|order|payment|invoice|transaction|message|chat|address|phone|email|kyc|aadhaar|aadhar|pan_|document|patient|health|medical|salary|payroll|employee|subscription|card|wallet|token|secret|password|session|booking|contact|lead`)

// Sensitive reports whether a table name suggests personal or financial data.
func Sensitive(table string) bool { return sensitiveName.MatchString(table) }

// Statement is one SQL statement with its position.
type Statement struct {
	SQL  string // comments removed, whitespace collapsed, original case
	File string
	Line int
}

// SplitSQL splits a script into statements, honouring quotes, dollar quoting
// and comments.
func SplitSQL(file, src string) []Statement {
	var out []Statement
	var cur strings.Builder
	line, startLine := 1, 1
	started := false
	flush := func() {
		s := strings.Join(strings.Fields(cur.String()), " ")
		if s != "" {
			out = append(out, Statement{SQL: s, File: file, Line: startLine})
		}
		cur.Reset()
		started = false
	}
	write := func(s string) {
		if !started && strings.TrimSpace(s) != "" {
			started, startLine = true, line
		}
		cur.WriteString(s)
	}
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == '\n':
			cur.WriteByte(' ')
			line++
			i++
		case c == '-' && i+1 < len(src) && src[i+1] == '-':
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(src) && src[i+1] == '*':
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				end = len(src) - i - 2
			}
			line += strings.Count(src[i:i+2+end], "\n")
			cur.WriteByte(' ')
			i += end + 4
		case c == '\'' || c == '"':
			j := i + 1
			for j < len(src) {
				if src[j] == c {
					if j+1 < len(src) && src[j+1] == c { // escaped quote
						j += 2
						continue
					}
					break
				}
				j++
			}
			if j >= len(src) {
				j = len(src) - 1
			}
			seg := src[i : j+1]
			write(seg)
			line += strings.Count(seg, "\n")
			i = j + 1
		case c == '$':
			m := dollarTag.FindString(src[i:])
			if m == "" {
				write("$")
				i++
				continue
			}
			end := strings.Index(src[i+len(m):], m)
			if end < 0 {
				end = len(src) - i - len(m)
			}
			body := src[i : i+len(m)+end]
			write(m + " BODY " + m) // bodies are not analysed
			line += strings.Count(body, "\n")
			i += len(m) + end + len(m)
		case c == ';':
			flush()
			i++
		default:
			write(string(c))
			i++
		}
	}
	flush()
	return out
}

var dollarTag = regexp.MustCompile(`^\$[A-Za-z_]*\$`)

const ident = `(?:"((?:[^"]|"")+)"|([A-Za-z_][A-Za-z0-9_$]*))`

var (
	reCreateTable = regexp.MustCompile(`(?i)^create\s+(?:(?:global|local)\s+)?(?:temp(?:orary)?\s+|unlogged\s+)?table\s+(?:if\s+not\s+exists\s+)?` + ident + `(?:\s*\.\s*` + ident + `)?`)
	reAlterTable  = regexp.MustCompile(`(?i)^alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?` + ident + `(?:\s*\.\s*` + ident + `)?\s+(.*)$`)
	reDropTable   = regexp.MustCompile(`(?i)^drop\s+table\s+(?:if\s+exists\s+)?(.*)$`)
	reCreatePol   = regexp.MustCompile(`(?i)^create\s+policy\s+` + ident + `\s+on\s+` + ident + `(?:\s*\.\s*` + ident + `)?(.*)$`)
	reDropPol     = regexp.MustCompile(`(?i)^drop\s+policy\s+(?:if\s+exists\s+)?` + ident + `\s+on\s+` + ident + `(?:\s*\.\s*` + ident + `)?`)
	reCreateView  = regexp.MustCompile(`(?i)^create\s+(?:or\s+replace\s+)?(?:materialized\s+)?view\s+(?:if\s+not\s+exists\s+)?` + ident + `(?:\s*\.\s*` + ident + `)?(.*)$`)
	reCreateFunc  = regexp.MustCompile(`(?i)^create\s+(?:or\s+replace\s+)?function\s+` + ident + `(?:\s*\.\s*` + ident + `)?(.*)$`)
	reFor         = regexp.MustCompile(`(?i)\bfor\s+(all|select|insert|update|delete)\b`)
	reTo          = regexp.MustCompile(`(?i)\bto\s+(.+?)(?:\s+using\b|\s+with\s+check\b|$)`)
	reUsing       = regexp.MustCompile(`(?i)\busing\s*\((.*?)\)\s*(?:with\s+check\b|$)`)
	reCheck       = regexp.MustCompile(`(?i)\bwith\s+check\s*\((.*)\)\s*$`)
	reRestrictive = regexp.MustCompile(`(?i)\bas\s+restrictive\b`)
	reTemp        = regexp.MustCompile(`(?i)^create\s+(?:(?:global|local)\s+)?temp`)
	reInvoker     = regexp.MustCompile(`(?i)security_invoker\s*=\s*(?:true|on|1)`)
	reDefiner     = regexp.MustCompile(`(?i)\bsecurity\s+definer\b`)
)

// qualified resolves (a, b) capture pairs from ident groups into schema, name.
func qualified(m []string, i int) (schema, name string) {
	first := pick(m[i], m[i+1])
	second := pick(m[i+2], m[i+3])
	if second == "" {
		return "public", first
	}
	return first, second
}

func pick(quoted, bare string) string {
	if quoted != "" {
		return strings.ReplaceAll(quoted, `""`, `"`)
	}
	return strings.ToLower(bare)
}

type policy struct {
	name, cmd   string
	roles       []string
	using       string
	check       string
	restrictive bool
	file        string
	line        int
}

type table struct {
	schema, name string
	rls          bool
	disabledAt   *Statement
	policies     map[string]*policy
	file         string
	line         int
}

// Analysis is the final RLS state after all migrations.
type Analysis struct {
	Tables   []string
	Findings []finding.Finding
}

// exposedSchemas are served by the Data API by default.
var exposedSchemas = map[string]bool{"public": true, "graphql_public": true}

// AnalyzeDir reads *.sql under dir in lexical order (migration order).
func AnalyzeDir(dir string) (*Analysis, error) {
	var files []string
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.EqualFold(filepath.Ext(p), ".sql") {
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("%s: no .sql files found", dir)
	}
	sort.Strings(files)
	var stmts []Statement
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		stmts = append(stmts, SplitSQL(filepath.ToSlash(f), string(data))...)
	}
	return Analyze(stmts), nil
}

// Analyze replays statements and reports the resulting RLS posture.
func Analyze(stmts []Statement) *Analysis {
	tables := map[string]*table{}
	key := func(s, n string) string { return s + "." + n }
	var views, funcs []finding.Finding

	for i := range stmts {
		st := &stmts[i]
		s := st.SQL
		if m := reCreateTable.FindStringSubmatch(s); m != nil {
			if reTemp.MatchString(s) {
				continue
			}
			sc, n := qualified(m, 1)
			if _, exists := tables[key(sc, n)]; !exists {
				tables[key(sc, n)] = &table{schema: sc, name: n, policies: map[string]*policy{}, file: st.File, line: st.Line}
			}
			continue
		}
		if m := reAlterTable.FindStringSubmatch(s); m != nil {
			sc, n := qualified(m, 1)
			t := tables[key(sc, n)]
			rest := strings.ToLower(m[5])
			switch {
			case t == nil:
			case strings.Contains(rest, "disable row level security"):
				t.rls, t.disabledAt = false, st
			case strings.Contains(rest, "enable row level security"), strings.Contains(rest, "force row level security"):
				t.rls, t.disabledAt = true, nil
			case strings.HasPrefix(rest, "rename to "):
				newName := pick("", strings.Trim(strings.TrimPrefix(rest, "rename to "), `" `))
				delete(tables, key(sc, n))
				t.name = newName
				tables[key(sc, newName)] = t
			}
			continue
		}
		if m := reDropTable.FindStringSubmatch(s); m != nil {
			for _, part := range strings.Split(m[1], ",") {
				part = strings.TrimSpace(strings.Fields(part + " ")[0])
				sc, n := "public", strings.ToLower(strings.Trim(part, `"`))
				if i := strings.Index(part, "."); i >= 0 {
					sc, n = strings.ToLower(strings.Trim(part[:i], `"`)), strings.ToLower(strings.Trim(part[i+1:], `"`))
				}
				delete(tables, key(sc, n))
			}
			continue
		}
		if m := reCreatePol.FindStringSubmatch(s); m != nil {
			name := pick(m[1], m[2])
			sc, n := qualified(m, 3)
			t := tables[key(sc, n)]
			if t == nil {
				continue
			}
			rest := m[7]
			p := &policy{name: name, cmd: "all", roles: []string{"public"}, file: st.File, line: st.Line,
				restrictive: reRestrictive.MatchString(rest)}
			if f := reFor.FindStringSubmatch(rest); f != nil {
				p.cmd = strings.ToLower(f[1])
			}
			if to := reTo.FindStringSubmatch(rest); to != nil {
				p.roles = nil
				for _, r := range strings.Split(to[1], ",") {
					p.roles = append(p.roles, strings.ToLower(strings.Trim(strings.TrimSpace(r), `"`)))
				}
			}
			if u := reUsing.FindStringSubmatch(rest); u != nil {
				p.using = u[1]
			}
			if c := reCheck.FindStringSubmatch(rest); c != nil {
				p.check = c[1]
			}
			t.policies[name] = p
			continue
		}
		if m := reDropPol.FindStringSubmatch(s); m != nil {
			name := pick(m[1], m[2])
			sc, n := qualified(m, 3)
			if t := tables[key(sc, n)]; t != nil {
				delete(t.policies, name)
			}
			continue
		}
		if m := reCreateView.FindStringSubmatch(s); m != nil {
			sc, n := qualified(m, 1)
			if exposedSchemas[sc] && !reInvoker.MatchString(m[5]) {
				f := finding.New(RuleDefinerView, "supabase", "View bypasses RLS: "+sc+"."+n,
					"created without security_invoker, so it runs with the owner's privileges")
				f.Locations = []finding.Location{{Artifact: st.File, Line: st.Line}}
				f.Fingerprint = finding.Fingerprint(RuleDefinerView, sc+"."+n)
				views = append(views, f)
			}
			continue
		}
		if m := reCreateFunc.FindStringSubmatch(s); m != nil {
			sc, n := qualified(m, 1)
			if exposedSchemas[sc] && reDefiner.MatchString(m[5]) {
				f := finding.New(RuleDefinerFunction, "supabase", "SECURITY DEFINER function exposed via /rpc: "+sc+"."+n, "")
				f.Locations = []finding.Location{{Artifact: st.File, Line: st.Line}}
				f.Fingerprint = finding.Fingerprint(RuleDefinerFunction, sc+"."+n)
				funcs = append(funcs, f)
			}
		}
	}

	a := &Analysis{}
	keys := make([]string, 0, len(tables))
	for k := range tables {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		t := tables[k]
		if !exposedSchemas[t.schema] {
			continue
		}
		a.Tables = append(a.Tables, t.name)
		a.Findings = append(a.Findings, evaluate(t)...)
	}
	a.Findings = append(a.Findings, views...)
	a.Findings = append(a.Findings, funcs...)
	return a
}

func bump(f *finding.Finding, t string) {
	if Sensitive(t) && f.Severity < finding.Critical {
		f.SetSeverity(f.Severity + 1)
		f.Detail += "; the table name suggests personal or financial data"
	}
}

func evaluate(t *table) []finding.Finding {
	full := t.schema + "." + t.name
	var out []finding.Finding
	if !t.rls {
		id, line, file := RuleRLSDisabled, t.line, t.file
		detail := "Row Level Security is never enabled"
		if t.disabledAt != nil {
			id, line, file = RuleRLSDisabledExplicit, t.disabledAt.Line, t.disabledAt.File
			detail = "Row Level Security is disabled by a migration"
		}
		f := finding.New(id, "supabase", "RLS off: "+full, detail)
		bump(&f, t.name)
		f.Asset = "table:" + t.name
		f.Locations = []finding.Location{{Artifact: file, Line: line}}
		f.Fingerprint = finding.Fingerprint(id, full)
		return []finding.Finding{f}
	}
	names := make([]string, 0, len(t.policies))
	for n := range t.policies {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		p := t.policies[n]
		if p.restrictive {
			continue
		}
		public := hasRole(p.roles, "anon") || hasRole(p.roles, "public")
		signedIn := hasRole(p.roles, "authenticated")
		readCmd := p.cmd == "select" || p.cmd == "all"
		writeCmd := p.cmd != "select"
		expr := p.using
		if p.cmd == "insert" {
			expr = p.check
		}
		var id, detail string
		switch {
		case public && writeCmd && (alwaysTrue(expr) || alwaysTrue(p.check)):
			id, detail = RuleWorldWritable, fmt.Sprintf("policy %q allows %s to %s for anyone", p.name, strings.ToUpper(p.cmd), full)
		case public && readCmd && alwaysTrue(p.using):
			id, detail = RuleWorldReadable, fmt.Sprintf("policy %q makes every row of %s readable by anyone", p.name, full)
		case (signedIn || public) && onlyAuthCheck(expr):
			id, detail = RuleAnyUser, fmt.Sprintf("policy %q (%s) only checks that a user is signed in", p.name, strings.ToUpper(p.cmd))
		case signedIn && alwaysTrue(expr):
			id, detail = RuleAnyUser, fmt.Sprintf("policy %q gives every signed-in user %s on all rows", p.name, strings.ToUpper(p.cmd))
		default:
			continue
		}
		f := finding.New(id, "supabase", "Weak policy on "+full, detail)
		bump(&f, t.name)
		f.Asset = "table:" + t.name
		f.Locations = []finding.Location{{Artifact: p.file, Line: p.line}}
		f.Fingerprint = finding.Fingerprint(id, full+"/"+p.name)
		out = append(out, f)
	}
	return out
}

func hasRole(roles []string, r string) bool {
	for _, x := range roles {
		if x == r {
			return true
		}
	}
	return false
}

var trueExpr = regexp.MustCompile(`(?i)^\(*\s*(?:true|'t'|'true'|1\s*=\s*1|'1'\s*=\s*'1')\s*\)*$`)

func alwaysTrue(expr string) bool { return trueExpr.MatchString(strings.TrimSpace(expr)) }

var authOnly = regexp.MustCompile(`(?i)^\(*\s*(?:\(\s*select\s+)?auth\.(?:uid|jwt)\(\)\s*\)?\s*is\s+not\s+null\s*\)*$|^\(*\s*(?:\(\s*select\s+)?auth\.role\(\)\s*\)?\s*=\s*'authenticated'\s*\)*$`)

func onlyAuthCheck(expr string) bool { return authOnly.MatchString(strings.TrimSpace(expr)) }
