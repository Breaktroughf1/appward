package supabase

import (
	"strings"
	"testing"

	"github.com/BreaktroughF1/appward/internal/finding"
)

const migration = `
-- 0001: initial schema
create table public.profiles (id uuid primary key, email text);
create table todos (id bigint, user_id uuid, title text);
create table "Orders" (id bigint);
create table if not exists public.countries (code text);
create table private.audit_log (id bigint);

alter table profiles enable row level security;
alter table todos enable row level security;
alter table countries enable row level security;

create policy "Public profiles" on public.profiles for select using (true);
create policy "own todos" on todos for all to authenticated using ((select auth.uid()) = user_id);
create policy "anyone can add" on todos for insert to anon with check (true);
create policy "logged in" on countries for select to authenticated using (auth.uid() is not null);

/* a function with ; inside its body */
create or replace function public.admin_stats() returns int
language plpgsql security definer as $$
begin
  perform 1; return 1;
end; $$;

create view public.profile_emails as select email from profiles;
create view public.safe_view with (security_invoker = true) as select 1;
`

const later = `
alter table public.todos disable row level security;
drop policy if exists "Public profiles" on public.profiles;
`

func rules(fs []finding.Finding) map[string][]string {
	out := map[string][]string{}
	for _, f := range fs {
		out[f.RuleID] = append(out[f.RuleID], f.Title+" | "+f.Level)
	}
	return out
}

func TestAnalyze(t *testing.T) {
	stmts := SplitSQL("0001.sql", migration)
	a := Analyze(stmts)
	got := rules(a.Findings)
	expect := map[string]string{
		RuleRLSDisabled:     `RLS off: public.Orders | critical`,         // never enabled, sensitive name
		RuleWorldReadable:   `Weak policy on public.profiles | critical`, // true for public, sensitive
		RuleWorldWritable:   `Weak policy on public.todos | critical`,
		RuleAnyUser:         `Weak policy on public.countries | medium`,
		RuleDefinerView:     `View bypasses RLS: public.profile_emails | medium`,
		RuleDefinerFunction: `SECURITY DEFINER function exposed via /rpc: public.admin_stats | low`,
	}
	for id, want := range expect {
		if len(got[id]) != 1 || got[id][0] != want {
			t.Errorf("%s: got %v, want [%s]", id, got[id], want)
		}
	}
	if len(a.Findings) != len(expect) {
		t.Errorf("unexpected extra findings: %v", got)
	}
	if strings.Join(a.Tables, ",") != "Orders,countries,profiles,todos" {
		t.Errorf("tables: %v (private schema must be excluded)", a.Tables)
	}
	for _, f := range a.Findings {
		if f.RuleID == RuleWorldWritable && f.Locations[0].Line != 15 {
			t.Errorf("line tracking: got %d", f.Locations[0].Line)
		}
	}

	// A later migration disables RLS and drops the bad policy.
	a = Analyze(append(stmts, SplitSQL("0002.sql", later)...))
	got = rules(a.Findings)
	if len(got[RuleRLSDisabledExplicit]) != 1 || len(got[RuleWorldReadable]) != 0 || len(got[RuleWorldWritable]) != 0 {
		t.Errorf("replay: %v", got)
	}
}

func TestSplitSQL(t *testing.T) {
	s := SplitSQL("x.sql", "select ';' ; create function f() as $body$ a; b; $body$; select \"a;b\"; -- c; d\nselect 1")
	if len(s) != 4 {
		for _, x := range s {
			t.Log(x.SQL)
		}
		t.Fatalf("want 4 statements, got %d", len(s))
	}
	if s[3].Line != 2 {
		t.Errorf("line: %d", s[3].Line)
	}
}
