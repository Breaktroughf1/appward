# Responsible use

Appward's static scan only reads files you give it, plus pages and scripts that any browser downloads from a public URL. It needs no permission.

Live probes (`--probe`) send requests to the backends an app uses. They are designed for **owners testing their own apps**.

## You may probe

- Apps and backends you own.
- Apps and backends you are authorised in writing to test, for example under a pentest contract or a bug bounty programme whose scope covers those backends.

## You may not probe

- Someone else's app, even one installed from a public store, without permission. In many jurisdictions using credentials extracted from someone else's app to access their backend counts as unauthorised access, even when the request is read-only. This includes India's IT Act sections 43 and 66, the US CFAA and the UK Computer Misuse Act.

## Research on third-party apps

If you study apps you don't own, for example a "state of AI-built apps" report:

1. Use the static scan only (no `--probe`).
2. Report findings to the app owner, and where relevant to CERT-In, the provider's security contact or the platform, before publishing anything.
3. Publish only aggregate, anonymised statistics. Never publish keys, project refs or URLs.

## What a probe does

| Backend | Request | Recorded |
|---|---|---|
| Supabase tables | `HEAD …/rest/v1/<table>?select=*` with `Prefer: count=exact`, `Range: 0-0` | row count |
| Supabase schema | `GET …/rest/v1/` | number of exposed tables |
| Firebase RTDB | `GET <db>/.json?shallow=true` | number of top-level keys |
| Firebase Storage | `GET …/v0/b/<bucket>/o?maxResults=1` | whether objects exist |
| Google API keys | `GET generativelanguage.googleapis.com/v1beta/models?pageSize=1` | accepted or not |
| OpenAI, Anthropic, Groq, OpenRouter, Hugging Face, GitHub | model list, key info or rate-limit endpoints | accepted or not |
| AWS key pair | `GET sts.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15`, SigV4-signed with the found pair | account ID and ARN type only (never the key or the full ARN) |

How probes behave:

- Response bodies are read up to 256 KiB, counted and discarded; no data is stored or printed.
- Requests are sequential with a 150 ms delay, capped by `--probe-budget` (default 400).
- Only `GET` and `HEAD` are ever sent, and the test suite enforces this.
- The User-Agent identifies Appward as an owner-attested, read-only probe.
