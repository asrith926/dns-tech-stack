---
name: dns-tech-stack
description: Find out what tools a company uses from public evidence - the CRM behind its demo form (HubSpot, Salesforce, Salesmate, Pipedrive, Zoho...), its DNS records (inbox provider, email, support and marketing tools), and the subdomains in TLS certificate logs. Use when asked "what CRM does X use", "what's their tech stack", "fingerprint this site", "are they on Google or Microsoft", "find their subdomains", or to add tech-stack columns to a CSV of domains.
---

# DNS tech stack

No API keys, no cost. Needs Python 3.9+, `dig` and `curl`. Run the scripts from this skill's folder.

```bash
python3 scripts/techstack.py example.com                 # DNS + website, one or more domains
python3 scripts/techstack.py example.com --no-site       # DNS only
python3 scripts/domains.py certs example.com             # every subdomain in certificate logs, and the tool behind each
python3 scripts/domains.py sweep example.com             # lookalike domains used for cold email
python3 scripts/techstack.py --csv list.csv --col domain --site --out list-stack.csv
```

For "what CRM do they use", run `techstack.py` and `domains.py certs`, then answer with the evidence.

## How strong is each clue

| Evidence | Means | Strength |
|---|---|---|
| Website `FORM` | A form is loaded from or submits to this tool | Strong, current |
| Live subdomain CNAME | A subdomain points at the tool (`em.` to a CRM's mail host) | Strong that it was set up |
| Website `SCRIPT` | Tracking or chat is installed | Medium: HubSpot may be marketing only |
| SPF, DKIM | The tool may send email as them | Medium: old records are rarely removed |
| TXT verification | They once verified the domain with it | Weak: can be years old |
| Hostname only (`metabase.`) | The name suggests the tool | A clue, not proof |

## Rules for the answer

- Give every tool with the record or page that proves it.
- Two CRMs found: name both. Never pick one.
- Nothing found means "not visible from outside", never "they don't use one". Many forms are custom or added by JavaScript; open the demo page in a browser and check Inspect > Network.
- A job post saying "Salesforce, HubSpot or similar" describes the hire, not the company's stack.
- A lookalike domain marked "owner unproven" may belong to someone else. Open it before attributing it.
- Re-check anything before quoting it in an email.

## Certificate search notes

- Takes about 45 seconds; crt.sh is slow. If it is down, open `https://crt.sh/?q=<domain>&output=json` in a browser, save the JSON, and pass `--crtsh file.json`.
- A wildcard certificate hides hostnames, so the list is a minimum, not a full census.
- `crtsh-worker/` is an optional Cloudflare Worker for networks that crt.sh blocks. Deploy your own and set `CRTSH_PROXY_URL`.
