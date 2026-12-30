# dns-tech-stack

Find out which CRM and tools a company actually uses, before you mention one in an email. Works as a Claude Code skill or as plain Python scripts. Free, no API keys.

It checks three public places:

1. **Their website**: which tool the demo or contact form goes to (HubSpot, Salesforce, Pardot, Salesmate, Pipedrive, Zoho, Freshsales, Marketo and more)
2. **Their DNS**: inbox provider, and the email, support and marketing tools set up on the domain
3. **TLS certificate logs**: their subdomains, and the tool behind each one

Every result comes with the page or record that proves it.

## Install as a Claude Code skill

```bash
git clone https://github.com/asrith926/dns-tech-stack ~/.claude/skills/dns-tech-stack
```

Then ask: "What CRM does example.com use?"

## Or run it directly

Needs Python 3.9+, `dig` and `curl` (macOS has all but sometimes Python; on Ubuntu, `apt install dnsutils curl`).

```bash
python3 scripts/techstack.py example.com
python3 scripts/domains.py certs example.com
python3 scripts/techstack.py --csv list.csv --col domain --site --out list-stack.csv
```

## What it can't tell you

- Finding nothing doesn't mean they don't use a CRM. Custom forms and JavaScript-built forms don't show up, and some sites block scripts.
- HubSpot tracking on a site doesn't prove HubSpot is the sales CRM.
- DNS records can outlive the tool.

MIT licensed.
