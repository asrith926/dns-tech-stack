#!/usr/bin/env python3
"""Find the CRM and sales tools on a company's own website. No API keys, no cost.

  webcheck.py example.com            homepage + demo / contact / pricing pages
  webcheck.py example.com --json

Reads only what the page loads or submits to (scripts, forms, iframes, inline embed
code, the Google Tag Manager container). Links and body text are ignored, so a blog
post or an integrations page that merely mentions Salesforce does not count.

FORM   a form on the page submits to, or is loaded from, this tool
SCRIPT the tool's tracking or chat script is installed; it may not be the sales CRM
"""
import argparse, json, re, subprocess, sys
from concurrent.futures import ThreadPoolExecutor
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36"
# (regex, tool, kind). FORM patterns are hosts or paths used only by that tool's forms.
# No unbounded prefix (like [a-z0-9-]+) before a host: it is quadratic on minified code.
SIGS = [(re.compile(p, re.I), t, k) for p, t, k in [
    (r"js(-[a-z0-9]+)?\.hsforms\.net|forms(-[a-z0-9]+)?\.hsforms\.com|hbspt\.forms\.create|share\.hsforms\.com", "HubSpot", "FORM"),
    (r"meetings(-[a-z0-9]+)?\.hubspot\.com|MeetingsEmbedCode", "HubSpot", "FORM"),
    (r"js(-[a-z0-9]+)?\.(hs-scripts|hs-analytics|hs-banner|usemessages|hscollectedforms)\.(com|net)", "HubSpot", "SCRIPT"),
    (r"servlet/servlet\.WebTo(Lead|Case)", "Salesforce", "FORM"),
    (r"\.my\.(salesforce|site)\.com|service\.force\.com|salesforceliveagent\.com", "Salesforce", "SCRIPT"),
    (r"go\.pardot\.com/l/", "Pardot (Salesforce)", "FORM"),
    (r"pi\.pardot\.com|cdn\.pardot\.com|piAId\s*=", "Pardot (Salesforce)", "SCRIPT"),
    (r"(?<!www)\.salesmate\.io|__salesmate_webform|SmFormSettings", "Salesmate", "FORM"),
    (r"webforms\.pipedrive\.com|pipedriveWebForms", "Pipedrive", "FORM"),
    (r"leadbooster-chat\.pipedrive\.com", "Pipedrive", "SCRIPT"),
    (r"crm\.zoho(public)?\.[a-z.]+/crm/WebTo(Lead|Contact)Form|crm\.zoho(public)?\.[a-z.]+/crm/WebFormServeServlet", "Zoho CRM", "FORM"),
    (r"forms\.zoho(public)?\.[a-z.]+", "Zoho Forms", "FORM"),
    (r"salesiq\.zoho(public)?\.[a-z.]+", "Zoho SalesIQ", "SCRIPT"),
    (r"\.(freshsales\.io|myfreshworks\.com/crm)", "Freshsales", "FORM"),
    (r"mxradon\.com|web\.mxapps\.io", "LeadSquared", "SCRIPT"),
    (r"MktoForms2|/js/forms2/js/forms2", "Marketo", "FORM"),
    (r"munchkin\.marketo\.net", "Marketo", "SCRIPT"),
    (r"\.activehosted\.com/(proc|f/embed)", "ActiveCampaign", "FORM"),
    (r"trackcmp\.net|diffuser-cdn\.app-us1\.com", "ActiveCampaign", "SCRIPT"),
    (r"chilipiper\.com", "Chili Piper", "FORM"),
    (r"(js|widget)\.intercom(cdn)?\.(io|com)", "Intercom", "SCRIPT"),
    (r"assets\.calendly\.com|calendly\.com/[a-z0-9_-]+", "Calendly", "FORM"),
    (r"js\.driftt?\.com", "Drift", "SCRIPT"),
]]
CRMS = {"HubSpot", "Salesforce", "Pardot (Salesforce)", "Salesmate", "Pipedrive", "Zoho CRM", "Freshsales", "LeadSquared"}
PAGE_WORDS = re.compile(r"demo|contact|talk-?to|get-?started|sales|quote|pricing|book", re.I)
GUESSES = ["/demo", "/book-a-demo", "/request-a-demo", "/contact", "/contact-us"]


class Page(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.loads, self.links, self._script = [], [], False

    def handle_starttag(self, tag, attrs):
        a = {k: v or "" for k, v in attrs}
        self._script = tag == "script" and "json" not in a.get("type", "")
        if tag == "a":
            self.links.append(a.get("href", ""))
        elif tag in ("script", "iframe", "form", "link", "img", "input"):
            self.loads += [v for k, v in a.items() if k in ("src", "action", "href", "data-src", "srcdoc", "data-url")]

    def handle_endtag(self, tag):
        if tag == "script":
            self._script = False

    def handle_data(self, data):
        if self._script:
            self.loads.append(data)


def get(url):
    """-> (final_url, status, body). curl is used so no Python certificate setup is needed."""
    try:
        p = subprocess.run(["curl", "-sL", "-m", "20", "--max-redirs", "5", "--max-filesize", "8000000", "--compressed",
                            "--proto", "=http,https", "--proto-redir", "=http,https", "-A", UA,
                            "-w", "\n%{http_code} %{url_effective}", "--url", url], capture_output=True, timeout=30)
    except subprocess.TimeoutExpired:
        return url, 0, ""
    body, _, tail = p.stdout.decode("utf-8", "replace").rpartition("\n")
    code, _, final = tail.partition(" ")
    final = re.sub(r"^(https://[^/]+):443(?=/|$)", r"\1", final)
    return final or url, int(code) if code.isdigit() else 0, body


def signals(text, where):
    out = []
    for rx, tool, kind in SIGS:
        m = rx.search(text)
        if m:
            s, e = m.span()
            while s > 0 and e - s < 120 and re.match(r"[\w.:/?=&%-]", text[s - 1]):
                s -= 1
            while e < len(text) and e - s < 120 and re.match(r"[\w.:/?=&%-]", text[e]):
                e += 1
            out.append({"tool": tool, "kind": kind, "evidence": text[s:e], "page": where})
    return out


def check(domain):
    r = {"domain": domain, "pages": [], "failed": [], "findings": [], "notes": []}
    final, code, body = get("https://" + domain)
    if not body or code >= 400 or code == 0:
        final, code, body = get("https://www." + domain)
    if not body or code >= 400 or code == 0:
        r["failed"].append(f"{final} (HTTP {code})")
        r["notes"].append("homepage could not be read (blocked or down): this is not evidence of no CRM")
        return r
    host = re.sub(r"^www\.", "", urlparse(final).hostname or domain)
    if host != domain and not host.endswith("." + domain):
        r["notes"].append(f"{domain} redirects to {host}: confirm it is the same company")

    def parse(b):
        p = Page()
        p.feed(b)
        return p
    home = parse(body)
    urls = []
    for h in home.links:
        try:
            u = urljoin(final, h.strip()).split("#")[0]
            p = urlparse(u)
        except ValueError:
            continue
        uh = re.sub(r"^www\.", "", p.hostname or "")
        if p.scheme in ("http", "https") and (uh == host or uh.endswith("." + host)) and PAGE_WORDS.search(p.path) \
                and p.path.count("/") <= 3 and u not in urls:
            urls.append(u)
    # demo and contact pages first: that is where the lead form is
    urls.sort(key=lambda u: (not re.search(r"demo", u, re.I), not re.search(r"contact|talk|book", u, re.I), len(u)))
    guessed = [] if any(re.search(r"demo|contact", u, re.I) for u in urls) else [urljoin(final, g) for g in GUESSES]
    urls = urls[:6]
    pages = [(final, home)]
    with ThreadPoolExecutor(4) as ex:
        for asked, (u, c, b) in zip(urls + guessed, ex.map(get, urls + guessed)):
            if b and 0 < c < 400:
                if u not in [x[0] for x in pages]:
                    pages.append((u, parse(b)))
            elif asked in urls:
                r["failed"].append(f"{asked} (HTTP {c})")
    found, gtm = [], []
    for u, p in pages:
        r["pages"].append(u)
        text = "\n".join(p.loads)
        found += signals(text, u)
        gtm += re.findall(r"\bGTM-[A-Z0-9]{4,10}\b", text)
    for g in list(dict.fromkeys(gtm))[:3]:
        _, c, b = get(f"https://www.googletagmanager.com/gtm.js?id={g}")
        if c == 200:
            # a tag here is configured, but may be paused or limited to some pages
            found += [{**s, "kind": "SCRIPT"} for s in signals(b.replace("\\/", "/"), f"Google Tag Manager {g}")]
    for x in found:
        if not any((y["tool"], y["kind"]) == (x["tool"], x["kind"]) for y in r["findings"]):
            r["findings"].append(x)
    r["findings"].sort(key=lambda x: (x["kind"] != "FORM", x["tool"] not in CRMS))
    crms = list(dict.fromkeys(x["tool"] for x in r["findings"] if x["tool"] in CRMS))
    if len(crms) > 1:
        r["notes"].append(f"more than one CRM-type tool ({', '.join(crms)}): do not name just one as their CRM")
    if not any(x["kind"] == "FORM" for x in r["findings"]):
        r["notes"].append("no known form embed in the page source; the form may be custom or added by JavaScript. "
                          "Open the demo page, Inspect > Network, and look at what loads")
    return r


def report(r):
    L = [f"\nWEBSITE  ({len(r['pages'])} pages read)"]
    for x in r["findings"]:
        L.append(f"  {x['kind']:<7} {x['tool']:<22} {x['evidence']}\n{'':<33}on {x['page']}")
    L += [f"  NOTE  {n}" for n in r["notes"]]
    L += [f"  could not read {u}" for u in r["failed"]]
    return "\n".join(L)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("domains", nargs="+")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    from techstack import norm
    with ThreadPoolExecutor(6) as ex:
        res = list(ex.map(check, [norm(d) for d in a.domains]))
    print(json.dumps(res, indent=1) if a.json else "\n".join(f"\n=== {r['domain']} ===" + report(r) for r in res))


if __name__ == "__main__":
    sys.exit(main())
