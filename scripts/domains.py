#!/usr/bin/env python3
"""Find a company's hidden hostnames and secondary (cold-email) domains. Free, public data.

  domains.py certs example.com [--crtsh export.json] [--json]
      Certificate-transparency logs: every hostname that ever got a TLS cert.
      Then resolves each one and names the tool behind it. Pulls Cert Spotter and
      crt.sh; if crt.sh is down, save its JSON from a browser and pass --crtsh.

  domains.py sweep example.com [--full] [--tlds com,ai,io] [--json] [--out file.json]
      Guess lookalike domains (getacme.com, acmehq.ai, tryacme.io ...), keep the
      registered ones, then check each for mail setup, DMARC, sending tool and any
      link back to the main domain.
      Default: ~330 GTM words x prefix/suffix/hyphen x common TLDs (about a minute).
      --full: adds every 2-6 letter dictionary word on .com and the brand's own TLD
      (tens of thousands of lookups, about 10 minutes).
"""
import argparse, json, os, re, subprocess, sys, time, urllib.request, urllib.error
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from techstack import dig, match, norm, CNAME, A_HOSTS, MX_INBOX, MX_GATEWAY, DMARC_RUA  # noqa: E402

GTM_WORDS = """get try use go join meet hello hi hey with by from at on in my our your the team app apps hq
io ai labs lab tech cloud online web site digital global india us usa uk eu inc co corp group pro plus
now today here one first top best new next more live open easy fast quick smart simple true real
mail email emails inbox send sender reach reachout outreach connect contact talk chat call calls
demo book meeting sales grow growth scale revenue pipeline leads lead deals deal gtm marketing
partner partners success support help care service services solutions solution platform software
tools tool suite system systems works work workspace home base hub center central point spot zone
world network net link links page pages info news updates insights learn academy
data secure trust safe audit comply compliance verify check cloudapp api dev build run ship launch
start boost power drive flow sync stack core edge prime peak rise shift spark wave pulse signal
voice agent agents bot bots assist assistant copilot auto automate automation
business company enterprise startup teams people talent hr finance pay ops operations
see view explore discover find search look think know ask tell say show
we us me you i a an x z e n the-
onboard welcome access portal login account accounts client clients customer customers
head lets letstalk talkto meetwith tryout getstarted withus forteams foryou
official the real go2 goto hire experience love like want need choose pick
at- and plus- 1 2 3 4 5 24 247 360 365""".split()
TLDS = "com co io ai in net org app dev tech xyz info biz online site co.in us me so cc email team work".split()
# Optional: a proxy for when crt.sh refuses direct requests (crtsh-worker/ is one you can deploy).
# Set CRTSH_PROXY_URL, or put the URL in scripts/proxy-url.txt.
_proxy_file = Path(__file__).parent / "proxy-url.txt"
CRTSH_PROXY = os.environ.get("CRTSH_PROXY_URL") or (_proxy_file.read_text().strip() if _proxy_file.exists() else "")
NAME_HINTS = {  # a hostname label that is itself a product name; weaker than a DNS target
    "hubspot": "HubSpot", "salesforce": "Salesforce", "sfdc": "Salesforce", "pardot": "Pardot", "salesmate": "Salesmate",
    "pipedrive": "Pipedrive", "zoho": "Zoho", "freshsales": "Freshsales", "leadsquared": "LeadSquared", "marketo": "Marketo",
    "metabase": "Metabase", "grafana": "Grafana", "langfuse": "Langfuse", "airflow": "Airflow", "n8n": "n8n",
    "jenkins": "Jenkins", "argocd": "Argo CD", "superset": "Superset", "posthog": "PostHog", "sentry": "Sentry",
    "retool": "Retool", "temporal": "Temporal", "kibana": "Kibana", "gitlab": "GitLab", "keycloak": "Keycloak",
}
SEND_HOSTS = {  # subdomain -> ((cname substring, tool), ...)
    "trail": (("lemlist", "lemlist"),), "inst": (("itrackly", "Instantly"),),
    "track": (("smartlead", "Smartlead"), ("itrackly", "Instantly"), ("lemlist", "lemlist"), ("apollo", "Apollo.io"),
              ("reply.io", "Reply.io"), ("woodpecker", "Woodpecker"), ("mailshake", "Mailshake")),
    "link": (("smartlead", "Smartlead"), ("apollo", "Apollo.io"), ("outreach", "Outreach")),
    "go": (("salesloft", "Salesloft"), ("outreach", "Outreach"), ("hubspot", "HubSpot")),
    "click": (("smartlead", "Smartlead"), ("apollo", "Apollo.io")),
    "emailtracking": (("smartlead", "Smartlead"),), "open": (("smartlead", "Smartlead"),),
}


def fetch(url, timeout=60):
    req = urllib.request.Request(url, headers={"User-Agent": "dns-tech-stack/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode())


def classify(host):
    recs = dig(host, "A")
    if not recs:
        return {"host": host, "resolves": False, "tool": "", "target": ""}
    cn = [v for t, v in recs if t == "CNAME"]
    ips = [v for t, v in recs if t == "A"]
    tool = ""
    for c in cn:
        m = match(CNAME, c)
        if m:
            tool = m[1]
            break
    if not tool:
        for ip in ips:
            m = match(A_HOSTS, ip)
            if m and ip.startswith(m[0]):
                tool = m[1]
                break
    return {"host": host, "resolves": True, "tool": tool, "target": (cn[-1] if cn else ", ".join(ips[:2]))}


# ------------------------------------------------------------------ certs
def certs(domain, crtsh=None):
    names, sources, errors = {}, [], []  # host -> earliest not_before

    def see(n, when):
        n = n.strip().lower().lstrip("*.")
        if n and " " not in n and "@" not in n:
            names[n] = min(names.get(n, when or "9999"), when or "9999")

    def spotter():  # rate-limited and paged, so it gets 45 seconds alongside crt.sh
        after, pages, end, partial = "", 0, time.time() + 45, ""
        try:
            while pages < 25:
                if time.time() > end:
                    partial = ", partial"
                    break
                batch = fetch(f"https://api.certspotter.com/v1/issuances?domain={domain}"
                              f"&include_subdomains=true&expand=dns_names" + (f"&after={after}" if after else ""), 20)
                if not batch:
                    break
                for c in batch:
                    for n in c.get("dns_names", []):
                        see(n, (c.get("not_before") or "")[:10])
                after, pages = batch[-1]["id"], pages + 1
        except urllib.error.HTTPError as e:
            errors.append(f"Cert Spotter stopped at page {pages + 1}: HTTP {e.code} (rate limit: results may be partial)")
            partial = ", partial"
        except Exception as e:  # network
            errors.append(f"Cert Spotter failed: {e}")
            partial = ", partial"
        if pages:
            sources.append(f"Cert Spotter ({pages} pages{partial})")

    bg = ThreadPoolExecutor(1)
    spot = bg.submit(spotter)

    def crt_rows(rows):
        for r in rows:
            for n in (r.get("name_value", "") + "\n" + r.get("common_name", "")).split("\n"):
                see(n, (r.get("not_before") or "")[:10])

    if not crtsh:
        routes = [("crt.sh", f"https://crt.sh/?q={domain}&output=json")]
        routes.append(("crt.sh, second try", routes[0][1]))
        if CRTSH_PROXY:
            routes.insert(1, ("crt.sh via proxy", f"{CRTSH_PROXY}/?q={domain}"))
        for label, url in routes:
            try:
                if "second" in label:
                    time.sleep(12)
                rows = fetch(url)
                crt_rows(rows)
                sources.append(f"{label} ({len(rows)} cert rows)")
                break
            except Exception as e:
                errors.append(f"{label} failed: {e} (retry, or fetch in a browser and pass --crtsh)")
    if crtsh:
        raw = Path(crtsh).read_text().strip()
        try:
            try:
                rows = json.loads(raw)
                if isinstance(rows, str):  # Playwright saves the page text as a JSON string
                    rows = json.loads(rows)
            except ValueError:
                rows = json.loads(raw[raw.index("["):raw.rindex("]") + 1])
            crt_rows(rows)
            sources.append(f"crt.sh export ({len(rows)} certs)")
        except ValueError:
            errors.append(f"could not parse {crtsh} as crt.sh JSON (a 502 page was probably saved)")
    spot.result()
    own = sorted(n for n in names if n == domain or n.endswith("." + domain))
    other = sorted(n for n in names if n not in own)
    with ThreadPoolExecutor(24) as ex:
        hosts = list(ex.map(classify, own))
    # wildcard DNS makes every name "resolve"; a host that only matches the wildcard may be retired
    pfx = lambda ip: ".".join(ip.split(".")[:2])
    wc = {pfx(v) for lbl in ("zz-probe-x7q9k2", "qq-none-4h8d1") for t, v in dig(f"{lbl}.{domain}", "A") if t == "A"}
    for h in hosts:
        h["first_cert"] = names[h["host"]]
        ips = [x for x in h["target"].split(", ") if re.fullmatch(r"[\d.]+", x)]
        h["wildcard_only"] = bool(wc and ips and h["host"] not in (domain, "www." + domain)
                                  and {pfx(i) for i in ips} <= wc)
    for h in hosts:
        labels = re.split(r"[.-]", h["host"][:-len(domain)])
        h["name_hint"] = next((NAME_HINTS[x] for x in labels if x in NAME_HINTS), "")
    other_roots = sorted({".".join(n.split(".")[-2:]) for n in other})
    return {"domain": domain, "sources": sources, "errors": errors, "hosts": hosts,
            "names_on_shared_certs": other, "other_domains_on_shared_certs": other_roots}


def certs_report(r):
    L = [f"\n=== certificate logs: {r['domain']} ===", "sources: " + (", ".join(r["sources"]) or "none")]
    L += [f"  ! {e}" for e in r["errors"]]
    if not r["sources"]:
        L.append("\nLOOKUP FAILED: no certificate log answered, so this says nothing about their subdomains. Try again in a few minutes.")
        return "\n".join(L)
    live = [h for h in r["hosts"] if h["resolves"] and not h["wildcard_only"]]
    wild = [h for h in r["hosts"] if h["resolves"] and h["wildcard_only"]]
    dead = [h for h in r["hosts"] if not h["resolves"]]
    L.append(f"\n{len(r['hosts'])} hostnames ever certified: {len(live)} with their own DNS record, "
             f"{len(wild)} answered only by the wildcard, {len(dead)} gone")
    tools = {}
    for h in live:
        if h["tool"]:
            tools.setdefault(h["tool"], []).append(h["host"])
    if tools:
        L.append("\nTOOLS BEHIND THESE HOSTNAMES (live DNS)")
        L += [f"  {t:<26} {', '.join(v[:4])}" + (f" +{len(v) - 4} more" if len(v) > 4 else "") for t, v in sorted(tools.items())]
    hints = [h for h in r["hosts"] if h["name_hint"]]
    if hints:
        L.append("\nTOOLS SUGGESTED BY THE HOSTNAME (a clue, not proof)")
        L += [f"  {h['name_hint']:<26} {h['host']}  first cert {h['first_cert']}{'' if h['resolves'] else '  (gone)'}" for h in hints]
    L.append("\nOWN DNS RECORD (host, first cert, tool, target)")
    for h in sorted(live, key=lambda h: h["first_cert"]):
        L.append(f"  {h['host']:<38} {h['first_cert']}  {h['tool'] or '-':<22} {h['target']}")
    if wild:
        L.append(f"\nWILDCARD ONLY (front-end on {wild[0]['tool'] or 'the wildcard host'}, or retired; cannot tell from DNS)")
        for h in sorted(wild, key=lambda h: h["first_cert"]):
            L.append(f"  {h['host']:<38} {h['first_cert']}")
    if dead:
        L.append("\nNO LONGER RESOLVES (past projects, renamed products)")
        for h in sorted(dead, key=lambda h: h["first_cert"]):
            L.append(f"  {h['host']:<38} {h['first_cert']}")
    if r["other_domains_on_shared_certs"]:
        L.append("\nOTHER DOMAINS ON THE SAME CERTIFICATES (same owner or same host; check each)")
        L += [f"  {d}" for d in r["other_domains_on_shared_certs"]]
    return "\n".join(L)


# ------------------------------------------------------------------ sweep
def candidates(domain, full, tlds):
    brand, tld = domain.split(".", 1)
    stems = {brand, brand + tld.replace(".", "")} if len(tld) <= 3 else {brand}
    words = list(dict.fromkeys(w.strip("-") for w in GTM_WORDS if w.strip("-")))
    out = set()
    for s in stems:
        labels = {s}
        for w in words:
            labels |= {w + s, s + w, f"{w}-{s}", f"{s}-{w}"}
        for t in tlds:
            out |= {f"{l}.{t}" for l in labels}
    if full:
        try:
            dict_words = {w.strip().lower() for w in open("/usr/share/dict/words")
                          if 2 <= len(w.strip()) <= 6 and w.strip().isalpha()}
        except OSError:
            dict_words = set()
        for w in dict_words:
            for t in dict.fromkeys(["com", tld]):
                out |= {f"{w}{brand}.{t}", f"{brand}{w}.{t}"}
    out.discard(domain)
    return sorted(out)


def registered(names):
    """Batch NS lookups through dig -f; a delegated (registered) name answers with NS records."""
    chunks = [names[i:i + 400] for i in range(0, len(names), 400)]

    def run(args):
        i, chunk = args
        res = ["8.8.8.8", "1.1.1.1"][i % 2]
        try:
            p = subprocess.run(["dig", f"@{res}", "+noall", "+answer", "+time=2", "+tries=2", "-t", "NS", "-f", "/dev/stdin"],
                               input="\n".join(chunk) + "\n", capture_output=True, text=True, timeout=600)
        except subprocess.TimeoutExpired:
            return set(), len(chunk)
        hits = {l.split()[0].rstrip(".").lower() for l in p.stdout.splitlines()
                if l and not l.startswith(";") and len(l.split()) >= 5 and l.split()[3] == "NS"}
        return hits, 0
    found, lost = set(), 0
    with ThreadPoolExecutor(24) as ex:
        for hits, l in ex.map(run, enumerate(chunks)):
            found |= hits
            lost += l
    return sorted(found & set(names)), lost


def redirect(d):
    try:
        p = subprocess.run(["curl", "-s", "-o", "/dev/null", "-m", "8", "-L", "--max-redirs", "5",
                            "-w", "%{url_effective} %{http_code}", f"http://{d}"],
                           capture_output=True, text=True, timeout=12)
        return p.stdout.strip()
    except subprocess.TimeoutExpired:
        return ""


def inspect(d, main, main_ns):
    brand = main.split(".")[0]
    mx = [v.split()[-1].lower() for t, v in dig(d, "MX") if t == "MX"]
    txt = [v for t, v in dig(d, "TXT") if t == "TXT"]
    dm = [v for t, v in dig("_dmarc." + d, "TXT") if t == "TXT" and "dmarc" in v.lower()]
    ns = sorted(v.lower() for t, v in dig(d, "NS") if t == "NS")
    inbox = ""
    for h in mx:
        m = match(MX_GATEWAY, h) or match(MX_INBOX, h)
        inbox = m[1] if m else (inbox or h)
    tools = []
    for sub, sigs in SEND_HOSTS.items():
        for t, v in dig(f"{sub}.{d}", "CNAME"):
            for needle, tool in sigs:
                if t == "CNAME" and needle in v.lower() and tool not in tools:
                    tools.append(tool)
    pol, rua, issues, links = "", [], [], []
    for rec in dm:
        mm = re.search(r"\bp\s*=\s*(\w+)", rec, re.I)
        pol = mm.group(1).lower() if mm else pol
        rua += re.findall(r"mailto:([^,;\s!]+)", rec)
        if re.search(r"ru[af]\s*=\s*mailto:\s*(;|$)", rec, re.I):
            issues.append("empty rua/ruf mailto:")
    rua = list(dict.fromkeys(rua))
    if len(dm) > 1:
        issues.append(f"{len(dm)} DMARC records")
    if mx and not dm:
        issues.append("no DMARC")
    if pol == "none":
        issues.append("p=none")
    if mx and not any(t.lower().startswith("v=spf1") for t in txt):
        issues.append("no SPF")
    for addr in rua:
        rd = addr.split("@")[-1].lower()
        if rd == d or rd.endswith("." + d):
            continue
        if rd == main or rd.endswith("." + main) or brand in rd.split(".")[0]:
            links.append(f"DMARC reports go to {addr}")
        if not match(DMARC_RUA, rd):
            auth = any("dmarc" in v.lower() for t, v in dig(f"{d}._report._dmarc.{rd}", "TXT") if t == "TXT")
            if not auth:
                issues.append(f"rua {addr} not authorised by {rd} (reports are dropped)")
    red = redirect(d)
    if red and re.search(r"//([^/]*\.)?" + re.escape(main) + r"(/|$| )", red):
        links.append(f"website redirects to {red.split()[0]}")
    for t in txt:
        if main in t.lower():
            links.append(f"TXT mentions {main}")
    if ns and main_ns and ns == main_ns and not any("domaincontrol" in n or "registrar-servers" in n for n in ns):
        links.append("same nameserver pair as the main domain (weak on its own)")
    return {"domain": d, "inbox": inbox, "mx": mx, "sending_tools": tools, "dmarc_policy": pol,
            "rua": rua, "issues": issues, "links": links, "web": red,
            "verdict": ("linked" if any("weak" not in l for l in links) else
                        "cold-email setup, owner unproven" if (mx and tools) else
                        "has mail, owner unproven" if mx else "registered, no mail")}


def sweep(domain, full, tlds):
    names = candidates(domain, full, tlds)
    print(f"checking {len(names)} candidate names ...", file=sys.stderr)
    hits, lost = registered(names)
    main_ns = sorted(v.lower() for t, v in dig(domain, "NS") if t == "NS")
    with ThreadPoolExecutor(16) as ex:
        rows = list(ex.map(lambda d: inspect(d, domain, main_ns), hits))
    order = ["linked", "cold-email setup, owner unproven", "has mail, owner unproven", "registered, no mail"]
    rows.sort(key=lambda r: (order.index(r["verdict"]), r["domain"]))
    return {"domain": domain, "candidates_checked": len(names), "lookups_lost_to_timeouts": lost,
            "registered": len(hits), "domains": rows}


def sweep_report(r):
    L = [f"\n=== secondary-domain sweep: {r['domain']} ===",
         f"{r['candidates_checked']} names tried, {r['registered']} registered"
         + (f", {r['lookups_lost_to_timeouts']} lookups timed out (re-run to cover them)" if r["lookups_lost_to_timeouts"] else "")]
    cur = None
    for d in r["domains"]:
        if d["verdict"] != cur:
            cur = d["verdict"]
            L.append(f"\n{cur.upper()}  ({sum(1 for x in r['domains'] if x['verdict'] == cur)})")
        bits = [d["inbox"] or "no MX"]
        if d["sending_tools"]:
            bits.append("sends via " + ", ".join(d["sending_tools"]))
        if d["dmarc_policy"]:
            bits.append("p=" + d["dmarc_policy"])
        L.append(f"  {d['domain']:<30} " + " | ".join(bits))
        for l in d["links"]:
            L.append(f"      link:  {l}")
        if d["verdict"] != "registered, no mail":
            for i in d["issues"]:
                L.append(f"      issue: {i}")
    if not r["domains"]:
        L.append("  none found in this word list (try --full, or the company uses unrelated names)")
    return "\n".join(L)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("certs"); c.add_argument("domain"); c.add_argument("--crtsh")
    s = sub.add_parser("sweep"); s.add_argument("domain"); s.add_argument("--full", action="store_true")
    s.add_argument("--tlds", help="comma list; default is a built-in set plus the brand's own TLD")
    for p in (c, s):
        p.add_argument("--json", action="store_true"); p.add_argument("--out")
    a = ap.parse_args()
    d = norm(a.domain)
    if a.cmd == "certs":
        r, text = certs(d, a.crtsh), certs_report
    else:
        tlds = a.tlds.split(",") if a.tlds else list(dict.fromkeys(TLDS + [d.split(".", 1)[1]]))
        r, text = sweep(d, a.full, tlds), sweep_report
    if a.out:
        Path(a.out).write_text(json.dumps(r, indent=1))
        print(f"wrote {a.out}", file=sys.stderr)
    print(json.dumps(r, indent=1) if a.json else text(r))


if __name__ == "__main__":
    main()
