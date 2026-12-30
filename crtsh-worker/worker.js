// crtsh-proxy: fetches certificate-transparency rows from crt.sh, which times out or 502s for direct curl.
// GET /?q=<domain>            -> crt.sh JSON for that domain and its subdomains
// Only domain-shaped queries are accepted, so this cannot be used as a general proxy.
const UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/127.0.0.0 Safari/537.36";
export default {
  async fetch(req) {
    const q = (new URL(req.url).searchParams.get("q") || "").toLowerCase().trim();
    if (!/^(%\.)?([a-z0-9-]+\.)+[a-z]{2,}$/.test(q)) return Response.json({ error: "q must be a domain" }, { status: 400 });
    const url = "https://crt.sh/?q=" + encodeURIComponent(q) + "&output=json";
    let last = "";
    for (let i = 0; i < 4; i++) {
      try {
        const r = await fetch(url, { headers: { "User-Agent": UA, "Accept": "application/json" }, signal: AbortSignal.timeout(25000) });
        const body = await r.text();
        if (r.ok && body.trimStart().startsWith("[")) {
          return new Response(body, { headers: { "content-type": "application/json", "x-attempts": String(i + 1) } });
        }
        last = "crt.sh HTTP " + r.status;
      } catch (e) { last = String(e); }
      await new Promise(s => setTimeout(s, 1500 * (i + 1)));
    }
    return Response.json({ error: "crt.sh did not answer after 4 tries", detail: last }, { status: 502 });
  }
};
