"""Tiny console API client for the local Docker install (self-signed cert)."""
import http.cookiejar, json, os, ssl, sys, urllib.request
base, method, path = sys.argv[1], sys.argv[2], sys.argv[3]
body = json.loads(sys.argv[4]) if len(sys.argv) > 4 else None
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
jar = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), urllib.request.HTTPCookieProcessor(jar), urllib.request.ProxyHandler({}))
def call(m, p, b=None):
    h = {"Content-Type": "application/json"}
    c = next((c.value for c in jar if c.name == "pg_csrf"), None)
    if c and m != "GET": h["X-CSRF-Token"] = c
    r = urllib.request.Request(base + p, data=json.dumps(b).encode() if b is not None else None, method=m, headers=h)
    try:
        with op.open(r) as resp: return resp.status, json.loads(resp.read() or b"null")
    except urllib.error.HTTPError as e: return e.code, e.read().decode()[:500]
print(call("POST", "/api/v1/auth/login", {"email": os.environ["PG_EMAIL"], "password": os.environ["PG_PASSWORD"]})[0], file=sys.stderr)
s, out = call(method, path, body)
print(s); print(json.dumps(out, indent=1)[:4000])
