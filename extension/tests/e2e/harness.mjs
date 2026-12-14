// Test harness for the real-Chromium end-to-end tests.
//
// * A static "internet" server answers every *.test host (Chromium maps them to
//   127.0.0.1 with --host-resolver-rules). It serves a link page and a plain
//   landing page for every other path. All hostnames are under the reserved
//   .test TLD, so no real website is ever contacted.
// * A small TCP proxy sits between the extension and the PhishGuard API so a
//   test can make the backend unreachable without stopping it.
import http from "node:http";
import net from "node:net";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

const here = path.dirname(fileURLToPath(import.meta.url));

// Pages that copy the link structure of webmail and search result pages.
// They are local fixtures on .test hosts, not the real services.
const FIXTURE_PAGES = {
  "links.example.test /": "index.html",
  "links.example.test /index.html": "index.html",
  "www.google.test /search": "search-results.html",
  "mail.webmail-fixture.test /inbox": "webmail-gmail-style.html",
  "outlook.webmail-fixture.test /mail": "webmail-outlook-style.html",
};

export function startSite(port) {
  const pages = Object.fromEntries(Object.entries(FIXTURE_PAGES).map(([k, f]) => [k, readFileSync(path.join(here, "site", f), "utf8")]));
  /** Every request the site received, as "host path", so tests can prove a page was never requested. */
  const hits = [];
  const server = http.createServer((req, res) => {
    const host = (req.headers.host ?? "").split(":")[0];
    hits.push(`${host} ${req.url}`);
    const page = pages[`${host} ${(req.url ?? "/").split("?")[0]}`];
    if (page) {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      res.end(page);
      return;
    }
    if (req.url?.startsWith("/redirect-to-slow-high")) {
      res.writeHead(302, { location: "http://paypal-secure-login.account-verify.test/signin/slow-verify.php?session=2" });
      res.end();
      return;
    }
    if (req.url?.startsWith("/signin/slow-verify.php")) {
      // A phishing page that takes a while to answer: the warning should replace it before it renders.
      setTimeout(() => {
        res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
        res.end(`<!doctype html><title>Landing ${host}</title><h1 id="landing">Landing page on ${host}</h1>`);
      }, 6000);
      return;
    }
    if (req.url?.startsWith("/redirect-to-high")) {
      res.writeHead(302, { location: "http://paypal-secure-login.account-verify.test/signin/verify.php?session=1" });
      res.end();
      return;
    }
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    res.end(`<!doctype html><title>Landing ${host}</title><h1 id="landing">Landing page on ${host}</h1><p id="path">${req.url?.replace(/[<>&"]/g, "")}</p>`);
  });
  server.hits = hits;
  return new Promise((resolve) => server.listen(port, "0.0.0.0", () => resolve(server)));
}

export function startProxy(listenPort, targetPort) {
  const sockets = new Set();
  let up = true;
  let delayMs = 0;
  const server = net.createServer((client) => {
    if (!up) { client.destroy(); return; }
    const upstream = net.connect(targetPort, "127.0.0.1");
    sockets.add(client); sockets.add(upstream);
    const done = () => { client.destroy(); upstream.destroy(); sockets.delete(client); sockets.delete(upstream); };
    client.on("error", done); upstream.on("error", done); client.on("close", done); upstream.on("close", done);
    client.pipe(upstream);
    // With a delay set, each part of the answer is held back before it reaches
    // the extension (order is kept), to test checks that finish late.
    let releaseAt = 0;
    upstream.on("data", (chunk) => {
      releaseAt = Math.max(Date.now() + delayMs, releaseAt);
      const wait = releaseAt - Date.now();
      if (wait <= 0) client.write(chunk);
      else setTimeout(() => { if (!client.destroyed) client.write(chunk); }, wait);
    });
    upstream.on("end", () => setTimeout(() => client.end(), Math.max(0, releaseAt - Date.now())));
  });
  return new Promise((resolve) => server.listen(listenPort, "127.0.0.1", () => resolve({
    server,
    setUp(v) { up = v; if (!v) for (const s of sockets) s.destroy(); },
    /** Makes the API slow to answer from now on. */
    setDelay(ms) { delayMs = ms; },
    close() { for (const s of sockets) s.destroy(); return new Promise((r) => server.close(() => r())); },
  })));
}
