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

export function startSite(port) {
  const index = readFileSync(path.join(here, "site", "index.html"), "utf8");
  const server = http.createServer((req, res) => {
    const host = (req.headers.host ?? "").split(":")[0];
    if (host === "links.example.test" && (req.url === "/" || req.url === "/index.html")) {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      res.end(index);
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
  return new Promise((resolve) => server.listen(port, "0.0.0.0", () => resolve(server)));
}

export function startProxy(listenPort, targetPort) {
  const sockets = new Set();
  let up = true;
  const server = net.createServer((client) => {
    if (!up) { client.destroy(); return; }
    const upstream = net.connect(targetPort, "127.0.0.1");
    sockets.add(client); sockets.add(upstream);
    const done = () => { client.destroy(); upstream.destroy(); sockets.delete(client); sockets.delete(upstream); };
    client.on("error", done); upstream.on("error", done); client.on("close", done); upstream.on("close", done);
    client.pipe(upstream); upstream.pipe(client);
  });
  return new Promise((resolve) => server.listen(listenPort, "127.0.0.1", () => resolve({
    server,
    setUp(v) { up = v; if (!v) for (const s of sockets) s.destroy(); },
    close() { for (const s of sockets) s.destroy(); return new Promise((r) => server.close(() => r())); },
  })));
}
