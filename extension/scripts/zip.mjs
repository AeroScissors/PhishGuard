import { zipSync } from "fflate";
import { readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const dist = join(root, "dist");
const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
const files = {};
(function walk(dir) {
  for (const name of readdirSync(dir).sort()) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) walk(p);
    else files[relative(dist, p).split("\\").join("/")] = [readFileSync(p), { mtime: new Date("2026-01-01T00:00:00Z") }];
  }
})(dist);
const zip = zipSync(files, { level: 9 });
const out = join(root, `phishguard-extension-${pkg.version}.zip`);
writeFileSync(out, zip);
console.log(`Wrote ${relative(root, out)} (${zip.length} bytes, ${Object.keys(files).length} files)`);
