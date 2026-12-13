import { build } from "esbuild";
import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const out = join(root, "dist");
rmSync(out, { recursive: true, force: true });
mkdirSync(out, { recursive: true });

const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
await build({
  entryPoints: {
    background: join(root, "src/background.ts"),
    content: join(root, "src/content.ts"),
    warning: join(root, "src/pages/warning.ts"),
    popup: join(root, "src/pages/popup.ts"),
    options: join(root, "src/pages/options.ts"),
  },
  outdir: out,
  bundle: true,
  format: "esm",
  target: "chrome116",
  minify: false,
  sourcemap: false,
  legalComments: "none",
  logLevel: "info",
});
// content scripts are classic scripts: wrap them so they never leak globals
await build({
  entryPoints: [join(root, "src/content.ts")],
  outfile: join(out, "content.js"),
  bundle: true,
  format: "iife",
  target: "chrome116",
  allowOverwrite: true,
  logLevel: "silent",
});

cpSync(join(root, "static"), out, { recursive: true });
const manifest = JSON.parse(readFileSync(join(out, "manifest.json"), "utf8"));
manifest.version = pkg.version;
writeFileSync(join(out, "manifest.json"), JSON.stringify(manifest, null, 2));
console.log(`PhishGuard extension ${pkg.version} built in dist/`);
