// Builds the edge gateway as one self-contained ES module (dist/edge-gateway.worker.js),
// ready to upload to Cloudflare Workers through its API, with no npm install or wrangler.
// The SwarmTech Shield console uses this file for its "Connect Cloudflare" setup.
import { build } from "esbuild";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const outfile = `${root}dist/edge-gateway.worker.js`;
const version = JSON.parse(readFileSync(`${root}package.json`, "utf8")).version;

await build({
  entryPoints: [`${root}edge-gateway/src/worker.ts`],
  outfile,
  bundle: true,
  format: "esm",
  platform: "neutral",
  target: "es2022",
  minify: true,
  legalComments: "none",
  alias: { "@swarmtechshield/middleware": `${root}src/index.ts` },
  banner: { js: `// SwarmTech Shield edge gateway ${version} (MIT). Source: https://github.com/SwarmTechConsulting/swarmtechshield-middleware/tree/main/edge-gateway` },
});

const code = readFileSync(outfile);
const sha256 = createHash("sha256").update(code).digest("hex");
writeFileSync(`${outfile}.sha256`, `${sha256}  edge-gateway.worker.js\n`);
console.log(`dist/edge-gateway.worker.js ${code.length} bytes, sha256 ${sha256}`);
