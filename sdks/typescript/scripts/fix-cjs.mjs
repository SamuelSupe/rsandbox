import { readdirSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";

function walk(dir) {
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      walk(full);
    } else if (entry.endsWith(".js")) {
      const content = readFileSync(full, "utf8").replace(
        /require\("(\.[^"]+)\.js"\)/g,
        'require("$1.cjs")'
      );
      const cjsPath = full.slice(0, -3) + ".cjs";
      writeFileSync(cjsPath, content, "utf8");
      renameSync(full, full + ".tmp_rm");
      // Remove stale .js so CJS tree only ships .cjs + .d.ts
    }
  }
}

import { unlinkSync } from "node:fs";
function cleanup(dir) {
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      cleanup(full);
    } else if (entry.endsWith(".js.tmp_rm")) {
      unlinkSync(full);
    }
  }
}

walk("dist/cjs");
cleanup("dist/cjs");
// Match the module kind of the CommonJS entry points when TypeScript resolves their declarations.
writeFileSync("dist/cjs/package.json", '{"type":"commonjs"}\n');
