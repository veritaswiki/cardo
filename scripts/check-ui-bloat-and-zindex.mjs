#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import process from "node:process";

const IGNORE_DIRS = new Set([
  ".git",
  ".next",
  ".turbo",
  ".vite",
  ".cache",
  ".work",
  "node_modules",
  "dist",
  "build",
  "target",
  "coverage",
  "out",
  "packaging",
  "vendor",
  "third_party",
  "fonts",
  "vera20k-src",
  "benchmarks",
  "test",
  "tests",
  "__tests__",
  "e2e",
  "fixtures",
  "playwright-report",
  "dist-packages",
  "dist-firefox",
  "dist-chromium",
  "dist-chrome",
]);

const UI_TEXT_EXTS = new Set([".tsx", ".jsx", ".html", ".vue", ".svelte", ".ts", ".js"]);
const SKIP_LEAK_PATH_RE =
  /(?:^|\/)(?:test|tests|__tests__|e2e|fixtures|scripts|server|shared|benchmarks|docs)\/|\.(?:test|spec|d)\.[tj]sx?$|(?:parser|tokenizer|grammar|syntax|markdown|clozeParser|vaultFormat)/i;

const RAW_LEAK_PATTERNS = [
  { id: "raw_embed_syntax", re: /\{\{\[\[[^\]]*\]\]\}\}|\{\{\[\[/g },
  { id: "raw_block_ref_hint", re: /\(\((?:块引|uid|block[-_ ]?ref)\)\)/gi },
  { id: "raw_cloze_hint", re: /\{\{(?:挖空|关键词::|c\d+::)/g },
  { id: "raw_macro_hint", re: /;;\s*(?:模板|template)/gi },
  { id: "raw_attr_dsl_hint", re: /属性::\s*值/g },
];

const TRIVIAL_Z_VALUES = new Set(["auto", "inherit", "initial", "unset", "revert", "0", "1", "-1"]);

function usage() {
  console.log(`Usage: check-ui-bloat-and-zindex.mjs [options]

Options:
  --repo <path>              Scan repository path (repeatable; supports name=path)
  --name <label>             Label when passing a single --repo
  --five-ui                  Scan the 5 VeritasWiki UI repos (lectio/animus/cardo/clavis/norma)
  --workspaces-root <path>   Base root for --five-ui (default: current working directory)
  --json                     Output machine-readable JSON
  --show-details             Include up to 15 sample violations per repo in text output
  --max-css-bytes <N>        Fail (exit 1) if total CSS bytes exceed N
  --max-css-files <N>        Fail (exit 1) if CSS file count exceeds N
  --max-magic-zindex <N>     Fail (exit 1) if unwrapped bare magic z-index count exceeds N
  --max-raw-leaks <N>        Fail (exit 1) if user-facing raw syntax leak count exceeds N
  --strict                   Fail (exit 1) if magic z-index > 0 or raw syntax leaks > 0
  -h, --help                 Show this help`);
}

function parseArgs(argv) {
  const opts = {
    repos: [],
    singleName: null,
    fiveUi: false,
    workspacesRoot: process.env.WORKSPACES_ROOT || process.cwd(),
    json: false,
    showDetails: false,
    strict: false,
    maxCssBytes: null,
    maxCssFiles: null,
    maxMagicZindex: null,
    maxRawLeaks: null,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "-h" || a === "--help") {
      usage();
      process.exit(0);
    } else if (a === "--repo") {
      const v = argv[++i];
      if (!v) throw new Error("--repo requires a value");
      opts.repos.push(v);
    } else if (a === "--name") {
      opts.singleName = argv[++i];
      if (!opts.singleName) throw new Error("--name requires a value");
    } else if (a === "--five-ui") {
      opts.fiveUi = true;
    } else if (a === "--workspaces-root") {
      opts.workspacesRoot = argv[++i];
      if (!opts.workspacesRoot) throw new Error("--workspaces-root requires a value");
    } else if (a === "--json") {
      opts.json = true;
    } else if (a === "--show-details") {
      opts.showDetails = true;
    } else if (a === "--strict") {
      opts.strict = true;
    } else if (a === "--max-css-bytes") {
      opts.maxCssBytes = Number(argv[++i]);
    } else if (a === "--max-css-files") {
      opts.maxCssFiles = Number(argv[++i]);
    } else if (a === "--max-magic-zindex") {
      opts.maxMagicZindex = Number(argv[++i]);
    } else if (a === "--max-raw-leaks") {
      opts.maxRawLeaks = Number(argv[++i]);
    } else {
      throw new Error(`Unknown argument: ${a}`);
    }
  }

  for (const [k, v] of [
    ["--max-css-bytes", opts.maxCssBytes],
    ["--max-css-files", opts.maxCssFiles],
    ["--max-magic-zindex", opts.maxMagicZindex],
    ["--max-raw-leaks", opts.maxRawLeaks],
  ]) {
    if (v !== null && (!Number.isFinite(v) || v < 0)) {
      throw new Error(`${k} must be a non-negative number`);
    }
  }

  const targets = [];
  if (opts.fiveUi) {
    const root = opts.workspacesRoot;
    targets.push(
      { name: "lectio", dir: path.join(root, "src/symbiote") },
      { name: "animus", dir: path.join(root, "animus") },
      { name: "cardo", dir: path.join(root, "cardo") },
      { name: "clavis", dir: path.join(root, "clavis") },
      { name: "norma", dir: path.join(root, "norma") },
    );
  }
  for (const spec of opts.repos) {
    const eq = spec.indexOf("=");
    if (eq > 0 && !fs.existsSync(spec)) {
      targets.push({ name: spec.slice(0, eq), dir: path.resolve(spec.slice(eq + 1)) });
    } else {
      const dir = path.resolve(spec);
      const name = opts.repos.length === 1 && opts.singleName ? opts.singleName : path.basename(dir);
      targets.push({ name, dir });
    }
  }
  if (targets.length === 0) {
    throw new Error("Specify at least one --repo <path> or --five-ui");
  }
  return { opts, targets };
}

function shouldSkipDir(name) {
  return IGNORE_DIRS.has(name) || /^dist[-_.]/.test(name) || /\.bak(?:[-_.]|$)/.test(name);
}

function walkFiles(rootDir) {
  const cssFiles = [];
  const uiFiles = [];
  const stack = [rootDir];

  while (stack.length > 0) {
    const cur = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(cur, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const ent of entries) {
      if (ent.isSymbolicLink()) continue;
      const full = path.join(cur, ent.name);
      if (ent.isDirectory()) {
        if (!shouldSkipDir(ent.name)) stack.push(full);
        continue;
      }
      if (!ent.isFile()) continue;
      const ext = path.extname(ent.name).toLowerCase();
      if (ext === ".css") {
        cssFiles.push(full);
      } else if (UI_TEXT_EXTS.has(ext)) {
        const rel = path.relative(rootDir, full).split(path.sep).join("/");
        if (!SKIP_LEAK_PATH_RE.test(rel)) {
          uiFiles.push(full);
        }
      }
    }
  }

  cssFiles.sort();
  uiFiles.sort();
  return { cssFiles, uiFiles };
}

function stripCssCommentsPreserveLines(src) {
  return src.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, " "));
}

function stripCodeCommentsPreserveLines(src) {
  const noBlock = src.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, " "));
  return noBlock.replace(/(^|[^:\\])\/\/[^\n]*/g, "$1");
}

function scanRepo(target) {
  if (!fs.existsSync(target.dir)) {
    return {
      name: target.name,
      dir: target.dir,
      error: `Directory not found: ${target.dir}`,
    };
  }

  const { cssFiles, uiFiles } = walkFiles(target.dir);
  let totalCssBytes = 0;
  let totalCssLines = 0;
  let largestCss = { file: null, bytes: 0, lines: 0 };

  let zTokenDefs = 0;
  let zTokenizedUses = 0;
  let zTrivialUses = 0;
  const magicZFindings = [];
  const magicZValues = new Set();

  for (const file of cssFiles) {
    const raw = fs.readFileSync(file, "utf8");
    const bytes = Buffer.byteLength(raw, "utf8");
    const lines = raw.length === 0 ? 0 : raw.split("\n").length;
    const rel = path.relative(target.dir, file).split(path.sep).join("/");

    totalCssBytes += bytes;
    totalCssLines += lines;
    if (bytes > largestCss.bytes) {
      largestCss = { file: rel, bytes, lines };
    }

    const cleaned = stripCssCommentsPreserveLines(raw);
    const cleanedLines = cleaned.split("\n");
    for (let idx = 0; idx < cleanedLines.length; idx += 1) {
      const line = cleanedLines[idx];
      if (/--z-[a-z0-9_-]+\s*:/i.test(line)) {
        zTokenDefs += 1;
      }
      const zMatches = line.matchAll(/(^|[;\s{])z-index\s*:\s*([^;}\n]+)/gi);
      for (const m of zMatches) {
        const val = m[2].replace(/!important/gi, "").trim();
        if (/^var\(\s*--z-/i.test(val) || /^calc\(\s*var\(\s*--z-/i.test(val) || /^var\(\s*--[a-z0-9_-]+\s*,\s*var\(\s*--z-/i.test(val)) {
          zTokenizedUses += 1;
        } else if (TRIVIAL_Z_VALUES.has(val.toLowerCase())) {
          zTrivialUses += 1;
        } else {
          magicZValues.add(val);
          magicZFindings.push({ file: rel, line: idx + 1, value: val });
        }
      }
    }
  }

  const rawLeakFindings = [];
  for (const file of uiFiles) {
    const raw = fs.readFileSync(file, "utf8");
    const rel = path.relative(target.dir, file).split(path.sep).join("/");
    const ext = path.extname(file).toLowerCase();
    const cleaned = ext === ".html" ? raw.replace(/<!--[\s\S]*?-->/g, (m) => m.replace(/[^\n]/g, " ")) : stripCodeCommentsPreserveLines(raw);
    const lines = cleaned.split("\n");

    for (let idx = 0; idx < lines.length; idx += 1) {
      const line = lines[idx];
      const inlineZ = line.matchAll(/(?:zIndex\s*:\s*|z-index\s*:\s*)['"]?(-?\d+)['"]?(?!\d)/g);
      for (const zm of inlineZ) {
        const val = zm[1];
        if (!TRIVIAL_Z_VALUES.has(val)) {
          magicZValues.add(val);
          magicZFindings.push({ file: rel, line: idx + 1, value: `inline:${val}` });
        }
      }

      for (const pat of RAW_LEAK_PATTERNS) {
        pat.re.lastIndex = 0;
        const m = pat.re.exec(line);
        if (m) {
          if (ext === ".html" || ext === ".tsx" || ext === ".jsx" || /["'`]/.test(line)) {
            rawLeakFindings.push({
              file: rel,
              line: idx + 1,
              rule: pat.id,
              match: m[0],
            });
          }
        }
      }
    }
  }

  return {
    name: target.name,
    dir: target.dir,
    css: {
      files: cssFiles.length,
      bytes: totalCssBytes,
      kb: Number((totalCssBytes / 1024).toFixed(1)),
      lines: totalCssLines,
      largest: largestCss,
    },
    zIndex: {
      tokenDefs: zTokenDefs,
      tokenizedUses: zTokenizedUses,
      trivialUses: zTrivialUses,
      bareMagicCount: magicZFindings.length,
      uniqueMagicValues: [...magicZValues].sort(),
      samples: magicZFindings.slice(0, 15),
    },
    rawSyntaxLeaks: {
      count: rawLeakFindings.length,
      samples: rawLeakFindings.slice(0, 15),
    },
  };
}

function evaluateGates(report, opts) {
  const failures = [];
  if (report.error) {
    failures.push(report.error);
    return failures;
  }
  if (opts.maxCssBytes !== null && report.css.bytes > opts.maxCssBytes) {
    failures.push(`css.bytes=${report.css.bytes} > max=${opts.maxCssBytes}`);
  }
  if (opts.maxCssFiles !== null && report.css.files > opts.maxCssFiles) {
    failures.push(`css.files=${report.css.files} > max=${opts.maxCssFiles}`);
  }
  const magicLimit = opts.maxMagicZindex !== null ? opts.maxMagicZindex : opts.strict ? 0 : null;
  if (magicLimit !== null && report.zIndex.bareMagicCount > magicLimit) {
    failures.push(`zIndex.bareMagicCount=${report.zIndex.bareMagicCount} > max=${magicLimit}`);
  }
  const leakLimit = opts.maxRawLeaks !== null ? opts.maxRawLeaks : opts.strict ? 0 : null;
  if (leakLimit !== null && report.rawSyntaxLeaks.count > leakLimit) {
    failures.push(`rawSyntaxLeaks.count=${report.rawSyntaxLeaks.count} > max=${leakLimit}`);
  }
  return failures;
}

function main() {
  let parsed;
  try {
    parsed = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exit(2);
  }

  const { opts, targets } = parsed;
  const results = targets.map((t) => {
    const report = scanRepo(t);
    const failures = evaluateGates(report, opts);
    return { ...report, status: failures.length === 0 ? "PASS" : "FAIL", failures };
  });

  const anyFail = results.some((r) => r.status === "FAIL");

  if (opts.json) {
    console.log(JSON.stringify({ ok: !anyFail, repos: results }, null, 2));
  } else {
    console.log("=== Canon L1 UI Bloat, Magic z-index & Raw Syntax Leak Sensor ===");
    console.log("Repo     | CSS Files | CSS Size  | CSS Lines | --z-* Defs | var(--z-*) | Bare Magic z | Raw Leaks | Status");
    console.log("---------+-----------+-----------+-----------+------------+------------+--------------+-----------+-------");
    for (const r of results) {
      if (r.error) {
        console.log(`${r.name.padEnd(8)} | ERROR: ${r.error}`);
        continue;
      }
      const row = [
        r.name.padEnd(8),
        String(r.css.files).padStart(9),
        `${r.css.kb.toFixed(1)} KB`.padStart(9),
        String(r.css.lines).padStart(9),
        String(r.zIndex.tokenDefs).padStart(10),
        String(r.zIndex.tokenizedUses).padStart(10),
        String(r.zIndex.bareMagicCount).padStart(12),
        String(r.rawSyntaxLeaks.count).padStart(9),
        r.status,
      ].join(" | ");
      console.log(row);
    }

    if (opts.showDetails) {
      for (const r of results) {
        if (r.error) continue;
        if (r.zIndex.bareMagicCount > 0 || r.rawSyntaxLeaks.count > 0 || r.failures.length > 0) {
          console.log(`\n--- Details: ${r.name} (largest CSS: ${r.css.largest.file} ${r.css.largest.bytes}B/${r.css.largest.lines}L) ---`);
          if (r.failures.length > 0) {
            console.log(`  Gate failures: ${r.failures.join("; ")}`);
          }
          if (r.zIndex.bareMagicCount > 0) {
            console.log(`  Bare magic z-index (${r.zIndex.bareMagicCount}, unique=[${r.zIndex.uniqueMagicValues.join(", ")}]):`);
            for (const s of r.zIndex.samples) {
              console.log(`    - ${s.file}:${s.line} -> ${s.value}`);
            }
          }
          if (r.rawSyntaxLeaks.count > 0) {
            console.log(`  Raw internal syntax leaks (${r.rawSyntaxLeaks.count}):`);
            for (const s of r.rawSyntaxLeaks.samples) {
              console.log(`    - ${s.file}:${s.line} [${s.rule}] -> ${s.match}`);
            }
          }
        }
      }
    }
  }

  process.exit(anyFail ? 1 : 0);
}

main();
