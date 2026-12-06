use flate2::Compression;
use flate2::write::GzEncoder;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

const FALLBACK_INDEX_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Cardo Hub</title>
  <style>
    :root { color-scheme: dark light; }
    body {
      margin: 0;
      min-height: 100vh;
      display: grid;
      place-items: center;
      font-family: ui-sans-serif, system-ui, -apple-system, sans-serif;
      background: #0b0d10;
      color: #eceff4;
    }
    main {
      max-width: 520px;
      padding: 28px 32px;
      border: 1px solid rgba(255, 255, 255, 0.1);
      border-radius: 10px;
      background: #11151b;
    }
    h1 { margin: 0 0 8px; font-size: 18px; font-weight: 600; }
    p { margin: 0 0 12px; font-size: 14px; line-height: 1.5; color: #9aa4b2; }
    code {
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 12px;
      padding: 2px 6px;
      border-radius: 4px;
      background: rgba(255, 255, 255, 0.08);
      color: #eceff4;
    }
  </style>
</head>
<body>
  <main>
    <h1>Cardo Hub Microkernel</h1>
    <p>Embedded desktop UI bundle was not present at build time. Build <code>web/dist</code> and rebuild <code>cardo-kernel</code> to embed the full console.</p>
    <p>Health endpoint: <code>GET /healthz</code> &middot; API root: <code>/api/hub</code></p>
  </main>
</body>
</html>
"#;

fn content_type_for_path(rel_path: &str) -> &'static str {
    let ext = Path::new(rel_path)
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase());
    match ext.as_deref() {
        Some("html") => "text/html; charset=utf-8",
        Some("js" | "mjs") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("json") => "application/json; charset=utf-8",
        Some("png") => "image/png",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        Some("wasm") => "application/wasm",
        Some("txt") => "text/plain; charset=utf-8",
        Some("xml") => "application/xml; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn is_compressible(rel_path: &str) -> bool {
    let ext = Path::new(rel_path)
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase());
    matches!(
        ext.as_deref(),
        Some("html" | "js" | "mjs" | "css" | "svg" | "json" | "txt" | "xml" | "map")
    )
}

fn collect_files_recursive(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let path = entry.path();
        println!("cargo:rerun-if-changed={}", path.display());
        if file_type.is_dir() {
            collect_files_recursive(root, &path, out)?;
        } else if file_type.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|e| io::Error::other(e.to_string()))?
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, path));
        }
    }
    Ok(())
}

fn gzip_level_9(raw: &[u8]) -> io::Result<Vec<u8>> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(raw)?;
    encoder.finish()
}

fn newest_mtime_recursive(dir: &Path) -> io::Result<Option<(SystemTime, PathBuf)>> {
    let mut newest: Option<(SystemTime, PathBuf)> = None;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let file_type = entry.file_type()?;
        println!("cargo:rerun-if-changed={}", path.display());
        let candidate = if file_type.is_dir() {
            newest_mtime_recursive(&path)?
        } else if file_type.is_file() {
            let mtime = entry.metadata()?.modified()?;
            Some((mtime, path))
        } else {
            None
        };
        if let Some((mtime, p)) = candidate {
            let replace = newest.as_ref().is_none_or(|(cur, _)| mtime > *cur);
            if replace {
                newest = Some((mtime, p));
            }
        }
    }
    Ok(newest)
}

fn check_web_dist_freshness(manifest_dir: &Path, web_dist: &Path) {
    println!("cargo:rerun-if-env-changed=CARDO_ALLOW_STALE_WEB_DIST");
    let allow_stale = std::env::var("CARDO_ALLOW_STALE_WEB_DIST").ok().as_deref() == Some("1");
    let is_release = std::env::var("PROFILE").ok().as_deref() == Some("release");
    let web_dir = manifest_dir.join("../../web");
    let web_src = web_dir.join("src");
    let dist_index = web_dist.join("index.html");

    let mut newest_src: Option<(SystemTime, PathBuf)> = None;
    if web_src.is_dir() {
        println!("cargo:rerun-if-changed={}", web_src.display());
        if let Ok(found) = newest_mtime_recursive(&web_src) {
            newest_src = found;
        }
    }
    for extra in ["index.html", "package.json", "vite.config.ts"] {
        let p = web_dir.join(extra);
        if p.is_file() {
            println!("cargo:rerun-if-changed={}", p.display());
            if let Ok(Ok(mtime)) = fs::metadata(&p).map(|m| m.modified())
                && newest_src.as_ref().is_none_or(|(cur, _)| mtime > *cur)
            {
                newest_src = Some((mtime, p));
            }
        }
    }

    if !dist_index.is_file() {
        if is_release && !allow_stale {
            panic!(
                "Embedded web/dist/index.html is missing for release build.                  Run `npm --prefix web run build` first (or set CARDO_ALLOW_STALE_WEB_DIST=1 to bypass)."
            );
        }
        return;
    }

    if let (Ok(Ok(dist_mtime)), Some((src_mtime, src_path))) =
        (fs::metadata(&dist_index).map(|m| m.modified()), newest_src)
        && src_mtime > dist_mtime
    {
        if allow_stale {
            println!(
                "cargo:warning=web/dist/index.html is older than {} (bypassed via CARDO_ALLOW_STALE_WEB_DIST=1)",
                src_path.display()
            );
        } else {
            panic!(
                "Embedded web/dist/index.html is stale (older than {}).                  Run `npm --prefix web run build` first (or set CARDO_ALLOW_STALE_WEB_DIST=1 to bypass).",
                src_path.display()
            );
        }
    }
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    let manifest_dir = PathBuf::from(
        std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR must be set by Cargo"),
    );
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR must be set by Cargo"));
    let target_dist = out_dir.join("web-dist");

    if target_dist.exists() {
        let _ = fs::remove_dir_all(&target_dist);
    }
    fs::create_dir_all(&target_dist).expect("failed creating $OUT_DIR/web-dist");

    let web_dist = manifest_dir.join("../../web/dist");
    println!("cargo:rerun-if-changed={}", web_dist.display());
    check_web_dist_freshness(&manifest_dir, &web_dist);

    let mut raw_entries: Vec<(String, Vec<u8>)> = Vec::new();
    if web_dist.is_dir() && web_dist.join("index.html").is_file() {
        let mut files = Vec::new();
        collect_files_recursive(&web_dist, &web_dist, &mut files)
            .expect("failed scanning ../../web/dist");
        files.sort_by(|a, b| a.0.cmp(&b.0));
        for (rel, full_path) in files {
            let bytes = fs::read(&full_path)
                .unwrap_or_else(|e| panic!("failed reading {}: {e}", full_path.display()));
            raw_entries.push((rel, bytes));
        }
    } else {
        raw_entries.push((
            "index.html".to_string(),
            FALLBACK_INDEX_HTML.as_bytes().to_vec(),
        ));
    }

    let mut generated = String::new();
    generated.push_str(
        "#[derive(Debug, Clone, Copy)]\n\
         struct EmbeddedAsset {\n\
             path: &'static str,\n\
             content_type: &'static str,\n\
             etag_raw: &'static str,\n\
             etag_gzip: Option<&'static str>,\n\
             immutable: bool,\n\
             is_gzip: bool,\n\
             raw_len: usize,\n\
             data: &'static [u8],\n\
         }\n\n\
         const EMBEDDED_ASSETS: &[EmbeddedAsset] = &[\n",
    );

    for (rel, raw_bytes) in raw_entries {
        let digest_hex = hex::encode(Sha256::digest(&raw_bytes));
        let tag_short = &digest_hex[..16];
        let etag_raw = format!("\"{tag_short}\"");
        let etag_gzip = format!("\"{tag_short}-gz\"");
        let content_type = content_type_for_path(&rel);
        let immutable = rel.starts_with("assets/");
        let raw_len = raw_bytes.len();

        let (is_gzip, stored_rel, stored_bytes) = if is_compressible(&rel) {
            let gz = gzip_level_9(&raw_bytes).expect("failed gzip-9 compressing embedded UI asset");
            if gz.len() < raw_bytes.len() {
                (true, format!("{rel}.gz"), gz)
            } else {
                (false, rel.clone(), raw_bytes)
            }
        } else {
            (false, rel.clone(), raw_bytes)
        };

        let dst_path = target_dist.join(&stored_rel);
        if let Some(parent) = dst_path.parent() {
            fs::create_dir_all(parent).expect("failed creating asset parent directory");
        }
        fs::write(&dst_path, &stored_bytes).expect("failed writing embedded UI asset to OUT_DIR");

        let include_rel = format!("/web-dist/{stored_rel}");
        let etag_gzip_expr = if is_gzip {
            format!("Some({etag_gzip:?})")
        } else {
            "None".to_string()
        };

        generated.push_str(&format!(
            "    EmbeddedAsset {{\n\
                 path: {rel:?},\n\
                 content_type: {content_type:?},\n\
                 etag_raw: {etag_raw:?},\n\
                 etag_gzip: {etag_gzip_expr},\n\
                 immutable: {immutable},\n\
                 is_gzip: {is_gzip},\n\
                 raw_len: {raw_len},\n\
                 data: include_bytes!(concat!(env!(\"OUT_DIR\"), {include_rel:?})),\n\
             }},\n"
        ));
    }

    generated.push_str(
        "];\n\n\
         fn find_embedded_asset(path: &str) -> Option<&'static EmbeddedAsset> {\n\
             EMBEDDED_ASSETS\n\
                 .binary_search_by_key(&path, |a| a.path)\n\
                 .ok()\n\
                 .map(|idx| &EMBEDDED_ASSETS[idx])\n\
         }\n",
    );

    fs::write(out_dir.join("embedded_ui.rs"), generated)
        .expect("failed writing $OUT_DIR/embedded_ui.rs");
}
