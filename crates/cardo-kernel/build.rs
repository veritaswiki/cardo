use flate2::Compression;
use flate2::write::GzEncoder;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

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
