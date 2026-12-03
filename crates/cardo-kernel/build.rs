use std::fs;
use std::io;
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

fn copy_dir_recursive(src: &Path, dst: &Path) -> io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        if file_type.is_dir() {
            println!("cargo:rerun-if-changed={}", src_path.display());
            copy_dir_recursive(&src_path, &dst_path)?;
        } else if file_type.is_file() {
            println!("cargo:rerun-if-changed={}", src_path.display());
            fs::copy(&src_path, &dst_path)?;
        }
    }
    Ok(())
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

    if web_dist.is_dir() && web_dist.join("index.html").is_file() {
        copy_dir_recursive(&web_dist, &target_dist)
            .expect("failed mirroring ../../web/dist into $OUT_DIR/web-dist");
    } else {
        fs::write(target_dist.join("index.html"), FALLBACK_INDEX_HTML)
            .expect("failed writing fallback index.html");
    }
}
