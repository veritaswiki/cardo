//! Cardo unified hub microkernel binary (`cardo`).
//! Wave 1 minimal compilable scaffold — replaced in Wave 2 by `kernel-probe-engineer`.

use cardo_core::CARDO_VERSION;
use cardo_core::config::CardoConfig;
use cardo_modules::build_default_modules;
use std::path::PathBuf;

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("cardo {CARDO_VERSION}");
        return Ok(());
    }
    let cfg = CardoConfig::default();
    let mods = build_default_modules(&cfg, PathBuf::from("./data"))?;
    println!(
        "cardo {CARDO_VERSION} (Wave 1 scaffold; {} Bagua slots registered)",
        mods.status_views().len()
    );
    Ok(())
}
