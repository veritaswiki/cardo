//! Cardo ultra-lightweight edge telemetry & redacted log probe (`cardo-probe`).
//! Wave 1 minimal compilable scaffold — replaced in Wave 2 by `kernel-probe-engineer`.

use cardo_core::CARDO_VERSION;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("cardo-probe {CARDO_VERSION}");
        return;
    }
    println!("cardo-probe {CARDO_VERSION} (Wave 1 scaffold)");
}
