use std::time::{SystemTime, UNIX_EPOCH};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    // Per-build salt for djb2 (only relevant when the `salt` feature is
    // on; still emitted so a rebuild with the feature toggled picks up a
    // real value). Regenerated every time build.rs runs.
    let d = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let salt: u32 = (d.as_nanos() as u32)
        .wrapping_mul(0x9E3779B9)
        .wrapping_add((d.as_secs() as u32).wrapping_mul(0xCC9E2D51));
    let salt = if salt == 0 { 0xDEADBEEF } else { salt };
    println!("cargo:rustc-env=RS_LDR_SALT={:08X}", salt);

    // Suppress the CV_INFO_PDB70 debug-directory entry in release —
    // otherwise the linker embeds the string "<crate>.pdb" as a path
    // reference in the output binary.
    let profile = std::env::var("PROFILE").unwrap_or_default();
    if profile == "release" {
        println!("cargo:rustc-link-arg=/DEBUG:NONE");
    }
}
