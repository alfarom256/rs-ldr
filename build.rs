use std::time::{SystemTime, UNIX_EPOCH};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let salt: u32 = (d.as_nanos() as u32)
        .wrapping_mul(0x9E3779B9)
        .wrapping_add((d.as_secs() as u32).wrapping_mul(0xCC9E2D51));
    let salt = if salt == 0 { 0xDEADBEEF } else { salt };
    println!("cargo:rustc-env=RS_LDR_SALT={:08X}", salt);
}
