// The default backend only needs the checked-in ABI declarations.
#[cfg(not(feature = "native"))]
fn main() {
    println!("cargo:rerun-if-changed=src/bindings.rs");
    let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    std::fs::copy("src/bindings.rs", out.join("bindings.rs")).unwrap();
}

#[cfg(feature = "native")]
include!("build_support/native.rs");
