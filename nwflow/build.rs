//! Compiles the C shim and links Network.framework.

fn main() {
    println!("cargo::rerun-if-changed=shim.c");
    println!("cargo::rerun-if-changed=shim.h");
    cc::Build::new()
        .file("shim.c")
        .flag("-fblocks")
        .warnings_into_errors(true)
        .compile("nwshim");
    println!("cargo::rustc-link-lib=framework=Network");
}
