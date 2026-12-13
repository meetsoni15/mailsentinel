use std::env;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-env-changed=MAILSENTINEL_LIB_DIR");

    if let Ok(dir) = env::var("MAILSENTINEL_LIB_DIR") {
        println!("cargo:rustc-link-search=native={}", dir);
    } else {
        let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
        let repo_bin = manifest_dir.join("..").join("..").join("bin");
        if repo_bin.exists() {
            println!("cargo:rustc-link-search=native={}", repo_bin.display());
            #[cfg(target_os = "macos")]
            println!("cargo:rustc-link-arg=-Wl,-rpath,{}", repo_bin.display());
            #[cfg(target_os = "linux")]
            println!("cargo:rustc-link-arg=-Wl,-rpath,{}", repo_bin.display());
        }
    }

    println!("cargo:rustc-link-lib=dylib=mailsentinel");
}
