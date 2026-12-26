fn main() {
    // Only the Android library needs exported entry points. MinGW otherwise
    // attempts to auto-export every linked symbol, exceeding the PE limit.
    if std::env::var("TARGET").unwrap_or_default().ends_with("windows-gnu") {
        println!("cargo:rustc-cdylib-link-arg=-Wl,--exclude-all-symbols");
    }
    tauri_build::build()
}
