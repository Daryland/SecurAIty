fn main() {
    // Re-run if rules or models change
    println!("cargo:rerun-if-changed=../rules/");
    println!("cargo:rerun-if-changed=../models/");
    println!("cargo:rerun-if-changed=../config/default.toml");

    #[cfg(target_os = "windows")]
    {
        // Embed Windows manifest for UAC elevation on first run only
        println!("cargo:rustc-link-search=native=.");
    }
}
