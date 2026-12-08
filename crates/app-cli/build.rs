fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let dir = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
        let manifest = dir.join("agentguard.exe.manifest");
        let icon = dir.join("..").join("app-desktop").join("icons").join("icon.ico");
        println!("cargo:rerun-if-changed={}", manifest.display());
        println!("cargo:rerun-if-changed={}", icon.display());

        let mut res = tauri_winres::WindowsResource::new();
        if icon.is_file() {
            res.set_icon(&icon.to_string_lossy());
        }
        if manifest.is_file() {
            res.set_manifest_file(&manifest.to_string_lossy());
        }
        res.compile().expect("embed Windows icon and manifest");
    }
}
