fn main() {
    let attributes = tauri_build::Attributes::new()
        .windows_attributes(tauri_build::WindowsAttributes::new()
            .app_manifest(include_str!("windows-app-manifest.xml")))
        .app_manifest(tauri_build::AppManifest::new().commands(&["projection_surface"]));
    tauri_build::try_build(attributes).expect("build ConWU desktop");
}
