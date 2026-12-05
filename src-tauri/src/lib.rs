// SENTINEL — Tauri desktop entrypoint (library target shared by desktop & mobile).

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .setup(|_app| Ok(()))
        .run(tauri::generate_context!())
        .expect("error while running the SENTINEL application");
}
