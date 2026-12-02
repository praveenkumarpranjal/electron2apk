#[cfg(test)]
use crate::IpcResponse;
use crate::WindowConfig;
use std::path::PathBuf;

/// Pluggable JavaScript main-process engine abstraction.
/// Keeps `android-rt` decoupled from a single JS runtime (`Boa`, `QuickJS`, etc.).
pub trait JsMainEngine {
    fn init(
        &mut self,
        files_dir: PathBuf,
        cache_dir: PathBuf,
        app_dir: PathBuf,
        main_script_rel: String,
        app_name: String,
        app_version: String,
        allowed_capabilities_json: String,
    ) -> WindowConfig;

    #[cfg(test)]
    fn invoke_ipc(&mut self, channel: String, args_json: String) -> IpcResponse;
    fn send_ipc(&mut self, channel: String, args_json: String);
    fn tick_timers(&mut self, expired_ids: Vec<u64>);
    #[cfg(all(feature = "pty", unix))]
    fn on_pty_data(&mut self, id: u32, data: String);
    #[cfg(all(feature = "pty", unix))]
    fn on_pty_exit(&mut self, id: u32, exit_code: i32);
}
