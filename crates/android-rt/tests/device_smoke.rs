#[test]
#[ignore = "requires an arm64 Android device and a signed VoltPad APK"]
fn android_device_smoke() {
    let workspace = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let apk = std::env::var_os("E2A_TEST_APK").expect("Set E2A_TEST_APK to the signed VoltPad APK");
    let status = std::process::Command::new("bash")
        .arg("scripts/android-parity-smoke.sh")
        .arg(apk)
        .current_dir(workspace)
        .status()
        .expect("Run the ADB smoke script");
    assert!(status.success());
}
