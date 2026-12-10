//! Exercise the library without cfg(test), including the process-local override.

use brokk_bifrost_core::cache_db::seal_validates;

#[test]
fn production_seal_validation_override() {
    const CHILD: &str = "BIFROST_SEAL_VALIDATION_OVERRIDE_CHILD";
    if let Some(mode) = std::env::var_os(CHILD) {
        let all = mode == "all" || cfg!(feature = "test-support");
        for blob_id in 1..=128 {
            assert_eq!(seal_validates(blob_id), all || blob_id % 64 == 0);
        }
        return;
    }
    for mode in ["sample", "all"] {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "production_seal_validation_override",
                "--nocapture",
            ])
            .env(CHILD, mode)
            .env("BIFROST_SEAL_VALIDATION", mode)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{mode}: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
    }
}
