#![cfg(not(target_os = "linux"))]

use std::process::Command;

#[test]
fn portable_cli_reports_gateway_inspection_is_linux_only() {
    let output = Command::new(env!("CARGO_BIN_EXE_discombobulator"))
        .args([
            "inspect-gateway-artifact",
            "--artifact",
            "/missing/gateway.container.zst",
            "--expected-sha256",
            "0".repeat(64).as_str(),
            "--expected-bytes",
            "0",
            "--scratch-root",
            "/missing/.run/inspect",
            "--output",
            "/missing/report.json",
        ])
        .output()
        .expect("portable discombobulator binary must start");

    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("inspect-gateway-artifact is Linux-only")
    );
}
