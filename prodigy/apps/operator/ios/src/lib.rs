//! Starts the operator app in Oxide's iOS host.
#![cfg(target_os = "ios")]

use prodigy_operator_app::OperatorApp;
use prodigy_operator_app::apple::AppleHost;
use std::ffi::{c_char, c_int};
use std::sync::Arc;

unsafe extern "C" {
    fn prodigy_scan();
}

/// # Safety
/// Called once, by `main`, with its own arguments.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn prodigy_operator_main(argc: c_int, argv: *mut *mut c_char) -> c_int {
    let host = AppleHost { wake: || oxide_host_ios::oxide_host_request_redraw(), scan: || unsafe { prodigy_scan() }, mothership: None };
    unsafe { oxide_host_ios::run_app(argc, argv, Box::new(OperatorApp::new(Arc::new(host)))) }
}
