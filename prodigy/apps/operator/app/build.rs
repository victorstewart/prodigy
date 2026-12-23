// Links libprodigy_operator.a, built by ../client/build.sh for the target.
fn main() {
    println!("cargo:rerun-if-env-changed=PRODIGY_OPERATOR_LIB_DIR");
    let target = std::env::var("TARGET").unwrap_or_default();
    let platform = match target.as_str() {
        "aarch64-apple-ios" => "ios",
        "aarch64-apple-ios-sim" => "ios-simulator",
        _ => "macos",
    };
    let manifest = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default();
    let directory = std::env::var("PRODIGY_OPERATOR_LIB_DIR")
        .unwrap_or_else(|_| format!("{manifest}/../../../../.run/operator"));
    println!("cargo:rerun-if-changed={directory}/{platform}/libprodigy_operator.a");
    println!("cargo:rustc-link-search=native={directory}/{platform}");
    println!("cargo:rustc-link-lib=static=prodigy_operator");
    println!("cargo:rustc-link-lib=c++");
    if target.contains("apple") {
        println!("cargo:rerun-if-changed=apple/system.m");
        println!("cargo:rerun-if-changed=apple/panel.m");
        cc::Build::new().file("apple/system.m").file("apple/panel.m").flag("-fobjc-arc").flag("-fno-objc-exceptions").compile("prodigy_system");
        let interface = if target.contains("ios") { "UIKit" } else { "AppKit" };
        for framework in ["Foundation", "CoreText", "LocalAuthentication", "Security", "UserNotifications", "WebKit", interface] {
            println!("cargo:rustc-link-lib=framework={framework}");
        }
    }
}
