fn main() {
    println!("cargo:rerun-if-changed=bundle/window.m");
    cc::Build::new().file("bundle/window.m").flag("-fobjc-arc").flag("-fno-objc-exceptions").compile("prodigy_window");
    for framework in ["AppKit", "Metal", "QuartzCore", "UniformTypeIdentifiers"] {
        println!("cargo:rustc-link-lib=framework={framework}");
    }
}
