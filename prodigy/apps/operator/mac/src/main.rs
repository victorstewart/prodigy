//! Runs the operator app in one Mac window, with Mothership beside it.
#![cfg(target_os = "macos")]

use oxide_platform_api::{
    App, AppEvent, FrameContext, FrameDemand, HapticPattern, Haptics, InputEvent, KeyCode, KeyEvent, Lifecycle, Modifiers, MouseButtons,
    PointerDevice, PointerEvent, Timers, TouchEvent, TouchId, TouchPhase, UpdateContext, WindowEvent,
};
use oxide_renderer_api::{Damage, FrameTarget, ImageHandle, Insets, RectF, Renderer, RuntimeImageUploader};
use oxide_renderer_metal::{MetalRenderer, MetalRendererConfig};
use prodigy_operator_app::OperatorApp;
use prodigy_operator_app::apple::{AppleHost, setting};
use std::cell::RefCell;
use std::ffi::{CStr, c_char, c_int, c_void};
use std::path::PathBuf;
use std::sync::Arc;

unsafe extern "C" {
    fn prodigy_window_run() -> c_int;
    fn prodigy_window_wake();
    fn prodigy_window_ask_link();
}

struct Upload<'a>(&'a mut MetalRenderer);

impl RuntimeImageUploader for Upload<'_> {
    fn create_a8(&mut self, w: u32, h: u32, data: &[u8], row_bytes: usize) -> ImageHandle {
        self.0.image_create_a8(w, h, data, row_bytes)
    }

    fn update_a8(&mut self, handle: ImageHandle, x: u32, y: u32, w: u32, h: u32, data: &[u8], row_bytes: usize) {
        self.0.image_update_a8(handle, x, y, w, h, data, row_bytes);
    }

    fn append_a8(&mut self, handle: ImageHandle, x: u32, y: u32, w: u32, h: u32, data: &[u8], row_bytes: usize) {
        self.0.image_append_a8(handle, x, y, w, h, data, row_bytes);
    }

    fn release_a8(&mut self, handle: ImageHandle) {
        self.0.image_release(handle);
    }
}

/// The app plays none, and most Macs have none.
struct NoHaptics;

impl Haptics for NoHaptics {
    fn play(&self, _pattern: HapticPattern) {}
}

struct Window {
    app: OperatorApp,
    update: UpdateContext,
    renderer: MetalRenderer,
    frames: u64,
    target_ns: u64,
}

thread_local! {
    /// The main thread owns the app; AppKit calls everything below there.
    static WINDOW: RefCell<Option<Window>> = const { RefCell::new(None) };
}

fn with<T>(use_it: impl FnOnce(&mut Window) -> T) -> Option<T> {
    WINDOW.with(|window| window.try_borrow_mut().ok()?.as_mut().map(use_it))
}

fn send(event: AppEvent) {
    with(|window| window.app.event(event, &mut window.update));
}

/// The bundled program, or another one: `PRODIGY_MOTHERSHIP` names it for one
/// run, and `defaults write io.prodigy.operator mothership PATH` for good. A
/// script there can run the Mothership of a computer that owns other clusters.
fn mothership() -> Option<PathBuf> {
    let beside = || Some(std::env::current_exe().ok()?.parent()?.join("mothership"));
    let named = std::env::var_os("PRODIGY_MOTHERSHIP").or_else(|| setting("mothership").map(Into::into));
    named.map(PathBuf::from).or_else(beside).filter(|program| program.is_file())
}

/// Draws one frame into `drawable`. Returns 1 to draw again at once, 0 to
/// rest, or -1 if the frame failed.
///
/// # Safety
/// `drawable` is a live CAMetalDrawable of `w` by `h` pixels.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn prodigy_mac_frame(drawable: *mut c_void, w: u32, h: u32, scale: f32, now_ns: u64, target_ns: u64) -> c_int {
    with(|window| {
        let Window { app, renderer, frames, target_ns: last, .. } = window;
        if renderer.resize(w, h, scale).is_err() {
            return -1;
        }
        *frames += 1;
        let context = FrameContext {
            frame_id: *frames,
            timestamp_ns: now_ns,
            target_timestamp_ns: target_ns,
            dt_ns: target_ns.saturating_sub(*last),
            viewport: RectF::new(0.0, 0.0, w as f32 / scale, h as f32 / scale),
            scale,
        };
        *last = target_ns;
        let demand = app.prepare_frame(context, &mut Upload(renderer));
        let Some(frame) = app.prepared_frame() else { return 0 };
        if unsafe { renderer.prepare_present_drawable(drawable) }.is_err() {
            return -1;
        }
        // No damage rectangles means the whole frame.
        let token = renderer.begin_frame(&FrameTarget, Some(&Damage { rects: frame.damage.to_vec() }));
        renderer.encode_pass(frame.draw_list);
        if renderer.submit(token).is_err() {
            renderer.cancel_present_drawable();
            return -1;
        }
        c_int::from(matches!(demand, FrameDemand::NextVsync))
    })
    .unwrap_or(-1)
}

#[unsafe(no_mangle)]
pub extern "C" fn prodigy_mac_resized(w: u32, h: u32, scale: f32, top: f32) {
    let safe = Insets { left: 0.0, top, right: 0.0, bottom: 0.0 };
    send(AppEvent::Window(WindowEvent::Resized { w, h, scale, safe }));
}

/// `phase` is 0 down, 1 moved, 2 up.
#[unsafe(no_mangle)]
pub extern "C" fn prodigy_mac_mouse(phase: c_int, x: f32, y: f32, now_ns: u64) {
    let phase = match phase {
        0 => TouchPhase::Start,
        1 => TouchPhase::Move,
        _ => TouchPhase::End,
    };
    let touch = TouchEvent { id: TouchId(1), phase, timestamp_ns: now_ns, x, y, pressure: None, tilt: None, device: PointerDevice::Mouse };
    send(AppEvent::Input(InputEvent::Touch(touch)));
}

#[unsafe(no_mangle)]
pub extern "C" fn prodigy_mac_scroll(x: f32, y: f32, dx: f32, dy: f32) {
    let pointer = PointerEvent { x, y, dx, dy, buttons: MouseButtons::default(), modifiers: Modifiers::empty() };
    send(AppEvent::Input(InputEvent::Pointer(pointer)));
}

/// `code` is 1 Escape, 2 Backspace, or 0 with the text that was typed.
///
/// # Safety
/// `text` is a C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn prodigy_mac_key(code: c_int, text: *const c_char) {
    let code = match code {
        1 => KeyCode::Escape,
        2 => KeyCode::Backspace,
        _ => KeyCode::Unknown,
    };
    let chars = Some(unsafe { CStr::from_ptr(text) }.to_string_lossy().into_owned());
    send(AppEvent::Input(InputEvent::Key(KeyEvent { code, chars, repeat: false, modifiers: Modifiers::empty() })));
}

#[unsafe(no_mangle)]
pub extern "C" fn prodigy_mac_front(front: c_int) {
    send(AppEvent::Lifecycle(if front != 0 { Lifecycle::WillEnterForeground } else { Lifecycle::DidEnterBackground }));
}

/// AppKit is up: makes the renderer and the app. Returns 0 if it could.
#[unsafe(no_mangle)]
pub extern "C" fn prodigy_mac_start() -> c_int {
    let Ok(renderer) = MetalRenderer::new_with_config(MetalRendererConfig::visible_host()) else { return -1 };
    let wake = || unsafe { prodigy_window_wake() };
    let host = AppleHost { wake, scan: || unsafe { prodigy_window_ask_link() }, mothership: mothership() };
    let mut app = OperatorApp::new(Arc::new(host));
    app.load_fonts();
    let update = UpdateContext { post_task: Box::new(|task| task()), timers: Timers, haptics: Box::new(NoHaptics) };
    WINDOW.with(|window| *window.borrow_mut() = Some(Window { app, update, renderer, frames: 0, target_ns: 0 }));
    0
}

fn main() {
    std::process::exit(unsafe { prodigy_window_run() });
}
