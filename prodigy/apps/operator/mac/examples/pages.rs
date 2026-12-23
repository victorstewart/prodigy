//! Draws the Mac app's pages to PNG files without a window, for looking at
//! them against the practice cluster. Its key and settings stay in memory.
//!
//!   pages WIDTHxHEIGHT light|dark LINK|- STEP...
//!
//! Steps: `wait:SECONDS`, `click:X,Y`, `type:TEXT`, `scroll:X,Y,DOWN`,
//! `answer:ONE|TWO` for the next form, and `shot:FILE`.
#![cfg(target_os = "macos")]

use oxide_platform_api::{
    App, AppEvent, FrameContext, HapticPattern, Haptics, InputEvent, KeyCode, KeyEvent, Modifiers, MouseButtons, PointerDevice,
    PointerEvent, Timers, TouchEvent, TouchId, TouchPhase, UpdateContext, WindowEvent,
};
use oxide_renderer_api::{Damage, FrameTarget, ImageHandle, Insets, RectF, Renderer, RuntimeImageUploader};
use oxide_renderer_metal::{MetalRenderer, MetalRendererConfig};
use prodigy_operator_app::apple::AppleHost;
use prodigy_operator_app::{Answered, Confirmed, Form, Host, Note, OperatorApp};
use std::collections::{HashMap, VecDeque};
use std::ffi::{c_char, c_void};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

// AppleHost names these; the practice host never calls them.
#[unsafe(no_mangle)]
extern "C" fn prodigy_ask(_form: *const c_char, _owner: *mut c_void, _done: *const c_void) {}
#[unsafe(no_mangle)]
extern "C" fn prodigy_copy(_text: *const c_char) {}

#[derive(Default)]
struct Kept {
    texts: HashMap<String, String>,
    keys: HashMap<String, Vec<u8>>,
    links: VecDeque<String>,
    answers: VecDeque<Vec<String>>,
}

struct Practice {
    apple: AppleHost,
    dark: bool,
    kept: Mutex<Kept>,
}

impl Practice {
    fn kept(&self) -> std::sync::MutexGuard<'_, Kept> {
        self.kept.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Host for Practice {
    fn wake(&self) {}
    fn load(&self, name: &str) -> Option<String> {
        self.kept().texts.get(name).cloned()
    }
    fn save(&self, name: &str, text: &str) {
        self.kept().texts.insert(name.into(), text.into());
    }
    fn store_key(&self, name: &str, key: &[u8]) -> Result<(), String> {
        self.kept().keys.insert(name.into(), key.into());
        Ok(())
    }
    fn load_key(&self, name: &str) -> Result<Vec<u8>, String> {
        self.kept().keys.get(name).cloned().ok_or_else(|| "No key".into())
    }
    fn delete_key(&self, name: &str) {
        self.kept().keys.remove(name);
    }
    fn device_name(&self) -> String {
        "Practice Mac".into()
    }
    fn device_kind(&self) -> &'static str {
        "Mac"
    }
    fn notify(&self, note: &Note) {
        println!("notification: {} / {}", note.title, note.text);
    }
    fn fonts(&self) -> [Option<Vec<u8>>; 2] {
        self.apple.fonts()
    }
    fn dark(&self) -> bool {
        self.dark
    }
    fn scan(&self) {}
    fn take_link(&self) -> Option<String> {
        self.kept().links.pop_front()
    }
    fn connected(&self) {}
    fn asks_face(&self) -> bool {
        false
    }
    fn confirm(&self, reason: &str, done: Confirmed) {
        println!("confirmed: {reason}");
        done(Ok(()));
    }
    fn mothership(&self) -> Option<PathBuf> {
        std::env::var_os("PRODIGY_MOTHERSHIP").map(PathBuf::from)
    }
    fn ask(&self, form: &Form, done: Answered) {
        println!("asked: {} ({})", form.title, form.fields.iter().map(|field| field.label.as_str()).collect::<Vec<_>>().join(", "));
        let answers = self.kept().answers.pop_front();
        done(answers);
    }
}

struct Upload<'a>(&'a mut MetalRenderer);

impl RuntimeImageUploader for Upload<'_> {
    fn create_a8(&mut self, w: u32, h: u32, data: &[u8], row_bytes: usize) -> ImageHandle {
        self.0.image_create_a8(w, h, data, row_bytes)
    }
    fn update_a8(&mut self, handle: ImageHandle, x: u32, y: u32, w: u32, h: u32, data: &[u8], row_bytes: usize) {
        self.0.image_update_a8(handle, x, y, w, h, data, row_bytes);
    }
    fn release_a8(&mut self, handle: ImageHandle) {
        self.0.image_release(handle);
    }
}

struct NoHaptics;
impl Haptics for NoHaptics {
    fn play(&self, _pattern: HapticPattern) {}
}

struct Stage {
    app: OperatorApp,
    renderer: MetalRenderer,
    update: UpdateContext,
    size: (u32, u32),
    began: Instant,
    frames: u64,
}

const SCALE: f32 = 2.0;

impl Stage {
    fn frame(&mut self) {
        self.frames += 1;
        let now = self.began.elapsed().as_nanos() as u64;
        let (w, h) = self.size;
        let context = FrameContext {
            frame_id: self.frames,
            timestamp_ns: now,
            target_timestamp_ns: now,
            dt_ns: 16_000_000,
            viewport: RectF::new(0.0, 0.0, w as f32, h as f32),
            scale: SCALE,
        };
        self.app.prepare_frame(context, &mut Upload(&mut self.renderer));
        if let Some(frame) = self.app.prepared_frame() {
            let token = self.renderer.begin_frame(&FrameTarget, Some(&Damage { rects: Vec::new() }));
            self.renderer.encode_pass(frame.draw_list);
            self.renderer.submit(token).expect("the frame draws");
        }
    }

    fn play(&mut self, seconds: f32) {
        let until = Instant::now() + Duration::from_secs_f32(seconds);
        while Instant::now() < until {
            self.frame();
            std::thread::sleep(Duration::from_millis(30));
        }
    }

    fn send(&mut self, event: InputEvent) {
        self.app.event(AppEvent::Input(event), &mut self.update);
    }

    fn click(&mut self, x: f32, y: f32) {
        for phase in [TouchPhase::Start, TouchPhase::End] {
            let timestamp_ns = self.began.elapsed().as_nanos() as u64;
            self.send(InputEvent::Touch(TouchEvent { id: TouchId(1), phase, timestamp_ns, x, y, pressure: None, tilt: None, device: PointerDevice::Mouse }));
        }
        self.play(0.7);
    }

    fn shot(&mut self, path: &str) {
        self.frame();
        let (w, h, mut pixels) = self.renderer.readback_bgra8().expect("the frame reads back");
        for pixel in pixels.chunks_exact_mut(4) {
            pixel.swap(0, 2);
        }
        let file = std::fs::File::create(path).expect("the picture can be written");
        let mut encoder = png::Encoder::new(file, w, h);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.write_header().and_then(|mut writer| writer.write_image_data(&pixels)).expect("the picture can be written");
    }
}

fn numbers(text: &str) -> Vec<f32> {
    text.split([',', 'x']).map(|number| number.parse().expect("a number")).collect()
}

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [size, look, link, steps @ ..] = arguments.as_slice() else { panic!("pages WIDTHxHEIGHT light|dark LINK|- STEP...") };
    let size = numbers(size);
    let size = (size[0] as u32, size[1] as u32);
    let host = Arc::new(Practice { apple: AppleHost { wake: || {}, scan: || {}, mothership: None }, dark: look == "dark", kept: Mutex::default() });
    if link != "-" {
        host.kept().links.push_back(link.clone());
    }
    let mut renderer = MetalRenderer::new_with_config(MetalRendererConfig::default()).expect("Metal");
    renderer.resize(size.0 * 2, size.1 * 2, SCALE).expect("a size");
    let mut app = OperatorApp::new(Arc::clone(&host) as Arc<dyn Host>);
    app.load_fonts();
    let update = UpdateContext { post_task: Box::new(|task| task()), timers: Timers, haptics: Box::new(NoHaptics) };
    let mut stage = Stage { app, renderer, update, size, began: Instant::now(), frames: 0 };
    let safe = Insets { left: 0.0, top: 28.0, right: 0.0, bottom: 0.0 };
    stage.app.event(AppEvent::Window(WindowEvent::Resized { w: size.0 * 2, h: size.1 * 2, scale: SCALE, safe }), &mut stage.update);
    for step in steps {
        let (name, value) = step.split_once(':').expect("a step");
        match name {
            "wait" => stage.play(numbers(value)[0]),
            "click" => stage.click(numbers(value)[0], numbers(value)[1]),
            "type" => {
                let chars = Some(value.to_owned());
                stage.send(InputEvent::Key(KeyEvent { code: KeyCode::Unknown, chars, repeat: false, modifiers: Modifiers::empty() }));
            }
            "scroll" => {
                let at = numbers(value);
                stage.send(InputEvent::Pointer(PointerEvent { x: at[0], y: at[1], dx: 0.0, dy: -at[2], buttons: MouseButtons::default(), modifiers: Modifiers::empty() }));
            }
            "answer" => host.kept().answers.push_back(value.split('|').map(str::to_owned).collect()),
            "shot" => stage.shot(value),
            _ => panic!("no step {name}"),
        }
    }
}
