//! [`Host`] on iPhone, iPad and Mac, over `apple/system.m`.

use crate::{Confirmed, Host, Note};
#[cfg(target_os = "macos")]
use crate::{Answered, Field, FieldKind, Form};
use std::collections::VecDeque;
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::sync::{Mutex, PoisonError};

unsafe extern "C" {
    fn prodigy_key_store(name: *const c_char, bytes: *const u8, length: usize) -> *mut c_char;
    fn prodigy_key_load(name: *const c_char, length: *mut usize, failure: *mut *mut c_char) -> *mut u8;
    fn prodigy_key_delete(name: *const c_char);
    fn prodigy_setting_load(name: *const c_char) -> *mut c_char;
    fn prodigy_setting_save(name: *const c_char, text: *const c_char);
    fn prodigy_device_name() -> *mut c_char;
    fn prodigy_device_kind() -> c_int;
    fn prodigy_dark() -> c_int;
    fn prodigy_font(fixed: c_int, length: *mut usize) -> *mut u8;
    fn prodigy_notifications_allow();
    fn prodigy_notify(name: *const c_char, title: *const c_char, text: *const c_char);
    fn prodigy_asks_face() -> c_int;
    fn prodigy_confirm(reason: *const c_char, owner: *mut c_void, done: unsafe extern "C" fn(*mut c_void, *const c_char));
}

static LINKS: Mutex<VecDeque<String>> = Mutex::new(VecDeque::new());

/// Queues a scanned or opened link. The caller then asks for a frame.
///
/// # Safety
/// `text` is a C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn prodigy_opened_link(text: *const c_char) {
    let link = unsafe { CStr::from_ptr(text) }.to_string_lossy().into_owned();
    LINKS.lock().unwrap_or_else(PoisonError::into_inner).push_back(link);
}

fn c(text: &str) -> CString {
    CString::new(text.replace('\0', "")).unwrap_or_default()
}

fn take_text(text: *mut c_char) -> Option<String> {
    if text.is_null() {
        return None;
    }
    let out = unsafe { CStr::from_ptr(text) }.to_string_lossy().into_owned();
    unsafe { libc::free(text.cast()) };
    Some(out)
}

fn take_bytes(bytes: *mut u8, length: usize) -> Option<Vec<u8>> {
    if bytes.is_null() {
        return None;
    }
    let out = unsafe { std::slice::from_raw_parts(bytes, length) }.to_vec();
    unsafe { libc::free(bytes.cast()) };
    Some(out)
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn prodigy_ask(form: *const c_char, owner: *mut c_void, done: unsafe extern "C" fn(*mut c_void, *const c_char));
    fn prodigy_copy(text: *const c_char);
}

#[cfg(target_os = "macos")]
fn form_json(form: &Form) -> String {
    let field = |field: &Field| {
        let (kind, choices) = match &field.kind {
            FieldKind::Line => ("line", &[][..]),
            FieldKind::Long => ("long", &[][..]),
            FieldKind::File => ("file", &[][..]),
            FieldKind::Choice(choices) => ("choice", choices.as_slice()),
        };
        serde_json::json!({"label": field.label, "kind": kind, "value": field.value, "optional": field.optional, "choices": choices})
    };
    let fields: Vec<_> = form.fields.iter().map(field).collect();
    serde_json::json!({"title": form.title, "text": form.text, "verb": form.verb, "grave": form.grave, "fields": fields}).to_string()
}

/// One of the app's settings, for a host that needs it before the app runs.
pub fn setting(name: &str) -> Option<String> {
    take_text(unsafe { prodigy_setting_load(c(name).as_ptr()) })
}

pub struct AppleHost {
    /// Asks the platform's window for a frame, from any thread.
    pub wake: fn(),
    pub scan: fn(),
    pub mothership: Option<std::path::PathBuf>,
}

impl Host for AppleHost {
    fn wake(&self) {
        (self.wake)();
    }

    fn load(&self, name: &str) -> Option<String> {
        setting(name)
    }

    fn save(&self, name: &str, text: &str) {
        unsafe { prodigy_setting_save(c(name).as_ptr(), c(text).as_ptr()) };
    }

    fn store_key(&self, name: &str, key: &[u8]) -> Result<(), String> {
        take_text(unsafe { prodigy_key_store(c(name).as_ptr(), key.as_ptr(), key.len()) }).map_or(Ok(()), Err)
    }

    fn load_key(&self, name: &str) -> Result<Vec<u8>, String> {
        let (mut length, mut failure) = (0, std::ptr::null_mut());
        let bytes = unsafe { prodigy_key_load(c(name).as_ptr(), &mut length, &mut failure) };
        let why = take_text(failure).unwrap_or_default();
        take_bytes(bytes, length).ok_or(why)
    }

    fn delete_key(&self, name: &str) {
        unsafe { prodigy_key_delete(c(name).as_ptr()) };
    }

    fn device_name(&self) -> String {
        take_text(unsafe { prodigy_device_name() }).unwrap_or_default()
    }

    fn device_kind(&self) -> &'static str {
        match unsafe { prodigy_device_kind() } {
            0 => "iPhone",
            1 => "iPad",
            _ => "Mac",
        }
    }

    fn notify(&self, note: &Note) {
        unsafe { prodigy_notify(c(&note.id).as_ptr(), c(&note.title).as_ptr(), c(&note.text).as_ptr()) };
    }

    fn fonts(&self) -> [Option<Vec<u8>>; 2] {
        [0, 1].map(|fixed| {
            let mut length = 0;
            let bytes = unsafe { prodigy_font(fixed, &mut length) };
            take_bytes(bytes, length)
        })
    }

    fn dark(&self) -> bool {
        unsafe { prodigy_dark() != 0 }
    }

    fn scan(&self) {
        (self.scan)();
    }

    fn take_link(&self) -> Option<String> {
        LINKS.lock().unwrap_or_else(PoisonError::into_inner).pop_front()
    }

    fn connected(&self) {
        unsafe { prodigy_notifications_allow() };
    }

    fn asks_face(&self) -> bool {
        unsafe { prodigy_asks_face() != 0 }
    }

    fn confirm(&self, reason: &str, done: Confirmed) {
        unsafe extern "C" fn finish(owner: *mut c_void, failure: *const c_char) {
            let done = unsafe { Box::from_raw(owner.cast::<Confirmed>()) };
            let words = |text| unsafe { CStr::from_ptr(text) }.to_string_lossy().into_owned();
            done(if failure.is_null() { Ok(()) } else { Err(words(failure)) });
        }
        let owner = Box::into_raw(Box::new(done));
        unsafe { prodigy_confirm(c(reason).as_ptr(), owner.cast(), finish) };
    }

    fn mothership(&self) -> Option<std::path::PathBuf> {
        self.mothership.clone()
    }

    #[cfg(target_os = "macos")]
    fn ask(&self, form: &Form, done: Answered) {
        unsafe extern "C" fn finish(owner: *mut c_void, answers: *const c_char) {
            let done = unsafe { Box::from_raw(owner.cast::<Answered>()) };
            let read = |text| serde_json::from_slice(unsafe { CStr::from_ptr(text) }.to_bytes()).ok();
            done(if answers.is_null() { None } else { read(answers) });
        }
        let owner = Box::into_raw(Box::new(done));
        unsafe { prodigy_ask(c(&form_json(form)).as_ptr(), owner.cast(), finish) };
    }

    #[cfg(target_os = "macos")]
    fn copy(&self, text: &str) {
        unsafe { prodigy_copy(c(text).as_ptr()) };
    }
}
