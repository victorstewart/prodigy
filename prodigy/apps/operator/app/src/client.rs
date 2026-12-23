//! The secure connection to a cluster: Prodigy's own client library
//! (prodigy/apps/operator/client/operator.client.h).

use std::ffi::{CStr, CString, c_char, c_int};
use std::ptr::NonNull;

#[repr(C)]
struct RawPeer {
    kind: u32,
    cluster: [u8; 16],
    cluster_key: [u8; 32],
    identity: [u8; 16],
    secret: [u8; 32],
    private_key: [u8; 32],
    addresses: *const c_char,
}

#[repr(C)]
struct RawSession {
    _opaque: [u8; 0],
}

unsafe extern "C" {
    fn prodigy_operator_generate_key(private_key: *mut u8, public_key: *mut u8) -> c_int;
    fn prodigy_operator_code(peer: *const RawPeer, code: *mut u32) -> c_int;
    fn prodigy_operator_connect(peer: *const RawPeer, failure: *mut *mut c_char) -> *mut RawSession;
    fn prodigy_operator_call(
        session: *mut RawSession,
        question: *const c_char,
        text: *const c_char,
        number: i64,
        operation: *const c_char,
    ) -> *mut c_char;
    fn prodigy_operator_close(session: *mut RawSession);
    fn prodigy_operator_free(text: *mut c_char);
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Device = 1,
    Enrollment = 2,
}

/// Who connects, and to which cluster.
#[derive(Clone)]
pub struct Peer {
    pub kind: Kind,
    pub cluster: [u8; 16],
    pub cluster_key: [u8; 32],
    pub identity: [u8; 16],
    pub secret: [u8; 32],
    pub private_key: [u8; 32],
    pub addresses: String,
}

impl Peer {
    fn with_raw<T>(&self, use_raw: impl FnOnce(&RawPeer) -> T) -> Option<T> {
        let addresses = CString::new(self.addresses.as_str()).ok()?;
        Some(use_raw(&RawPeer {
            kind: self.kind as u32,
            cluster: self.cluster,
            cluster_key: self.cluster_key,
            identity: self.identity,
            secret: self.secret,
            private_key: self.private_key,
            addresses: addresses.as_ptr(),
        }))
    }

    /// The six digits to compare with the approving administrator's.
    pub fn code(&self) -> Option<u32> {
        let mut code = 0;
        let ok = self.with_raw(|raw| unsafe { prodigy_operator_code(raw, &mut code) })?;
        (ok == 1).then_some(code)
    }
}

pub fn generate_key() -> Option<[u8; 32]> {
    let (mut private_key, mut public_key) = ([0u8; 32], [0u8; 32]);
    let ok = unsafe { prodigy_operator_generate_key(private_key.as_mut_ptr(), public_key.as_mut_ptr()) };
    (ok == 1).then_some(private_key)
}

fn take(text: *mut c_char) -> String {
    if text.is_null() {
        return String::new();
    }
    let out = unsafe { CStr::from_ptr(text) }.to_string_lossy().into_owned();
    unsafe { prodigy_operator_free(text) };
    out
}

/// Why a question has no answer. After `lost` the session is over, and an
/// operation may or may not have happened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
    pub why: String,
    pub lost: bool,
}

pub struct Session(NonNull<RawSession>);

// One thread uses a session at a time; it holds no thread-local state.
unsafe impl Send for Session {}

impl Session {
    pub fn connect(peer: &Peer) -> Result<Self, String> {
        let mut failure = std::ptr::null_mut();
        let session = peer
            .with_raw(|raw| unsafe { prodigy_operator_connect(raw, &mut failure) })
            .unwrap_or(std::ptr::null_mut());
        let why = take(failure);
        NonNull::new(session).map(Self).ok_or(why)
    }

    pub fn ask<T: serde::de::DeserializeOwned>(&mut self, question: &str) -> Result<T, Failure> {
        self.call(question, "", 0, "")
    }

    pub fn call<T: serde::de::DeserializeOwned>(
        &mut self,
        question: &str,
        text: &str,
        number: i64,
        operation: &str,
    ) -> Result<T, Failure> {
        #[derive(serde::Deserialize)]
        struct Outcome {
            ok: bool,
            #[serde(default)]
            failure: String,
            #[serde(default)]
            lost: bool,
        }
        let unusable = || Failure { why: "The answer could not be read".into(), lost: true };
        let argument = |value: &str| CString::new(value).map_err(|_| Failure { why: "Invalid request".into(), lost: false });
        let (question, text, operation) = (argument(question)?, argument(text)?, argument(operation)?);
        let answer = take(unsafe {
            prodigy_operator_call(self.0.as_ptr(), question.as_ptr(), text.as_ptr(), number, operation.as_ptr())
        });
        let outcome: Outcome = serde_json::from_str(&answer).map_err(|_| unusable())?;
        if !outcome.ok {
            return Err(Failure { why: outcome.failure, lost: outcome.lost });
        }
        serde_json::from_str(&answer).map_err(|_| unusable())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        unsafe { prodigy_operator_close(self.0.as_ptr()) };
    }
}
