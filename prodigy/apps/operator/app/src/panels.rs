//! Reads the panels that applications add: which there are, and their files
//! and data. It has its own connection, so a large file never delays the rest
//! of the app, and a cluster that does not know panels only closes this one.

use crate::client::{Peer, Session};
use crate::model::{Panel, PanelList};
use crate::worker::State;
use crate::{Host, Page};
use oxide_renderer_api::RectF;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const LIST_EVERY: Duration = Duration::from_secs(5);
/// How long to leave a cluster alone that closed on the question.
const UNKNOWN_FOR: Duration = Duration::from_secs(60);

pub struct File {
    /// As in HTTP.
    pub status: u16,
    pub bytes: Vec<u8>,
}

pub type Read = Box<dyn FnOnce(Result<File, String>) + Send>;

pub enum Ask {
    /// The cluster this device is connected to now, sent on every connect;
    /// none when the person leaves it or chooses another.
    Cluster(Option<Box<Peer>>),
    Front(bool),
    Read { application: u16, target: String, done: Read },
}

/// Where an open panel goes, and which one it is.
#[derive(Clone, Debug, PartialEq)]
pub struct Place {
    pub url: String,
    /// Grows when the panel must load again.
    pub load: u64,
    pub area: RectF,
    /// False while something is drawn over it.
    pub shown: bool,
    pub dark: bool,
}

/// The page's own origin: nothing is shared between two applications, or
/// between the same one in two clusters.
pub fn url(cluster: &[u8; 16], panel: &Panel) -> String {
    format!("panel://a{}-{}{}", panel.application, crate::worker::hex(&cluster[..8]), panel.path)
}

/// The application and target that `url` names.
pub fn parse(url: &str) -> Option<(u16, String)> {
    let rest = url.strip_prefix("panel://a")?;
    let (host, path) = rest.split_at(rest.find('/')?);
    let application = host.split_once('-')?.0.parse().ok()?;
    let target = path.split('#').next().unwrap_or(path);
    Some((application, target.to_owned()))
}

/// What the system's web view needs to know about a file.
pub fn mime(target: &str) -> &'static str {
    let path = target.split('?').next().unwrap_or(target);
    let name = path.rsplit('/').next().unwrap_or(path);
    match name.rsplit_once('.').map(|(_, kind)| kind) {
        Some("html") => "text/html",
        None if name.is_empty() => "text/html",
        Some("js" | "mjs") => "text/javascript",
        Some("wasm") => "application/wasm",
        Some("css") => "text/css",
        Some("json") => "application/json",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("woff2") => "font/woff2",
        _ => "application/octet-stream",
    }
}

pub fn start(host: Arc<dyn Host>, state: Arc<Mutex<State>>) -> Sender<Ask> {
    let (asks, inbox) = channel();
    let runner = Runner { host, state, peer: None, session: None, front: true, list_at: Instant::now() };
    let _ = std::thread::Builder::new().name("panels".into()).stack_size(4 << 20).spawn(move || runner.run(&inbox));
    asks
}

struct Runner {
    host: Arc<dyn Host>,
    state: Arc<Mutex<State>>,
    peer: Option<Box<Peer>>,
    session: Option<Session>,
    front: bool,
    list_at: Instant,
}

impl Runner {
    fn run(mut self, inbox: &Receiver<Ask>) {
        loop {
            let waiting = self.front && self.peer.is_some();
            if waiting && Instant::now() >= self.list_at {
                self.list();
            }
            let wait = if waiting { self.list_at.saturating_duration_since(Instant::now()) } else { Duration::from_secs(3600) };
            match inbox.recv_timeout(wait) {
                Ok(Ask::Cluster(peer)) => {
                    // A new connection to the same cluster keeps its panels,
                    // and the open one, until the cluster answers again.
                    let left = peer.is_none();
                    (self.peer, self.session) = (peer, None);
                    self.list_at = Instant::now();
                    if left {
                        self.found(Vec::new());
                    }
                }
                Ok(Ask::Front(front)) => {
                    self.front = front;
                    self.list_at = Instant::now();
                    if !front {
                        self.session = None;
                    }
                }
                Ok(Ask::Read { application, target, done }) => done(self.read(application, &target)),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
        }
    }

    fn session(&mut self) -> Result<&mut Session, String> {
        if self.session.is_none() {
            let peer = self.peer.as_ref().ok_or("Not connected")?;
            self.session = Some(Session::connect(peer)?);
        }
        self.session.as_mut().ok_or_else(|| "Not connected".into())
    }

    fn found(&self, panels: Vec<Panel>) {
        let mut state = self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.live.panels != panels {
            state.live.panels = panels;
            drop(state);
            self.host.wake();
        }
    }

    fn list(&mut self) {
        self.list_at = Instant::now() + LIST_EVERY;
        let kept = self.session.is_some();
        let answer = self.session().map(|session| session.ask::<PanelList>("panels"));
        match answer {
            Ok(Ok(list)) => self.found(list.panels),
            Ok(Err(failure)) if failure.lost => {
                self.session = None;
                // A connection made just for this question and closed on it.
                if !kept {
                    self.list_at = Instant::now() + UNKNOWN_FOR;
                    self.found(Vec::new());
                }
            }
            Ok(Err(_)) | Err(_) => {}
        }
    }

    fn read(&mut self, application: u16, target: &str) -> Result<File, String> {
        let kept = self.session.is_some();
        let first = self.session()?.read_panel(application, target);
        match first {
            Err(failure) if failure.lost => {
                self.session = None;
                // An idle connection may have ended without a word.
                if !kept {
                    return Err(failure.why);
                }
                let again = self.session()?.read_panel(application, target);
                again.map_err(|failure| {
                    if failure.lost {
                        self.session = None;
                    }
                    failure.why
                })
            }
            answer => answer.map_err(|failure| failure.why),
        }
    }
}

/// The open panel, if the page shows one and the cluster still has it.
pub fn open<'a>(page: Page, chosen: Option<&(u16, String)>, panels: &'a [Panel]) -> Option<&'a Panel> {
    let (application, path) = chosen.filter(|_| page == Page::Panel)?;
    panels.iter().find(|panel| panel.application == *application && panel.path == *path)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn urls_name_their_application_and_target() {
        let panel = Panel { application: 7, deployment: 1, title: "Globe".into(), path: "/globe/".into() };
        let made = url(&[0xab; 16], &panel);
        assert_eq!(made, "panel://a7-abababababababab/globe/");
        assert_eq!(parse(&made), Some((7, "/globe/".into())));
        assert_eq!(parse("panel://a7-ab/globe/data?hours=24#x"), Some((7, "/globe/data?hours=24".into())));
        for bad in ["https://a7-ab/", "panel://a7-ab", "panel://a70000-ab/", "panel://7-ab/", "panel://a7/x"] {
            assert_eq!(parse(bad), None, "{bad}");
        }
        assert_eq!(mime("/globe/"), "text/html");
        assert_eq!(mime("/a.b/app.wasm?v=1.js"), "application/wasm");
        assert_eq!(mime("/a.b/data"), "application/octet-stream");
    }

    #[derive(Default)]
    pub(crate) struct Quiet(Mutex<std::collections::HashMap<String, String>>);

    impl Host for Quiet {
        fn wake(&self) {}
        fn load(&self, name: &str) -> Option<String> {
            self.0.lock().unwrap().get(name).cloned()
        }
        fn save(&self, name: &str, text: &str) {
            self.0.lock().unwrap().insert(name.into(), text.into());
        }
        fn store_key(&self, name: &str, key: &[u8]) -> Result<(), String> {
            self.save(name, &crate::worker::hex(key));
            Ok(())
        }
        fn load_key(&self, name: &str) -> Result<Vec<u8>, String> {
            self.load(name).map(String::into_bytes).ok_or("No key".into())
        }
        fn delete_key(&self, name: &str) {
            self.0.lock().unwrap().remove(name);
        }
        fn device_name(&self) -> String {
            String::new()
        }
        fn device_kind(&self) -> &'static str {
            "Mac"
        }
        fn notify(&self, _note: &crate::Note) {}
        fn fonts(&self) -> [Option<Vec<u8>>; 2] {
            [None, None]
        }
        fn dark(&self) -> bool {
            false
        }
        fn scan(&self) {}
        fn take_link(&self) -> Option<String> {
            None
        }
        fn connected(&self) {}
        fn asks_face(&self) -> bool {
            false
        }
        fn confirm(&self, _reason: &str, _done: crate::Confirmed) {}
    }

    #[test]
    fn a_new_connection_keeps_the_panels_and_another_cluster_does_not() {
        let state = Arc::new(Mutex::new(State::default()));
        let panels = vec![Panel { application: 7, deployment: 1, title: "Globe".into(), path: "/globe/".into() }];
        state.lock().unwrap().live.panels = panels.clone();
        let asks = start(Arc::new(Quiet::default()), state.clone());
        let after = |ask: Ask| {
            asks.send(ask).unwrap();
            // The answer to a read says that the ask before it was handled.
            let (done, answered) = channel();
            let read = Ask::Read { application: 7, target: "/globe/".into(), done: Box::new(move |_| done.send(()).unwrap()) };
            asks.send(read).unwrap();
            answered.recv().unwrap();
            state.lock().unwrap().live.panels.clone()
        };
        // Nowhere to connect to, so no list can arrive.
        let peer = Peer {
            kind: crate::client::Kind::Device,
            cluster: [1; 16],
            cluster_key: [2; 32],
            identity: [3; 16],
            secret: [0; 32],
            private_key: [4; 32],
            addresses: String::new(),
        };
        assert_eq!(after(Ask::Cluster(Some(Box::new(peer)))), panels);
        assert_eq!(after(Ask::Cluster(None)), []);
    }

    #[test]
    fn a_panel_closes_with_its_application() {
        let panels = vec![Panel { application: 7, deployment: 1, title: "Globe".into(), path: "/globe/".into() }];
        let chosen = (7, "/globe/".to_owned());
        assert!(open(Page::Panel, Some(&chosen), &panels).is_some());
        assert!(open(Page::Apps, Some(&chosen), &panels).is_none());
        assert!(open(Page::Panel, Some(&chosen), &[]).is_none());
    }
}
