//! Talks to the cluster on its own thread, so the screens never wait for it.
//!
//! It asks only while the app is in front: the cluster gathers live load for as
//! long as a device keeps asking and no longer.

use crate::client::{self, Failure, Kind, Peer, Session};
use crate::link::Invitation;
use crate::panels::{self, Ask};
use crate::model::{Access, AppColors, Budgets, Issue, Issues, Load, Metrics, Report, Totals};
use crate::{Host, Note};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Charts show this much, one point for each answer.
pub const HISTORY: Duration = Duration::from_secs(180);
const LOAD_EVERY: Duration = Duration::from_secs(2);
const REPORT_EVERY: Duration = Duration::from_secs(4);
/// How often a Mac whose window is closed still looks for new issues.
const QUIET_REPORT_EVERY: Duration = Duration::from_secs(30);
const DEVICES_EVERY: Duration = Duration::from_secs(2);
/// How long a budget change waits for a connection. Later it would surprise.
/// By the wall clock, which goes on while a phone sleeps.
const RAISE_WAIT_MS: i64 = 120_000;

pub fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| since.as_millis() as i64)
}

/// A cluster this device joined. Its private key is in the host's key store.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Saved {
    pub name: String,
    pub cluster: [u8; 16],
    pub cluster_key: [u8; 32],
    pub device: [u8; 16],
    pub addresses: String,
}

impl Saved {
    fn key_name(&self) -> String {
        format!("device-key-{}", hex(&self.device))
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Joining {
    pub cluster: String,
    pub code: Option<u32>,
    pub connected: bool,
    pub role: String,
    pub expires_at_ms: i64,
    pub failure: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Link {
    #[default]
    Connecting,
    Online,
    Lost(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Raise {
    Asking { schema: String, by: i64 },
    Done(u32),
    Failed(String),
}

pub type History = VecDeque<(Instant, f32)>;

/// What is known about the selected cluster.
#[derive(Default)]
pub struct Live {
    pub link: Link,
    pub role: String,
    pub device: String,
    pub report: Option<Report>,
    pub load: Option<Load>,
    pub colors: AppColors,
    pub totals: Totals,
    pub issues: Option<Vec<Issue>>,
    pub budgets: Vec<crate::model::Budget>,
    pub metrics: BTreeMap<u16, Metrics>,
    pub access: Option<Access>,
    /// What the deployed applications add to this app.
    pub panels: Vec<crate::model::Panel>,
    pub cpu: History,
    pub application_cpu: HashMap<u16, History>,
    pub raise: Option<Raise>,
    pub notice: String,
}

impl Live {
    pub fn operates(&self) -> bool {
        self.role == "operator" || self.administers()
    }

    pub fn administers(&self) -> bool {
        self.role == "admin"
    }
}

#[derive(Default)]
pub struct State {
    pub loaded: bool,
    pub clusters: Vec<Saved>,
    pub selected: usize,
    pub joining: Option<Joining>,
    pub live: Live,
    /// The person came back to a cluster whose budget change, given by schema
    /// and number, had no outcome when they left.
    pub returned: Option<(String, i64)>,
}

impl State {
    pub fn cluster(&self) -> Option<&Saved> {
        self.clusters.get(self.selected)
    }
}

pub enum Command {
    Front(bool),
    /// Connects now instead of at the next try.
    Retry,
    /// Forgets how the last budget change ended.
    ClearRaise,
    /// The owner did not confirm a change, so it was not made.
    Unconfirmed(String),
    Select(usize),
    Join(Box<Invitation>),
    CancelJoin,
    /// Forgets the selected cluster on this device.
    Leave,
    /// Changes the budget of `cluster`, which may no longer be the open one.
    Raise { cluster: [u8; 16], schema: String, by: i64 },
    WatchMetrics(bool),
    WatchDevices(bool),
    Invite(i64),
    Approve { id: String, code: u32 },
    Reject(String),
    Revoke(String),
}

pub struct Worker {
    pub commands: Sender<Command>,
    pub state: Arc<Mutex<State>>,
}

impl Worker {
    pub fn start(host: Arc<dyn Host>) -> Self {
        let (commands, inbox) = channel();
        let state = Arc::new(Mutex::new(State::default()));
        let shared = Arc::clone(&state);
        let stays = host.device_kind() == "Mac";
        let panels = panels::start(Arc::clone(&host), Arc::clone(&state));
        host.serve_panels(panels.clone());
        let run = move || Runner::new(host, shared, inbox, panels, stays).run();
        let _ = std::thread::Builder::new().name("cluster".into()).stack_size(4 << 20).spawn(run);
        Self { commands, state }
    }

    pub fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn send(&self, command: Command) {
        let _ = self.commands.send(command);
    }
}

const UNANSWERED: &str = "The cluster did not answer. Check the budget before you try again.";

struct Enrolling {
    peer: Peer,
    name: String,
    expires_at_ms: i64,
    session: Option<Session>,
    next: Instant,
}

struct Raising {
    schema: String,
    by: i64,
    operation: String,
    tries: u32,
    until_ms: i64,
}

impl Raising {
    fn asking(&self) -> Raise {
        Raise::Asking { schema: self.schema.clone(), by: self.by }
    }
}

struct Runner {
    host: Arc<dyn Host>,
    state: Arc<Mutex<State>>,
    inbox: Receiver<Command>,
    panels: Sender<Ask>,
    front: bool,
    /// Keeps looking for issues with no window open.
    stays: bool,
    session: Option<Session>,
    /// The unlocked key, so that a dropped connection comes back by itself.
    key: Option<([u8; 16], [u8; 32])>,
    retry_at: Instant,
    retries: u32,
    load_at: Instant,
    report_at: Instant,
    devices_at: Instant,
    metrics: bool,
    devices: bool,
    enrolling: Option<Enrolling>,
    /// Changes without an outcome, by cluster. Each waits while another is open.
    raising: HashMap<[u8; 16], Raising>,
    seen_issues: Option<HashSet<u64>>,
}

#[derive(Serialize, Deserialize, Default)]
struct Stored {
    clusters: Vec<Saved>,
    selected: usize,
}

fn operation_id() -> Option<String> {
    let mut bytes = client::generate_key()?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let text = hex(&bytes[..16]);
    Some(format!("{}-{}-{}-{}-{}", &text[..8], &text[8..12], &text[12..16], &text[16..20], &text[20..]))
}

/// A device's name as the cluster takes it: 1 to 64 bytes without control characters.
fn claimed_name(name: &str, kind: &str) -> String {
    let mut out = String::new();
    for letter in name.trim().chars().filter(|letter| !letter.is_control()) {
        if out.len() + letter.len_utf8() > 64 {
            break;
        }
        out.push(letter);
    }
    if out.is_empty() { kind.to_owned() } else { out }
}

fn remember(history: &mut History, now: Instant, value: f32) {
    history.push_back((now, value));
    while history.front().is_some_and(|(at, _)| now.duration_since(*at) > HISTORY) {
        history.pop_front();
    }
}

impl Runner {
    fn new(host: Arc<dyn Host>, state: Arc<Mutex<State>>, inbox: Receiver<Command>, panels: Sender<Ask>, stays: bool) -> Self {
        let now = Instant::now();
        Self {
            host,
            state,
            inbox,
            panels,
            front: true,
            stays,
            session: None,
            key: None,
            retry_at: now,
            retries: 0,
            load_at: now,
            report_at: now,
            devices_at: now,
            metrics: false,
            devices: false,
            enrolling: None,
            raising: HashMap::new(),
            seen_issues: None,
        }
    }

    fn change(&self, change: impl FnOnce(&mut State)) {
        change(&mut self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner()));
        self.host.wake();
    }

    fn cluster(&self) -> Option<Saved> {
        self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).cluster().cloned()
    }

    /// The open cluster's last budget change has no outcome yet.
    fn pending(&self) -> bool {
        self.cluster().is_some_and(|saved| self.raising.contains_key(&saved.cluster))
    }

    fn save(&self) {
        let state = self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let stored = Stored { clusters: state.clusters.clone(), selected: state.selected };
        drop(state);
        if let Ok(text) = serde_json::to_string(&stored) {
            self.host.save("clusters", &text);
        }
    }

    fn run(mut self) {
        let stored: Stored =
            self.host.load("clusters").and_then(|text| serde_json::from_str(&text).ok()).unwrap_or_default();
        self.change(|state| {
            state.selected = stored.selected.min(stored.clusters.len().saturating_sub(1));
            state.clusters = stored.clusters;
            state.loaded = true;
        });
        loop {
            let wait = self.step();
            match self.inbox.recv_timeout(wait) {
                Ok(command) => self.obey(command),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
        }
    }

    fn start_over(&mut self) {
        self.session = None;
        self.retries = 0;
        self.retry_at = Instant::now();
        self.seen_issues = None;
        let _ = self.panels.send(Ask::Cluster(None));
        let raising = self.cluster().and_then(|saved| self.raising.get(&saved.cluster));
        self.change(|state| {
            state.returned = raising.map(|raising| (raising.schema.clone(), raising.by));
            state.live = Live { raise: raising.map(Raising::asking), ..Live::default() };
        });
    }

    fn obey(&mut self, command: Command) {
        match command {
            Command::Front(front) => {
                self.front = front;
                let _ = self.panels.send(Ask::Front(front));
                if front {
                    self.retry_at = Instant::now();
                    self.retries = 0;
                    (self.load_at, self.report_at) = (self.retry_at, self.retry_at);
                } else if !self.stays {
                    self.session = None;
                }
            }
            Command::Retry => {
                self.retries = 0;
                self.retry_at = Instant::now();
                self.change(|state| state.live.link = Link::Connecting);
            }
            // A change whose outcome is unknown stays, because a second one could add to it.
            Command::ClearRaise if self.pending() => {}
            Command::ClearRaise => self.change(|state| state.live.raise = None),
            Command::Unconfirmed(why) if why.is_empty() => {}
            Command::Unconfirmed(why) => {
                let pending = self.pending();
                self.change(|state| {
                    state.live.notice.clone_from(&why);
                    if !pending {
                        state.live.raise = Some(Raise::Failed(why));
                    }
                });
            }
            Command::Select(index) => {
                self.change(|state| state.selected = index.min(state.clusters.len().saturating_sub(1)));
                self.save();
                self.start_over();
            }
            Command::Join(invitation) => self.join(*invitation),
            Command::CancelJoin => {
                self.enrolling = None;
                self.change(|state| state.joining = None);
            }
            // Without its key, the outcome could never be known.
            Command::Leave if self.pending() => {}
            Command::Leave => {
                if let Some(saved) = self.cluster() {
                    self.host.delete_key(&saved.key_name());
                    self.key = None;
                    self.change(|state| {
                        state.clusters.remove(state.selected);
                        state.selected = 0;
                    });
                    self.save();
                    self.start_over();
                }
            }
            Command::Raise { cluster, schema, by } => {
                // Two confirmations can be open at once. One sheet makes one change.
                let state = self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                let elsewhere = state.cluster().is_none_or(|saved| saved.cluster != cluster);
                let made = elsewhere || matches!(state.live.raise, Some(Raise::Asking { .. } | Raise::Done(_)));
                drop(state);
                if made {
                    return;
                }
                let Some(operation) = operation_id() else { return };
                let raising = Raising { schema, by, operation, tries: 0, until_ms: now_ms() + RAISE_WAIT_MS };
                self.change(|state| state.live.raise = Some(raising.asking()));
                self.raising.insert(cluster, raising);
            }
            Command::WatchMetrics(on) => {
                self.metrics = on;
                self.load_at = if on { Instant::now() } else { self.load_at };
            }
            Command::WatchDevices(on) => {
                self.devices = on;
                self.devices_at = Instant::now();
            }
            Command::Invite(role) => self.manage("invite", "", role),
            Command::Approve { id, code } => self.manage("approve", &id, i64::from(code)),
            Command::Reject(id) => self.manage("reject", &id, 0),
            Command::Revoke(id) => self.manage("revoke", &id, 0),
        }
    }

    /// One change to the devices, then their list again.
    fn manage(&mut self, question: &str, text: &str, number: i64) {
        let Some(session) = self.session.as_mut() else {
            self.change(|state| state.live.notice = "Not connected".into());
            return;
        };
        match session.call::<Access>(question, text, number, "") {
            Ok(answer) => {
                self.devices_at = Instant::now();
                self.change(|state| {
                    state.live.notice.clear();
                    if question == "invite" {
                        let access = state.live.access.get_or_insert_default();
                        (access.id, access.secret, access.expires_at_ms) = (answer.id, answer.secret, answer.expires_at_ms);
                    }
                });
            }
            Err(failure) => {
                if failure.lost {
                    self.lose(&failure.why);
                }
                self.change(|state| state.live.notice = failure.why);
            }
        }
    }

    fn join(&mut self, invitation: Invitation) {
        let Some(private_key) = client::generate_key() else { return };
        let peer = Peer {
            kind: Kind::Enrollment,
            cluster: invitation.cluster,
            cluster_key: invitation.cluster_key,
            identity: invitation.id,
            secret: invitation.secret,
            private_key,
            addresses: invitation.addresses,
        };
        let joining = Joining {
            cluster: invitation.name.clone(),
            code: peer.code(),
            connected: false,
            role: String::new(),
            expires_at_ms: invitation.expires_at_ms,
            failure: String::new(),
        };
        self.enrolling = Some(Enrolling {
            peer,
            name: invitation.name,
            expires_at_ms: invitation.expires_at_ms,
            session: None,
            next: Instant::now(),
        });
        self.change(|state| state.joining = Some(joining));
    }

    /// Repeats the claim until an administrator decides or it expires.
    fn step_enrollment(&mut self) {
        let Some(mut enrolling) = self.enrolling.take() else { return };
        if Instant::now() < enrolling.next {
            self.enrolling = Some(enrolling);
            return;
        }
        enrolling.next = Instant::now() + Duration::from_secs(2);
        let fail = |runner: &Self, why: &str| {
            runner.change(|state| {
                if let Some(joining) = state.joining.as_mut() {
                    joining.failure = why.to_owned();
                }
            });
        };
        if now_ms() >= enrolling.expires_at_ms {
            fail(self, "The code expired. Ask for a new one.");
            return;
        }
        if enrolling.session.is_none() {
            match Session::connect(&enrolling.peer) {
                Ok(session) => enrolling.session = Some(session),
                Err(why) if why.contains("did not accept") => {
                    fail(self, "This code was used, rejected or has expired.");
                    return;
                }
                Err(_) => {
                    self.change(|state| {
                        if let Some(joining) = state.joining.as_mut() {
                            joining.connected = false;
                        }
                    });
                    self.enrolling = Some(enrolling);
                    return;
                }
            }
        }
        let name = claimed_name(&self.host.device_name(), self.host.device_kind());
        let answer = enrolling.session.as_mut().map(|session| session.call::<Access>("claim", &name, 0, ""));
        match answer {
            Some(Ok(access)) if access.state == "approved" => {
                let saved = Saved {
                    name: enrolling.name,
                    cluster: enrolling.peer.cluster,
                    cluster_key: enrolling.peer.cluster_key,
                    device: enrolling.peer.identity,
                    addresses: enrolling.peer.addresses,
                };
                if let Err(why) = self.host.store_key(&saved.key_name(), &enrolling.peer.private_key) {
                    fail(self, &format!("The key could not be kept: {why}"));
                    return;
                }
                self.keep(saved);
            }
            Some(Ok(access)) => {
                self.change(|state| {
                    if let Some(joining) = state.joining.as_mut() {
                        joining.connected = true;
                        joining.role = access.role;
                    }
                });
                self.enrolling = Some(enrolling);
            }
            Some(Err(Failure { why, lost: false })) => fail(self, &why),
            _ => {
                enrolling.session = None;
                self.enrolling = Some(enrolling);
            }
        }
    }

    /// Opens a cluster that was just joined. An older entry for it, which may
    /// have been revoked, goes with its key once the new one is written.
    fn keep(&mut self, saved: Saved) {
        let same = |entry: &Saved| (entry.cluster, entry.cluster_key) == (saved.cluster, saved.cluster_key);
        let mut old = Vec::new();
        self.change(|state| {
            state.joining = None;
            let at = state.clusters.iter().position(same).unwrap_or(state.clusters.len());
            (old, state.clusters) = std::mem::take(&mut state.clusters).into_iter().partition(same);
            state.clusters.insert(at, saved.clone());
            state.selected = at;
        });
        self.save();
        for entry in old.iter().filter(|entry| entry.device != saved.device) {
            self.host.delete_key(&entry.key_name());
        }
        self.start_over();
    }

    fn lose(&mut self, why: &str) {
        self.session = None;
        self.retries += 1;
        let wait = Duration::from_secs(1 << self.retries.min(4)).min(Duration::from_secs(15));
        self.retry_at = Instant::now() + wait;
        self.change(|state| state.live.link = Link::Lost(why.to_owned()));
    }

    fn connect(&mut self, saved: &Saved) {
        if self.key.as_ref().is_none_or(|(device, _)| *device != saved.device) {
            let kept = self.host.load_key(&saved.key_name());
            match kept.and_then(|key| <[u8; 32]>::try_from(key).map_err(|_| "This device’s key is damaged. Join the cluster again.".into())) {
                Ok(key) => self.key = Some((saved.device, key)),
                Err(why) => {
                    // Asking again by itself would put up one unlock prompt after another.
                    self.retry_at = Instant::now() + Duration::from_secs(3600);
                    self.change(|state| state.live.link = Link::Lost(why));
                    return;
                }
            }
        }
        let Some((_, private_key)) = self.key else { return };
        let peer = Peer {
            kind: Kind::Device,
            cluster: saved.cluster,
            cluster_key: saved.cluster_key,
            identity: saved.device,
            secret: [0; 32],
            private_key,
            addresses: saved.addresses.clone(),
        };
        let connected = Session::connect(&peer).and_then(|mut session| {
            let access = session.ask::<Access>("self").map_err(|failure| failure.why)?;
            Ok((session, access))
        });
        match connected {
            Ok((session, access)) => {
                self.host.connected();
                let _ = self.panels.send(Ask::Cluster(Some(Box::new(peer))));
                self.session = Some(session);
                self.retries = 0;
                let now = Instant::now();
                (self.load_at, self.report_at, self.devices_at) = (now, now, now);
                self.change(|state| {
                    state.live.link = Link::Online;
                    state.live.role = access.role;
                    state.live.device = access.id;
                });
            }
            Err(why) => self.lose(&why),
        }
    }

    fn step(&mut self) -> Duration {
        self.step_enrollment();
        let mut wait = match &self.enrolling {
            Some(enrolling) => enrolling.next.saturating_duration_since(Instant::now()),
            None => Duration::from_secs(60),
        };
        let Some(saved) = self.cluster() else { return wait };
        if !self.front && !self.stays {
            return wait;
        }
        if self.session.is_none() {
            if Instant::now() >= self.retry_at {
                self.connect(&saved);
            }
            if self.session.is_none() {
                let _ = self.step_raise();
                if let Some(raising) = self.raising.get(&saved.cluster) {
                    wait = wait.min(Duration::from_millis((raising.until_ms - now_ms()).max(0) as u64));
                }
                return wait.min(self.retry_at.saturating_duration_since(Instant::now()));
            }
        }
        if let Err(failure) = self.refresh() {
            self.lose(&failure.why);
            return Duration::ZERO;
        }
        let now = Instant::now();
        wait = wait.min(self.report_at.saturating_duration_since(now));
        if self.front {
            wait = wait.min(self.load_at.saturating_duration_since(now));
        }
        if self.front && self.devices {
            wait = wait.min(self.devices_at.saturating_duration_since(now));
        }
        wait
    }

    fn refresh(&mut self) -> Result<(), Failure> {
        self.step_raise()?;
        let now = Instant::now();
        let mut session = self.session.take().ok_or(Failure { why: "Not connected".into(), lost: true })?;
        if now >= self.report_at {
            self.report_at = now + if self.front { REPORT_EVERY } else { QUIET_REPORT_EVERY };
            let report: Report = session.ask("report")?;
            let issues: Issues = session.ask("issues")?;
            let operates = self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).live.operates();
            let budgets: Budgets = if operates { session.ask("budgets")? } else { Budgets::default() };
            self.tell(&issues.issues);
            self.change(|state| {
                state.live.report = Some(report);
                state.live.color_apps();
                state.live.issues = Some(issues.issues);
                state.live.budgets = budgets.budgets;
            });
        }
        if self.front && now >= self.load_at {
            self.load_at = now + LOAD_EVERY;
            let load: Load = session.ask("load")?;
            self.change(|state| state.live.take_load(load, now));
            if self.metrics {
                self.ask_metrics(&mut session)?;
            }
        }
        if self.front && self.devices && now >= self.devices_at {
            self.devices_at = now + DEVICES_EVERY;
            match session.ask::<Access>("devices") {
                Ok(answer) => self.change(|state| {
                    let access = state.live.access.get_or_insert_default();
                    (access.devices, access.waiting) = (answer.devices, answer.waiting);
                }),
                Err(failure) if failure.lost => return Err(failure),
                Err(failure) => self.change(|state| state.live.notice = failure.why),
            }
        }
        self.session = Some(session);
        Ok(())
    }

    fn ask_metrics(&self, session: &mut Session) -> Result<(), Failure> {
        let state = self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let sources = match (&state.live.load, &state.live.report) {
            (Some(load), Some(report)) => load.metric_sources(report),
            _ => Vec::new(),
        };
        drop(state);
        for application in sources {
            match session.call::<Metrics>("metrics", "", i64::from(application), "") {
                Ok(metrics) if metrics.pending && metrics.metrics.is_empty() => {}
                Ok(metrics) => self.change(|state| {
                    state.live.metrics.insert(application, metrics);
                }),
                Err(failure) if failure.lost => return Err(failure),
                Err(_) => {}
            }
        }
        Ok(())
    }

    /// The same operation repeats until its outcome is known: the cluster
    /// applies an operation once however often it arrives.
    fn step_raise(&mut self) -> Result<(), Failure> {
        let Some(cluster) = self.cluster().map(|saved| saved.cluster) else { return Ok(()) };
        let Some(mut raising) = self.raising.remove(&cluster) else { return Ok(()) };
        if now_ms() >= raising.until_ms {
            self.report_at = Instant::now();
            self.change(|state| state.live.raise = Some(Raise::Failed(UNANSWERED.into())));
            return Ok(());
        }
        let Some(session) = self.session.as_mut() else {
            self.raising.insert(cluster, raising);
            return Ok(());
        };
        #[derive(Deserialize)]
        struct Raised {
            budget: u32,
        }
        let outcome = match session.call::<Raised>("raise", &raising.schema, raising.by, &raising.operation) {
            Ok(raised) => Raise::Done(raised.budget),
            Err(failure) if failure.lost && raising.tries < 5 => {
                raising.tries += 1;
                self.raising.insert(cluster, raising);
                return Err(failure);
            }
            Err(failure) if failure.lost => Raise::Failed(UNANSWERED.into()),
            Err(failure) => Raise::Failed(failure.why),
        };
        self.report_at = Instant::now();
        self.change(|state| state.live.raise = Some(outcome));
        Ok(())
    }

    /// Notifies about issues that opened since the app connected.
    fn tell(&mut self, issues: &[Issue]) {
        let open: HashSet<u64> = issues.iter().filter(|issue| issue.open()).map(|issue| issue.id).collect();
        if let Some(seen) = &self.seen_issues {
            for issue in issues.iter().filter(|issue| issue.open() && !seen.contains(&issue.id)) {
                self.host.notify(&Note { id: format!("issue-{}", issue.id), title: issue.title(), text: issue.text() });
            }
        }
        self.seen_issues = Some(open);
    }
}

impl Live {
    fn take_load(&mut self, load: Load, now: Instant) {
        if let (Some(report), true) = (&self.report, load.measured()) {
            self.totals = load.totals(report);
            remember(&mut self.cpu, now, self.totals.cpu as f32);
            for application in &report.applications {
                let (cores, _) = load.of_application(application);
                remember(self.application_cpu.entry(application.id).or_default(), now, cores as f32);
            }
        }
        self.load = Some(load);
        self.color_apps();
    }

    fn color_apps(&mut self) {
        let Some(report) = &self.report else { return };
        let ids: Vec<u16> = report.applications.iter().map(|application| application.id).collect();
        let on = |machine| report.placed(machine, self.load.as_ref()).iter().map(|row| row.application).filter(|id| ids.contains(id)).collect();
        let machines: Vec<Vec<u16>> = report.machines.iter().map(on).collect();
        self.colors.update(&ids, &machines);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::panels::tests::Quiet;

    fn runner() -> Runner {
        // The senders are gone, which nothing here waits on.
        let runner = Runner::new(Arc::new(Quiet::default()), Arc::default(), channel().1, channel().0, true);
        let saved = |id: u8| Saved { cluster: [id; 16], device: [id; 16], ..Saved::default() };
        runner.change(|state| state.clusters = vec![saved(1), saved(2)]);
        runner
    }

    fn raise(runner: &mut Runner, schema: &str) {
        let cluster = runner.cluster().unwrap().cluster;
        runner.obey(Command::Raise { cluster, schema: schema.into(), by: 1 });
    }

    fn shown(runner: &Runner) -> Option<Raise> {
        runner.state.lock().unwrap().live.raise.clone()
    }

    fn operation(runner: &Runner) -> Option<String> {
        let cluster = runner.cluster().unwrap().cluster;
        runner.raising.get(&cluster).map(|raising| raising.operation.clone())
    }

    #[test]
    fn any_device_name_can_be_claimed() {
        assert_eq!(claimed_name("Study Mac", "Mac"), "Study Mac");
        assert_eq!(claimed_name("Study\tMac\n", "Mac"), "StudyMac");
        assert_eq!(claimed_name(" \u{7f}", "Mac"), "Mac");
        // Three bytes each, so that 64 falls inside the 22nd.
        assert_eq!(claimed_name(&"\u{66f8}".repeat(30), "Mac"), "\u{66f8}".repeat(21));
    }

    #[test]
    fn a_change_that_may_have_happened_is_not_made_twice() {
        let mut runner = runner();
        raise(&mut runner, "large");
        let first = operation(&runner);
        assert!(first.is_some());
        // The connection is gone, and the person opens the sheet again.
        runner.obey(Command::ClearRaise);
        runner.obey(Command::Unconfirmed("Canceled".into()));
        assert_eq!(shown(&runner), Some(Raise::Asking { schema: "large".into(), by: 1 }));
        raise(&mut runner, "large");
        assert_eq!(operation(&runner), first);

        // Nor does it happen long after it was asked for.
        assert!(runner.step_raise().is_ok() && operation(&runner) == first);
        runner.raising.get_mut(&[1; 16]).unwrap().until_ms = now_ms();
        assert!(runner.step_raise().is_ok() && operation(&runner).is_none());
        assert_eq!(shown(&runner), Some(Raise::Failed(UNANSWERED.into())));

        // A second confirmation of the same sheet comes after the change.
        runner.change(|state| state.live.raise = Some(Raise::Done(7)));
        raise(&mut runner, "large");
        assert!(operation(&runner).is_none());
        runner.obey(Command::ClearRaise);
        raise(&mut runner, "large");
        assert!(operation(&runner).is_some());
    }

    #[test]
    fn joining_again_replaces_the_old_entry() {
        let mut runner = runner();
        let devices = |runner: &Runner| {
            let state = runner.state.lock().unwrap();
            (state.clusters.iter().map(|saved| saved.device[0]).collect::<Vec<_>>(), state.selected)
        };
        let old = runner.cluster().unwrap();
        runner.host.store_key(&old.key_name(), &[1; 32]).unwrap();
        // A join that has not been approved changes nothing.
        let (name, addresses) = (String::new(), String::new());
        runner.join(Invitation { cluster: old.cluster, cluster_key: old.cluster_key, id: [7; 16], secret: [0; 32], expires_at_ms: 0, name, addresses });
        runner.step_enrollment();
        assert_eq!(devices(&runner), (vec![1, 2], 0));
        assert!(runner.host.load_key(&old.key_name()).is_ok());
        runner.obey(Command::Select(1));
        runner.keep(Saved { device: [7; 16], ..old.clone() });
        assert_eq!(devices(&runner), (vec![7, 2], 0));
        assert!(runner.host.load_key(&old.key_name()).is_err());
        let stored: Stored = serde_json::from_str(&runner.host.load("clusters").unwrap()).unwrap();
        assert_eq!((stored.clusters[0].device, stored.clusters.len()), ([7; 16], 2));
        // The same number with another key is not the same cluster.
        runner.keep(Saved { device: [8; 16], cluster_key: [9; 32], ..old });
        assert_eq!(devices(&runner), (vec![7, 2, 8], 2));
    }

    #[test]
    fn a_change_without_an_outcome_stays_with_its_cluster() {
        let mut runner = runner();
        let returned = |runner: &Runner| runner.state.lock().unwrap().returned.is_some();
        raise(&mut runner, "large");
        let first = operation(&runner);
        // Its key is needed to learn the outcome.
        runner.obey(Command::Leave);
        assert_eq!(runner.state.lock().unwrap().clusters.len(), 2);

        // The other cluster neither shows it nor is asked for it, and can have its own.
        runner.obey(Command::Select(1));
        assert!(!returned(&runner) && shown(&runner).is_none() && operation(&runner).is_none());
        // A confirmation given late does not reach another cluster.
        runner.obey(Command::Raise { cluster: [1; 16], schema: "large".into(), by: 1 });
        assert!(operation(&runner).is_none());
        raise(&mut runner, "small");

        runner.obey(Command::Select(0));
        assert!(returned(&runner) && operation(&runner) == first);
        assert_eq!(shown(&runner), Some(Raise::Asking { schema: "large".into(), by: 1 }));

        // Too late to make it: the person learns that on the way back.
        runner.obey(Command::Select(1));
        runner.raising.get_mut(&[1; 16]).unwrap().until_ms = now_ms();
        assert!(runner.step_raise().is_ok() && runner.raising.len() == 2);
        runner.obey(Command::Select(0));
        assert!(returned(&runner) && runner.step_raise().is_ok());
        assert_eq!(shown(&runner), Some(Raise::Failed(UNANSWERED.into())));
        runner.obey(Command::Leave);
        assert_eq!(runner.state.lock().unwrap().clusters.len(), 1);
    }
}
