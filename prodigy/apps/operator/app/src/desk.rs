//! Everything Mothership can do, on the Mac that runs it.
//!
//! The app runs the `mothership` program beside it, so each operation behaves
//! exactly as it does in a terminal and keeps the same registry.

use crate::client;
use crate::link;
use crate::worker::{Command as Ask, State, hex};
use crate::{Field, FieldKind, Form, Host};
use serde_json::Value;
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

const KEPT_LINES: usize = 4000;
const KEPT_RUNS: usize = 30;

/// One operation, as `mothership help` prints it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Operation {
    pub name: String,
    pub syntax: String,
    pub about: String,
}

#[derive(Clone, Debug, PartialEq)]
enum Part {
    /// Typed as it stands.
    Fixed(String),
    Asked { label: String, optional: bool, choices: Vec<String> },
}

/// A cluster in this Mac's registry.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Registered {
    pub name: String,
    pub uuid: String,
    pub mode: String,
    pub provider: String,
    pub failure: String,
}

pub type Row = HashMap<String, String>;

#[derive(Clone, Debug, PartialEq)]
pub enum Outcome {
    Running,
    Done,
    Failed(String),
}

pub struct Run {
    pub id: u64,
    pub name: String,
    pub command: String,
    pub lines: Vec<String>,
    pub outcome: Outcome,
    pub began: Instant,
    pub took: Duration,
    child: Option<u32>,
}

/// What a deployment plan asks for.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Plan {
    pub path: String,
    pub name: String,
    pub stateful: bool,
    pub containers: u64,
    pub memory_mb: u64,
    pub cores: u64,
    pub canaries: u64,
    pub canary_minutes: u64,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Artifact {
    pub path: String,
    pub bytes: u64,
    /// It starts with Discombobulator's app container header.
    pub built: bool,
}

#[derive(Default)]
pub struct Deploying {
    pub plan: Option<Plan>,
    pub artifact: Option<Artifact>,
    pub notice: String,
    pub run: Option<u64>,
    /// The newest version before this one was sent.
    pub before: u64,
}

/// A list that Mothership is asked for.
#[derive(Default)]
pub struct Listing {
    pub rows: Option<Vec<Row>>,
    pub failure: String,
    pub busy: bool,
    /// What was asked, so that one cluster's rows never stand for another's.
    asked: Vec<String>,
}

#[derive(Default)]
pub struct DeskState {
    pub operations: Vec<Operation>,
    pub clusters: Option<Vec<Registered>>,
    pub credentials: Listing,
    pub domains: Listing,
    pub failure: String,
    pub runs: Vec<Run>,
    pub deploy: Deploying,
    /// The cluster this Mac is joining by itself.
    pub connecting: Option<String>,
    /// It has just joined one, which the window should open.
    pub arrived: bool,
    pub notice: String,
    /// A run the window should open.
    pub show: Option<u64>,
    /// The run that updates Prodigy.
    updating: Option<u64>,
    next: u64,
}

impl DeskState {
    pub fn run(&self, id: u64) -> Option<&Run> {
        self.runs.iter().find(|run| run.id == id)
    }

    /// This registry's entry for a cluster that the Mac joined.
    pub fn registered(&self, cluster: &[u8; 16]) -> Option<&Registered> {
        let wanted = plain_hex(&hex(cluster));
        self.clusters.iter().flatten().find(|entry| plain_hex(&entry.uuid) == wanted)
    }
}

fn plain_hex(text: &str) -> String {
    text.trim_start_matches("0x").trim_start_matches('0').to_ascii_lowercase()
}

pub struct Desk {
    program: PathBuf,
    host: Arc<dyn Host>,
    state: Arc<Mutex<DeskState>>,
    cluster: Arc<Mutex<State>>,
    commands: Sender<Ask>,
}

impl Clone for Desk {
    fn clone(&self) -> Self {
        Self {
            program: self.program.clone(),
            host: Arc::clone(&self.host),
            state: Arc::clone(&self.state),
            cluster: Arc::clone(&self.cluster),
            commands: self.commands.clone(),
        }
    }
}

/// Reads `mothership help`.
pub fn parse_help(text: &str) -> Vec<Operation> {
    let mut out: Vec<Operation> = Vec::new();
    for line in text.lines().filter(|line| !line.trim().is_empty() && !line.ends_with("are available:")) {
        if line.starts_with(['\t', ' ']) {
            if let Some(last) = out.last_mut() {
                if !last.about.is_empty() {
                    last.about.push('\n');
                }
                last.about.push_str(line.trim());
            }
            continue;
        }
        // Two operations can share a line: `queryX [a] | revokeX [a]`.
        for syntax in line.split(" | ") {
            let name = syntax.split_whitespace().next().unwrap_or_default();
            out.push(Operation { name: name.to_owned(), syntax: syntax.trim().to_owned(), about: String::new() });
        }
    }
    out
}

/// Where the bracket that opens `text` ends. Brackets nest: `[--submit|--wait[=seconds]]`.
fn closing(text: &str) -> usize {
    let mut depth = 0;
    for (at, letter) in text.char_indices() {
        match letter {
            '[' => depth += 1,
            ']' => depth -= 1,
            _ => {}
        }
        if depth == 0 {
            return at + 1;
        }
    }
    text.len()
}

/// The arguments in an operation's syntax, in order.
fn parts(operation: &Operation) -> Vec<Part> {
    let mut rest = operation.syntax.strip_prefix(&operation.name).unwrap_or_default().trim();
    let mut out = Vec::new();
    while !rest.is_empty() {
        let bracketed = rest.starts_with('[');
        let end = if bracketed { closing(rest) } else { rest.find(' ').unwrap_or(rest.len()) };
        let (token, after) = rest.split_at(end);
        rest = after.trim_start();
        let inner = if bracketed { token[1..].strip_suffix(']').unwrap_or(&token[1..]) } else { token };
        if inner == "arguments..." || inner.is_empty() {
            continue;
        }
        let optional = bracketed && (inner.starts_with("optional") || inner.starts_with("--"));
        let label = inner.trim_start_matches("optional ").to_owned();
        let words = label.split('|').collect::<Vec<_>>();
        let named = |word: &&str| {
            !word.contains([' ', '@', '[', '=', '/']) && !["name", "clusterUUID", "clusterName", "json", "-", "local"].contains(word)
        };
        let literal = |word: &str| word.chars().all(|letter| letter.is_ascii_lowercase() || letter == '-' || letter.is_ascii_digit());
        if words.len() > 1 && words.iter().all(named) {
            out.push(Part::Asked { choices: words.iter().map(|word| (*word).to_owned()).collect(), label, optional });
        } else if bracketed && label.starts_with("--") && !label.contains([' ', '|']) {
            out.push(Part::Asked { choices: vec![label.clone()], label, optional });
        } else if !bracketed && literal(inner) {
            out.push(Part::Fixed(label));
        } else {
            out.push(Part::Asked { label, optional, choices: Vec::new() });
        }
    }
    out
}

/// The operation that is meant by its syntax, or by its name if it has one form.
pub fn find<'o>(operations: &'o [Operation], wanted: &str) -> Option<&'o Operation> {
    let by = |of: fn(&Operation) -> &str| operations.iter().find(move |operation| of(operation) == wanted);
    by(|operation| &operation.syntax).or_else(|| by(|operation| &operation.name))
}

/// Its name, and the words that tell it from other forms of the same name.
pub fn called(operations: &[Operation], operation: &Operation) -> String {
    let mut out = operation.name.clone();
    if operations.iter().filter(|other| other.name == operation.name).count() > 1 {
        for part in parts(operation) {
            if let Part::Fixed(word) = part {
                out = format!("{out} {word}");
            }
        }
    }
    out
}

fn names_cluster(label: &str) -> bool {
    let label = label.to_ascii_lowercase();
    label.starts_with("target: local|") || ["name|clusteruuid", "clustername|clusteruuid", "cluster", "target", "remote name|clusteruuid"].contains(&label.as_str())
}

/// Starts with a capital, so that it reads as a name.
fn heading(label: &str) -> String {
    let mut letters = label.chars();
    letters.next().map_or(String::new(), |first| first.to_uppercase().collect::<String>() + letters.as_str())
}

/// The questions to ask before `operation` runs.
pub fn form(operation: &Operation, title: &str, cluster: &str, upgrade: &str) -> Form {
    let mut fields = Vec::new();
    for part in parts(operation) {
        let Part::Asked { label, optional, choices } = part else { continue };
        let lower = label.to_ascii_lowercase();
        let json = lower.starts_with("json") || lower.contains(" json");
        let (kind, value) = if !choices.is_empty() {
            (FieldKind::Choice(choices), String::new())
        } else if names_cluster(&label) {
            (FieldKind::Line, cluster.to_owned())
        } else if json {
            (FieldKind::Long, String::new())
        } else if ["path", "bundle", "file", "blob"].iter().any(|word| lower.contains(word)) && !lower.contains("sha256") {
            (FieldKind::File, String::new())
        } else if lower.starts_with("operationid") && ["planUpgrade", "updateProdigy"].contains(&operation.name.as_str()) {
            (FieldKind::Line, upgrade.to_owned())
        } else {
            (FieldKind::Line, String::new())
        };
        let label = if names_cluster(&label) { "Cluster".into() } else if json { "JSON, or @ and a file".into() } else { heading(&label) };
        fields.push(Field { label, kind, value, optional });
    }
    fields.push(Field { label: "More arguments".into(), kind: FieldKind::Line, value: String::new(), optional: true });
    Form { title: title.to_owned(), text: operation.about.clone(), verb: "Run".into(), fields, grave: grave(&operation.name) }
}

/// Splits as a shell does, for quotes and backslashes.
fn split_words(text: &str) -> Option<Vec<String>> {
    let (mut out, mut word, mut quote) = (Vec::new(), None::<String>, None::<char>);
    let mut letters = text.chars();
    while let Some(letter) = letters.next() {
        match (quote, letter) {
            (Some(open), _) if letter == open => quote = None,
            (Some('\''), _) => word.get_or_insert_default().push(letter),
            (_, '\\') => word.get_or_insert_default().push(letters.next()?),
            (Some(_), _) => word.get_or_insert_default().push(letter),
            (None, '\'' | '"') => {
                quote = Some(letter);
                word.get_or_insert_default();
            }
            (None, _) if letter.is_whitespace() => out.extend(word.take()),
            (None, _) => word.get_or_insert_default().push(letter),
        }
    }
    out.extend(word);
    quote.is_none().then_some(out)
}

/// What to run, and what it reads: JSON goes in by standard input wherever the
/// operation takes it there, because every process on a Mac can see arguments.
pub fn arguments(operation: &Operation, answers: &[String]) -> Result<(Vec<String>, Option<String>), String> {
    let mut answers = answers.iter();
    let (mut out, mut input) = (vec![operation.name.clone()], None);
    let mut missing: Option<String> = None;
    for part in parts(operation) {
        let (label, optional) = match part {
            Part::Fixed(text) => {
                out.push(text);
                continue;
            }
            Part::Asked { label, optional, .. } => (label, optional),
        };
        let answer = answers.next().map(|answer| answer.trim()).unwrap_or_default();
        if answer.is_empty() {
            if !optional {
                return Err(format!("Fill in “{}”.", heading(&label)));
            }
            missing.get_or_insert(label);
            continue;
        }
        if let (Some(missing), false) = (&missing, answer.starts_with("--")) {
            return Err(format!("“{}” is needed before “{}”.", heading(missing), heading(&label)));
        }
        if label.split('|').any(|word| word == "-") && !answer.starts_with('@') {
            input = Some(answer.to_owned());
            out.push("-".into());
        } else if label.starts_with("--") && label.contains(' ') && !answer.starts_with("--") {
            out.push(label.split(' ').next().unwrap_or_default().to_owned());
            out.push(answer.to_owned());
        } else if label.starts_with("--") && label.contains(' ') {
            // An option typed with its value, as in the syntax.
            out.extend(split_words(answer).ok_or_else(|| format!("“{}” has an open quote.", heading(&label)))?);
        } else {
            out.push(answer.to_owned());
        }
    }
    let more = answers.next().map(String::as_str).unwrap_or_default();
    out.extend(split_words(more).ok_or("“More arguments” has an open quote.")?);
    Ok((out, input))
}

/// Operations that destroy something, or interrupt it on purpose.
pub fn grave(name: &str) -> bool {
    ["remove", "destroy", "delete", "revoke", "fault", "arm", "unregister", "withdraw", "retire", "updateProdigy", "recover", "bootstrapTest", "restoreTest", "migrate", "resizeKvm"]
        .iter()
        .any(|word| name.starts_with(word))
}

pub const GROUPS: [&str; 8] =
    ["Clusters", "Machines", "Apps", "Domains and addresses", "Credentials and certificates", "Devices", "Updates and recovery", "Test and local clusters"];

/// Where an operation belongs in the full list.
pub fn group(name: &str) -> usize {
    let has = |words: &[&str]| words.iter().any(|word| name.contains(word));
    if has(&["Test", "Local", "VM", "Kvm", "sealUpgrade"]) {
        7
    } else if has(&["Device", "ManagementEndpoint"]) {
        5
    } else if has(&["recover", "repair", "Upgrade", "upgrade", "updateProdigy", "migrate", "withdraw", "retire", "reseed", "Reseed", "fault", "transportCredential", "SourceCut"]) {
        6
    } else if has(&["Credential", "Secret", "ACME", "Tls", "acme-"]) {
        4
    } else if has(&["DNS", "Routable", "BGP", "PublicIPv6"]) {
        3
    } else if has(&["eploy", "pplication", "taskReport", "containerLogs"]) && name != "recommendClusterForApplications" {
        2
    } else if has(&["achine", "Provisioning", "clusterLoad"]) {
        1
    } else {
        0
    }
}

/// `key=value` pairs. A value runs until the next key.
fn pairs(line: &str) -> Row {
    let mut out: Vec<(String, String)> = Vec::new();
    for word in line.split_whitespace() {
        let key = word.split_once('=').filter(|(key, _)| !key.is_empty() && key.chars().all(|letter| letter.is_ascii_alphanumeric() || letter == '.'));
        match (key, out.last_mut()) {
            (Some((key, value)), _) => out.push((key.to_owned(), value.to_owned())),
            (None, Some((_, value))) => {
                value.push(' ');
                value.push_str(word);
            }
            (None, None) => {}
        }
    }
    out.into_iter().collect()
}

/// The rows of a listing: its lines indented by exactly two spaces.
fn rows(text: &str) -> Vec<Row> {
    text.lines().filter(|line| line.starts_with("  ") && !line.starts_with("   ")).map(pairs).collect()
}

/// Why an operation failed, in its own words.
/// A warning is never why something failed, wherever it stands.
fn failure_in(text: &str) -> String {
    let lines = || text.lines().rev().map(str::trim).filter(|line| !line.starts_with("warning:"));
    let marked = lines().find_map(|line| line.split_once("failure=").map(|(_, why)| why.trim()));
    let last = || lines().find(|line| !line.is_empty());
    marked.filter(|why| !why.is_empty()).or_else(last).unwrap_or("Mothership did not say why.").to_owned()
}

fn quoted(word: &str) -> String {
    let plain = |letter: char| letter.is_ascii_alphanumeric() || "-_./:@%+=,".contains(letter);
    if !word.is_empty() && word.chars().all(plain) { word.to_owned() } else { format!("'{}'", word.replace('\'', "'\\''")) }
}

/// The operation as it would be typed. JSON may hold secrets, so it is not shown.
fn shown(arguments: &[String]) -> String {
    let word = |word: &String| if word.trim_start().starts_with(['{', '[']) { "'{…}'".into() } else { quoted(word) };
    std::iter::once("mothership".to_owned()).chain(arguments.iter().map(word)).collect::<Vec<_>>().join(" ")
}

fn whole(value: Option<&Value>) -> u64 {
    value.and_then(|value| value.as_u64().or_else(|| value.as_f64().map(|number| number as u64))).unwrap_or(0)
}

pub fn read_plan(path: &Path) -> Result<Plan, String> {
    let text = std::fs::read_to_string(path).map_err(|why| format!("The plan could not be read: {why}"))?;
    let plan: Value = serde_json::from_str(&text).map_err(|why| format!("The plan is not valid JSON: {why}"))?;
    let name = plan["name"].as_str().or_else(|| plan["config"]["applicationName"].as_str()).unwrap_or_default();
    if name.is_empty() || !plan["config"].is_object() {
        return Err("That file is not a deployment plan.".into());
    }
    let stateful = plan["isStateful"].as_bool().unwrap_or(false);
    let kind = &plan[if stateful { "stateful" } else { "stateless" }];
    let config = &plan["config"];
    Ok(Plan {
        path: path.to_string_lossy().into_owned(),
        name: name.to_owned(),
        stateful,
        containers: whole(kind.get("nBase")),
        memory_mb: whole(config.get("memoryMB")),
        cores: whole(config.get("nLogicalCores")),
        canaries: whole(kind.get("canaryCount").or_else(|| plan.get("canaryCount"))),
        canary_minutes: whole(kind.get("canariesMustLiveForMinutes").or_else(|| plan.get("canariesMustLiveForMinutes"))),
    })
}

pub fn read_artifact(path: &Path) -> Result<Artifact, String> {
    let read = || -> std::io::Result<Artifact> {
        let mut file = std::fs::File::open(path)?;
        let bytes = file.metadata()?.len();
        let mut start = Vec::new();
        Read::by_ref(&mut file).take(64).read_to_end(&mut start)?;
        let built = start.starts_with(b"PRODIGY-DISCOMBOBULATOR-APP-CONTAINER\n");
        Ok(Artifact { path: path.to_string_lossy().into_owned(), bytes, built })
    };
    read().map_err(|why| format!("The container could not be read: {why}"))
}

impl Desk {
    pub fn start(program: PathBuf, host: Arc<dyn Host>, cluster: Arc<Mutex<State>>, commands: Sender<Ask>) -> Self {
        let desk = Self { program, host, state: Arc::default(), cluster, commands };
        let first = desk.clone();
        desk.behind(move || {
            match first.quiet(&["help"]) {
                Ok(text) => first.change(|state| state.operations = parse_help(&text)),
                Err(why) => first.change(|state| state.failure = why),
            }
            first.read_clusters();
        });
        desk
    }

    pub fn state(&self) -> MutexGuard<'_, DeskState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn change<T>(&self, change: impl FnOnce(&mut DeskState) -> T) -> T {
        let out = change(&mut self.state());
        self.host.wake();
        out
    }

    pub fn change_quietly<T>(&self, change: impl FnOnce(&mut DeskState) -> T) -> T {
        change(&mut self.state())
    }

    fn behind(&self, work: impl FnOnce() + Send + 'static) {
        let _ = std::thread::Builder::new().name("mothership".into()).spawn(work);
    }

    fn command(&self, arguments: &[impl AsRef<str>]) -> Command {
        let mut command = Command::new(&self.program);
        command.args(arguments.iter().map(AsRef::as_ref));
        // An app opened from the Finder gets a short PATH without `op`.
        let path = std::env::var("PATH").unwrap_or_default();
        command.env("PATH", format!("{path}:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"));
        if let Some(home) = std::env::var_os("HOME") {
            command.current_dir(home);
        }
        command
    }

    /// Runs a read and returns what it printed, or why it failed.
    fn quiet(&self, arguments: &[&str]) -> Result<String, String> {
        let output = self.command(arguments).stdin(Stdio::null()).output().map_err(|why| format!("Mothership could not start: {why}"))?;
        let text = String::from_utf8_lossy(&output.stdout).into_owned() + &String::from_utf8_lossy(&output.stderr);
        if output.status.success() { Ok(text) } else { Err(failure_in(&text)) }
    }

    fn read_clusters(&self) {
        let found = self.quiet(&["printClusters"]).map(|text| {
            let get = |row: &Row, key: &str| row.get(key).cloned().unwrap_or_default();
            let read = |row: &Row| Registered {
                name: get(row, "name"),
                uuid: get(row, "clusterUUID"),
                mode: get(row, "deploymentMode"),
                provider: get(row, "provider"),
                failure: get(row, "lastRefreshFailure"),
            };
            rows(&text).iter().filter(|row| row.contains_key("clusterUUID")).map(read).collect::<Vec<_>>()
        });
        self.change(|state| match found {
            Ok(clusters) => {
                state.failure.clear();
                state.clusters = Some(clusters);
            }
            Err(why) => state.failure = why,
        });
    }

    pub fn refresh_clusters(&self) {
        let desk = self.clone();
        self.behind(move || desk.read_clusters());
    }

    fn refresh(&self, arguments: Vec<String>, list: fn(&mut DeskState) -> &mut Listing) {
        if self.change(|state| {
            let list = list(state);
            if list.asked != arguments {
                *list = Listing { asked: arguments.clone(), ..Listing::default() };
            }
            std::mem::replace(&mut list.busy, true)
        }) {
            return;
        }
        let desk = self.clone();
        self.behind(move || {
            let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
            let found = desk.quiet(&words).map(|text| rows(&text));
            desk.change(|state| {
                let list = list(state);
                if list.asked != arguments {
                    return;
                }
                list.busy = false;
                match found {
                    Ok(rows) => {
                        list.failure.clear();
                        list.rows = Some(rows);
                    }
                    Err(why) => list.failure = why,
                }
            });
        });
    }

    pub fn refresh_credentials(&self) {
        self.refresh(vec!["pullProviderCredentials".into()], |state| &mut state.credentials);
    }

    pub fn refresh_domains(&self, cluster: &str) {
        self.refresh(vec!["pullDNSBindings".into(), cluster.to_owned()], |state| &mut state.domains);
    }

    /// Starts an operation whose output the person follows. Returns its number.
    pub fn launch(&self, arguments: Vec<String>, input: Option<String>) -> u64 {
        let id = self.change(|state| {
            state.next += 1;
            state.runs.push(Run {
                id: state.next,
                name: arguments.first().cloned().unwrap_or_default(),
                command: shown(&arguments),
                lines: Vec::new(),
                outcome: Outcome::Running,
                began: Instant::now(),
                took: Duration::ZERO,
                child: None,
            });
            if state.runs.len() > KEPT_RUNS
                && let Some(old) = state.runs.iter().position(|run| run.outcome != Outcome::Running)
            {
                state.runs.remove(old);
            }
            state.next
        });
        let desk = self.clone();
        self.behind(move || desk.follow(id, &arguments, input));
        id
    }

    fn with_run(&self, id: u64, change: impl FnOnce(&mut Run)) {
        self.change(|state| {
            if let Some(run) = state.runs.iter_mut().find(|run| run.id == id) {
                change(run);
            }
        });
    }

    fn follow(&self, id: u64, arguments: &[String], input: Option<String>) {
        let began = Instant::now();
        let mut outcome = self.stream(id, arguments, input);
        // A number belongs to one pair of bundles for good, so another plan needs another.
        if let (Some("planUpgrade"), Ok(Some(why))) = (arguments.first().map(String::as_str), &mut outcome)
            && (why.contains("operation identity conflicts") || why.contains("new operation ID"))
        {
            self.host.save("upgrade-operation", "");
            why.push_str(". Open the form again: it then has a new number.");
        }
        self.with_run(id, |run| {
            run.child = None;
            run.took = began.elapsed();
            run.outcome = match outcome {
                Ok(None) => Outcome::Done,
                Ok(Some(why)) => Outcome::Failed(why),
                Err(why) => Outcome::Failed(format!("Mothership could not start: {why}")),
            };
        });
        let updated = self.change(|state| {
            let done = state.run(id).is_some_and(|run| run.outcome == Outcome::Done);
            state.updating.take_if(|run| *run == id).is_some() && done
        });
        if updated {
            self.host.save("upgrade-operation", "");
        }
        self.read_clusters();
    }

    fn stream(&self, id: u64, arguments: &[String], input: Option<String>) -> std::io::Result<Option<String>> {
        let mut command = self.command(arguments);
        command.stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() }).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = command.spawn()?;
        self.with_run(id, |run| run.child = Some(child.id()));
        if let (Some(mut pipe), Some(text)) = (child.stdin.take(), input) {
            self.behind(move || {
                let _ = pipe.write_all(text.as_bytes());
            });
        }
        let errors = child.stderr.take();
        let desk = self.clone();
        let other = std::thread::spawn(move || {
            if let Some(errors) = errors {
                desk.keep(id, errors);
            }
        });
        if let Some(output) = child.stdout.take() {
            self.keep(id, output);
        }
        let _ = other.join();
        let status = child.wait()?;
        if status.success() {
            return Ok(None);
        }
        use std::os::unix::process::ExitStatusExt;
        if status.signal().is_some() {
            return Ok(Some("Stopped.".into()));
        }
        let text = self.state().run(id).map(|run| run.lines.join("\n")).unwrap_or_default();
        Ok(Some(failure_in(&text)))
    }

    fn keep(&self, id: u64, from: impl Read) {
        let mut reader = BufReader::new(from);
        let mut line = Vec::new();
        while reader.read_until(b'\n', &mut line).is_ok_and(|read| read > 0) {
            let text = String::from_utf8_lossy(&line).trim_end().replace('\t', "    ");
            self.with_run(id, |run| {
                run.lines.push(text);
                if run.lines.len() > KEPT_LINES {
                    run.lines.drain(..KEPT_LINES / 4);
                }
            });
            line.clear();
        }
    }

    /// Interrupts an operation as Control-C does.
    pub fn stop(&self, id: u64) {
        if let Some(child) = self.state().run(id).and_then(|run| run.child) {
            unsafe { libc::kill(child as libc::pid_t, libc::SIGINT) };
        }
    }

    /// Enrolls this Mac as an admin of a cluster in its own registry.
    pub fn connect(&self, uuid: String) {
        if self.change(|state| {
            let busy = state.connecting.is_some();
            if !busy {
                state.notice.clear();
                state.connecting = Some(uuid.clone());
            }
            busy
        }) {
            return;
        }
        let desk = self.clone();
        self.behind(move || {
            let failure = desk.enroll(&uuid).err();
            if failure.is_some() {
                let _ = desk.commands.send(Ask::CancelJoin);
            }
            desk.change(|state| {
                state.connecting = None;
                state.arrived = failure.is_none();
                state.notice = failure.unwrap_or_default();
            });
        });
    }

    fn enroll(&self, uuid: &str) -> Result<(), String> {
        let text = self.quiet(&["addDevice", uuid, "admin"])?;
        let invitation = text.lines().find_map(link::parse).ok_or("Mothership gave no enrollment link.")?;
        let device = invitation.id;
        let _ = self.commands.send(Ask::Join(Box::new(invitation)));
        let until = Instant::now() + Duration::from_secs(60);
        let code = loop {
            std::thread::sleep(Duration::from_millis(200));
            let state = self.cluster.lock().unwrap_or_else(PoisonError::into_inner);
            match &state.joining {
                Some(joining) if !joining.failure.is_empty() => return Err(joining.failure.clone()),
                Some(joining) if joining.connected => break joining.code.ok_or("This Mac could not make its code.")?,
                _ if Instant::now() > until => return Err("The cluster’s management address did not answer from this Mac.".into()),
                _ => {}
            }
        };
        self.quiet(&["approveDevice", uuid, &hex(&device), &format!("{code:06}")])?;
        while Instant::now() < until {
            std::thread::sleep(Duration::from_millis(200));
            let state = self.cluster.lock().unwrap_or_else(PoisonError::into_inner);
            match &state.joining {
                None => return Ok(()),
                Some(joining) if !joining.failure.is_empty() => return Err(joining.failure.clone()),
                Some(_) => {}
            }
        }
        Err("The cluster approved this Mac but did not answer it.".into())
    }

    /// The number that ties an upgrade's plan to its start.
    pub fn upgrade_id(&self) -> String {
        const NAME: &str = "upgrade-operation";
        if let Some(id) = self.host.load(NAME).filter(|id| id.len() == 32) {
            return id;
        }
        let Some(mut bytes) = client::generate_key() else { return String::new() };
        bytes[0] |= 0x10;
        let id = hex(&bytes[..16]);
        self.host.save(NAME, &id);
        id
    }

    /// The next upgrade gets its own number once this one is done.
    pub fn forget_upgrade_after(&self, run: u64) {
        self.change(|state| state.updating = Some(run));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HELP: &str = "the following operations are available:\n\
        deploy [target: local|clusterName|clusterUUID] [json|-|@path] [path to container blob] [--submit-only|--wait[=seconds]]\n\
        \t--wait waits for the deployment's outcome\n\
        queryOrigin [site cluster] | revokeOrigin [site cluster]\n\
        \tone line for two\n\
        addDevice [name|clusterUUID] viewer|operator|admin [optional forwarders: address:port,...]\n\
        syncSecretStore [optional --replace cluster|clusterUUID|credential/name]\n\
        faultMachine [machineUUID] hard-reboot\n\
        removeCluster [name|clusterUUID] [--resume|--offline]\n\
        setSource [name|clusterUUID] [IPv4[,IPv4]|--keep] [--bind IPv4/32[,IPv4/32]|--bind --clear]\n\
        faultCluster [name|clusterUUID] link|crash|flap [durationMs]\n\
        faultCluster [name|clusterUUID] kill [machine index]\n\
        printClusters\n";

    fn named(name: &str) -> Operation {
        parse_help(HELP).into_iter().find(|operation| operation.name == name).unwrap_or_default()
    }

    fn answers(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
    }

    #[test]
    fn reads_every_operation() {
        let names: Vec<String> = parse_help(HELP).into_iter().map(|operation| operation.name).collect();
        assert_eq!(names, ["deploy", "queryOrigin", "revokeOrigin", "addDevice", "syncSecretStore", "faultMachine", "removeCluster", "setSource", "faultCluster", "faultCluster", "printClusters"]);
        assert_eq!(named("revokeOrigin").about, "one line for two");
    }

    #[test]
    fn asks_for_what_an_operation_takes() {
        let form = form(&named("addDevice"), "Add", "prod", "");
        assert_eq!((form.fields.len(), form.fields[0].value.as_str()), (4, "prod"));
        assert!(form.fields[2].optional);
        assert_eq!(form.fields[1].kind, FieldKind::Choice(answers(&["viewer", "operator", "admin"])));
        let (words, _) = arguments(&named("faultMachine"), &answers(&["7", ""])).unwrap_or_default();
        assert_eq!(words, ["faultMachine", "7", "hard-reboot"]);
        let (words, _) = arguments(&named("removeCluster"), &answers(&["prod", "", "--x 'a b'"])).unwrap_or_default();
        assert_eq!(words, ["removeCluster", "prod", "--x", "a b"]);
        let (words, _) = arguments(&named("syncSecretStore"), &answers(&["prod", ""])).unwrap_or_default();
        assert_eq!(words, ["syncSecretStore", "--replace", "prod"]);
    }

    #[test]
    fn each_form_of_an_operation_can_be_opened() {
        let operations = parse_help(HELP);
        let forms: Vec<&Operation> = operations.iter().filter(|operation| operation.name == "faultCluster").collect();
        for form in &forms {
            assert_eq!(find(&operations, &form.syntax).map(|found| &found.syntax), Some(&form.syntax));
        }
        assert_eq!(forms.iter().map(|form| called(&operations, form)).collect::<Vec<_>>(), ["faultCluster", "faultCluster kill"]);
        assert_eq!(called(&operations, &named("faultMachine")), "faultMachine");
        assert_eq!(find(&operations, "deploy").map(|found| found.name.as_str()), Some("deploy"));
    }

    #[test]
    fn brackets_inside_brackets_are_one_question() {
        let run = |name: &str, words: &[&str]| arguments(&named(name), &answers(words)).unwrap_or_default().0;
        let form = form(&named("setSource"), "Set", "prod", "");
        assert_eq!(form.fields.iter().map(|field| field.optional).collect::<Vec<_>>(), [false, false, true, true]);
        assert_eq!(run("setSource", &["prod", "--keep", "", ""]), ["setSource", "prod", "--keep"]);
        assert_eq!(run("setSource", &["prod", "10.0.0.1", "10.0.0.2/32", ""]), ["setSource", "prod", "10.0.0.1", "--bind", "10.0.0.2/32"]);
        assert_eq!(run("setSource", &["prod", "--keep", "--bind --clear", ""]), ["setSource", "prod", "--keep", "--bind", "--clear"]);
        // Not a choice, because nothing takes the brackets themselves.
        let deploy = super::form(&named("deploy"), "Deploy", "prod", "");
        assert_eq!((&deploy.fields[3].kind, deploy.fields[3].label.as_str()), (&FieldKind::Line, "--submit-only|--wait[=seconds]"));
        assert_eq!(run("deploy", &["prod", "@p", "/b", "--wait=9", ""]), ["deploy", "prod", "@p", "/b", "--wait=9"]);
    }

    #[test]
    fn mothership_marks_what_can_be_left_out() {
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../mothership/mothership.cpp");
        let source = std::fs::read_to_string(source).unwrap();
        for (name, given) in [
            ("resolveMachinePurchase", &["prod", "7", "release", "", ""][..]),
            ("confirmMachineGone", &["prod", "0x1", "", ""]),
            ("containerLogs", &["prod", "app", "", ""]),
        ] {
            let start = format!("message.append(\"{name} [");
            let line = source.lines().find_map(|line| line.trim().strip_prefix(&start)).unwrap();
            let operation = parse_help(&format!("{name} [{}", line.trim_end_matches("\\n\");"))).remove(0);
            let given = answers(given);
            let wanted: Vec<&str> = std::iter::once(name).chain(given.iter().map(String::as_str).filter(|word| !word.is_empty())).collect();
            assert_eq!(arguments(&operation, &given).map(|(words, _)| words), Ok(answers(&wanted)));
        }
    }

    #[test]
    fn keeps_json_out_of_the_arguments() {
        let deploy = named("deploy");
        let secret = r#"{"token":"hidden"}"#;
        let (words, input) = arguments(&deploy, &answers(&["prod", secret, "/a b", "", ""])).unwrap_or_default();
        assert_eq!((words.as_slice(), input.as_deref()), (answers(&["deploy", "prod", "-", "/a b"]).as_slice(), Some(secret)));
        assert_eq!(shown(&answers(&["x", secret, "a b"])), "mothership x '{…}' 'a b'");
        assert!(arguments(&deploy, &answers(&["prod", "", "/a", "", ""])).is_err());
    }

    #[test]
    fn reads_listings_and_failures() {
        let text = "printClusters success=1 count=1\n  name=My cluster clusterUUID=0x00ab deploymentMode=remote lastRefreshFailure=\n    architecture=arm64\n";
        let rows = rows(text);
        assert_eq!((rows.len(), rows[0]["name"].as_str(), rows[0]["clusterUUID"].as_str()), (1, "My cluster", "0x00ab"));
        assert_eq!(plain_hex("0x00AB"), plain_hex("ab"));
        assert_eq!(failure_in("starting\nx success=0 failure=no such cluster\n"), "no such cluster");
        assert_eq!(failure_in("usage: x\n"), "usage: x");
        // Whatever Mothership warns about, the real reason is shown.
        assert_eq!(failure_in("no such command\nwarning: No vault is linked.\n"), "no such command");
        assert_eq!(failure_in("x success=0 failure=refused\nwarning: copy failure=locked\n"), "refused");
    }

    /// A desk whose Mothership is this shell script.
    fn desk(name: &str, script: &str) -> Desk {
        use std::os::unix::fs::PermissionsExt;
        let program = std::env::temp_dir().join(format!("prodigy-desk-{}-{name}", std::process::id()));
        std::fs::write(&program, format!("#!/bin/sh\n{script}\n")).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).unwrap();
        let commands = std::sync::mpsc::channel().0;
        Desk { program, host: Arc::new(crate::panels::tests::Quiet::default()), state: Arc::default(), cluster: Arc::default(), commands }
    }

    fn wait(desk: &Desk, done: impl Fn(&DeskState) -> bool) {
        let until = Instant::now() + Duration::from_secs(20);
        while !done(&desk.state()) {
            assert!(Instant::now() < until, "nothing happened");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn a_listing_belongs_to_the_cluster_it_was_asked_for() {
        // The first cluster answers after the second.
        let desk = desk("listing", "[ $2 = old ] && sleep 1\necho \"  dns=$2\"");
        desk.refresh_domains("old");
        desk.refresh_domains("new");
        wait(&desk, |state| !state.domains.busy);
        std::thread::sleep(Duration::from_millis(1500));
        assert_eq!(desk.state().domains.rows.as_ref().unwrap()[0]["dns"], "new");
        desk.refresh_domains("old");
        assert!(desk.state().domains.rows.is_none());
        wait(&desk, |state| !state.domains.busy);
        assert_eq!(desk.state().domains.rows.as_ref().unwrap()[0]["dns"], "old");
        let _ = std::fs::remove_file(&desk.program);
    }

    #[test]
    fn another_plan_gets_another_number() {
        let conflict = "upgrade admission operation identity conflicts with existing immutable record";
        let script = format!("[ $2 = same ] && echo x failure=not reachable && exit 1\necho x failure={conflict}\nexit 1");
        let desk = desk("plan", &script);
        let first = desk.upgrade_id();
        assert_eq!((first.len(), desk.upgrade_id()), (32, first.clone()));
        let plan = |target: &str| {
            let run = desk.launch(answers(&["planUpgrade", target]), None);
            wait(&desk, |state| state.run(run).is_some_and(|run| run.outcome != Outcome::Running));
        };
        plan("same");
        assert_eq!(desk.upgrade_id(), first);
        plan("other");
        assert_ne!(desk.upgrade_id(), first);
        let _ = std::fs::remove_file(&desk.program);
    }

    #[test]
    fn a_second_cluster_waits_for_the_first_to_connect() {
        let desk = desk("connect", "sleep 1\nexit 1");
        desk.connect("first".into());
        desk.connect("second".into());
        assert_eq!(desk.state().connecting.as_deref(), Some("first"));
        wait(&desk, |state| state.connecting.is_none());
        let _ = std::fs::remove_file(&desk.program);
    }

    #[test]
    fn reads_a_plan() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../../examples/hello-prodigy/hello-prodigy-v2.deployment.plan.v1.json");
        let plan = read_plan(&path).unwrap_or_default();
        assert_eq!((plan.name.as_str(), plan.containers, plan.memory_mb, plan.cores, plan.canaries), ("HelloProdigy", 1, 128, 1, 0));
        assert!(!read_artifact(&path).unwrap_or_default().built);
    }
}
