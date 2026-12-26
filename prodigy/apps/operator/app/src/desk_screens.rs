//! The pages that only a Mac with Mothership shows.

use crate::desk::{self, DeskState, Outcome, Run};
use crate::model::Health;
use crate::paint::{Kind, Weight, line, rect};
use crate::screens::{View, plural};
use crate::shape::Icon;
use crate::{Action, Page, desk::Listing};
use Weight::{Bold, Medium, Mono, Regular, Semibold};

/// An operation offered on a page: its name, what it does, and a note.
type Offer = (&'static str, &'static str, &'static str);

const CLUSTERS: &[Offer] = &[
    ("createCluster", "Create a cluster", "Buys or adopts machines, installs Prodigy and starts it."),
    ("addManagementEndpoint", "Give a cluster an address for devices", "A public IPv6 address and port. Devices need it to connect."),
    ("recommendClusterForApplications", "Find the cheapest cluster for some apps", "Compares AWS, GCP and Azure prices."),
    ("estimateClusterHourlyCost", "Estimate what a cluster costs", "For the machines you name."),
    ("resumeClusterCreation", "Resume an interrupted creation", ""),
    ("restoreSecretStore", "Restore clusters from 1Password", "Brings clusters and credentials into this Mac."),
    ("removeCluster", "Remove a cluster", "Stops Prodigy and gives up its machines."),
];

const DOMAINS: &[Offer] = &[
    ("upsertDNSBinding", "Point a domain at the cluster", ""),
    ("deleteDNSBinding", "Remove a domain", ""),
    ("enableClusterDNSACME", "Turn on automatic certificates", "Needs a DNS credential and an ACME account."),
    ("rotateClusterDNSCredential", "Change the DNS credential", ""),
    ("upsertTlsVaultFactory", "Set up an app’s own certificates", ""),
    ("mintClientTlsIdentity", "Make a client certificate", ""),
    ("transferPublicTlsCertificates", "Move certificates to a replacement cluster", "Dev clusters only."),
    ("registerRoutableSubnet", "Add a public address range", ""),
    ("pullRoutableSubnets", "Show public address ranges", ""),
];

const CREDENTIALS: &[Offer] = &[
    ("createProviderCredential", "Add a provider credential", "Lets Mothership manage machines or domains at a provider."),
    ("removeProviderCredential", "Remove a provider credential", "Refused while a cluster uses it."),
    ("upsertApiCredentialSet", "Set an app’s credentials", "Running containers receive them without a restart."),
    ("credentialExpiryNotifications", "Show credentials that expire soon", ""),
    ("createACMEAccount", "Add a certificate account", "For Let’s Encrypt and other ACME services."),
    ("configureSecretStore", "Keep copies in 1Password", "Every cluster’s keys and each provider credential."),
    ("syncSecretStore", "Copy changes to 1Password now", ""),
    ("restoreSecretStore", "Restore from 1Password", ""),
];

const UPDATE: &[Offer] = &[
    ("inspectUpgradeBundle", "1. Check a bundle", "Verifies it and shows which versions it can replace. Changes nothing."),
    ("planUpgrade", "2. Plan the update", "Records whether this cluster can take it. Changes nothing."),
    ("updateProdigy", "3. Update Prodigy", "Restarts Prodigy on each machine. Needs the bundle you planned."),
    ("upgradeRolloutReport", "Show how the update is going", "One line for each machine."),
];

const DEVICES: &[Offer] = &[("addManagementEndpoint", "Give a cluster an address for devices", "")];

/// What an offered operation's form is called.
pub fn offer_title(name: &str) -> Option<&'static str> {
    let title = [CLUSTERS, DOMAINS, CREDENTIALS, UPDATE, DEVICES].into_iter().flatten().find(|offer| offer.0 == name)?.1;
    Some(title.trim_start_matches(|letter: char| letter.is_ascii_digit() || letter == '.' || letter == ' '))
}

pub fn size_text(bytes: u64) -> String {
    let megabytes = bytes as f64 / 1e6;
    if megabytes < 0.1 { format!("{:.0} KB", bytes as f64 / 1e3) } else if megabytes < 10.0 { format!("{megabytes:.1} MB") } else { format!("{megabytes:.0} MB") }
}

fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn took(run: &Run) -> String {
    let seconds = if run.outcome == Outcome::Running { run.began.elapsed() } else { run.took }.as_secs();
    if seconds < 60 { format!("{seconds} s") } else { format!("{} min {} s", seconds / 60, seconds % 60) }
}

impl View<'_, '_> {
    /// Rows that each open an operation's form.
    fn offers(&mut self, x: f32, y: f32, w: f32, offers: &[Offer]) -> f32 {
        let (ink, sub) = (self.ink(), self.sub());
        self.card(x, y, w, 2.0, |v, x, y, w| {
            let mut y = y;
            for (index, (name, title, note)) in offers.iter().enumerate() {
                if index > 0 {
                    v.p.rule(x, y, w);
                }
                let tall = if note.is_empty() { 44.0 } else { 58.0 };
                v.p.press(rect(x - 8.0, y + 2.0, w + 16.0, tall - 4.0), Action::Operation((*name).to_owned()));
                v.p.text(x, y + 11.0, w - 30.0, title, 15.0, Medium, ink);
                if !note.is_empty() {
                    v.p.text(x, y + 31.0, w - 30.0, note, 13.0, Regular, sub);
                }
                v.p.icon(Icon::Forward, x + w - 14.0, y + (tall - 14.0) * 0.5, 14.0, sub);
                y += tall;
            }
            y
        }) + 20.0
    }

    fn section(&mut self, x: f32, y: f32, w: f32, text: &str) -> f32 {
        let ink = self.ink();
        y + self.p.text(x, y, w, text, 15.0, Semibold, ink) + 8.0
    }

    /// A page title with a button at its right.
    fn titled(&mut self, x: f32, y: f32, w: f32, title: &str, button: &str, action: Action) -> f32 {
        let width = self.p.button_width(button, 14.0);
        let end = self.title(x, y, w - width - 16.0, title);
        self.p.button(rect(x + w - width, y + 3.0, width, 36.0), button, 14.0, Kind::Plain, None, action);
        end
    }

    fn mono_box(&mut self, x: f32, y: f32, w: f32, text: &str) -> f32 {
        let ink = self.ink();
        self.card(x, y, w, 14.0, |v, x, y, w| y + v.mono(x, y, w, std::iter::once(text), ink))
    }

    /// Fixed-width text, broken where the box ends. Returns its height.
    fn mono<'t>(&mut self, x: f32, y: f32, w: f32, lines: impl Iterator<Item = &'t str>, color: oxide_renderer_api::Color) -> f32 {
        const SIZE: f32 = 12.0;
        let letter = (self.p.width("MMMMMMMMMMMMMMMMMMMM", SIZE, Mono) / 20.0).max(1.0);
        let room = ((w / letter) as usize).max(8);
        let tall = line(SIZE) + 1.0;
        let mut below = y;
        for text in lines {
            let letters: Vec<char> = text.chars().collect();
            for part in letters.chunks(room).chain(letters.is_empty().then_some(&[][..])) {
                self.p.text(x, below, w + letter, &part.iter().collect::<String>(), SIZE, Mono, color);
                below += tall;
            }
        }
        below - y
    }

    /// The Mac's own list of clusters, shown first and until one is joined.
    pub fn registry(&mut self, x: f32, y: f32, w: f32) -> f32 {
        let Some(desk) = self.desk else { return y };
        let (ink, sub, bad) = (self.ink(), self.sub(), self.p.theme.bad);
        let mut y = self.title(x, y, w, "Clusters") + 6.0;
        y = self.note(x, y, w, "The clusters that Mothership manages from this Mac.") + 20.0;
        for text in [&desk.failure, &desk.notice, &self.ui.notice] {
            if !text.is_empty() {
                y += self.p.para(x, y, w, text, 14.0, Medium, bad) + 14.0;
            }
        }
        let state = self.state;
        match &desk.clusters {
            None if desk.failure.is_empty() => y = self.note(x, y, w, "Asking Mothership…") + 20.0,
            None => {}
            Some(clusters) if clusters.is_empty() => {
                y = self.card(x, y, w, 18.0, |v, x, y, w| {
                    let y = y + v.p.text(x, y, w, "No clusters yet", 17.0, Semibold, ink) + 3.0;
                    v.note(x, y, w, "Create one, or restore the ones you keep in 1Password.")
                }) + 20.0;
            }
            Some(clusters) => {
                y = self.card(x, y, w, 2.0, |v, x, y, w| {
                    let mut y = y;
                    for (index, cluster) in clusters.iter().enumerate() {
                        if index > 0 {
                            v.p.rule(x, y, w);
                        }
                        let joined = state.clusters.iter().position(|saved| desk.registered(&saved.cluster) == Some(cluster));
                        let connecting = desk.connecting.as_deref() == Some(cluster.uuid.as_str());
                        let label = if joined.is_some() { "Open" } else if connecting { "Connecting…" } else { "Connect" };
                        let button = v.p.button_width(label, 14.0);
                        v.p.text(x, y + 12.0, w - button - 14.0, &cluster.name, 16.0, Medium, ink);
                        let place = if cluster.provider.is_empty() || cluster.provider == "unknown" { String::new() } else { format!(", {}", cluster.provider) };
                        v.p.text(x, y + 35.0, w - button - 14.0, &format!("{}{place}", cluster.mode), 13.0, Regular, sub);
                        let area = rect(x + w - button, y + 15.0, button, 36.0);
                        match joined {
                            Some(at) => v.p.button(area, label, 14.0, Kind::Plain, None, Action::Cluster(at)),
                            None if connecting => {
                                v.p.right(x, y + 24.0, w, label, 14.0, Regular, sub);
                            }
                            None => v.p.button(area, label, 14.0, Kind::Primary, None, Action::Connect(cluster.uuid.clone())),
                        }
                        y += 66.0;
                    }
                    y
                }) + 20.0;
            }
        }
        self.offers(x, y, w, CLUSTERS)
    }

    /// Says so when this Mac's Mothership does not manage the open cluster.
    fn unmanaged(&mut self, x: f32, y: f32, w: f32) -> Option<f32> {
        let desk = self.desk?;
        let managed = self.state.cluster().is_some_and(|saved| desk.registered(&saved.cluster).is_some());
        if managed || desk.clusters.is_none() {
            return None;
        }
        let text = format!("{} is not in this Mac’s Mothership registry. Restore it from 1Password to manage it here.", self.cluster_name());
        let y = self.note(x, y, w, &text) + 16.0;
        Some(self.offers(x, y, w, &CREDENTIALS[CREDENTIALS.len() - 1..]))
    }

    fn listing(&mut self, x: f32, y: f32, w: f32, list: &Listing, empty: &str, each: impl Fn(&desk::Row) -> (String, String, String)) -> f32 {
        let (ink, sub, bad) = (self.ink(), self.sub(), self.p.theme.bad);
        let mut y = y;
        if !list.failure.is_empty() {
            y += self.p.para(x, y, w, &list.failure, 14.0, Medium, bad) + 16.0;
        }
        let Some(rows) = &list.rows else {
            return if list.busy { self.note(x, y, w, "Asking Mothership…") + 20.0 } else { y };
        };
        if rows.is_empty() {
            return self.note(x, y, w, empty) + 20.0;
        }
        self.card(x, y, w, 2.0, |v, x, y, w| {
            let mut y = y;
            for (index, row) in rows.iter().enumerate() {
                if index > 0 {
                    v.p.rule(x, y, w);
                }
                let (name, note, side) = each(row);
                v.p.text(x, y + 10.0, w * 0.62, &name, 15.0, Medium, ink);
                v.p.text(x, y + 31.0, w, &note, 13.0, Regular, sub);
                v.p.right(x + w * 0.62, y + 11.0, w * 0.38, &side, 13.0, Regular, sub);
                y += 60.0;
            }
            y
        }) + 20.0
    }

    pub fn domains(&mut self, x: f32, y: f32, w: f32) -> f32 {
        let Some(desk) = self.desk else { return y };
        let y = self.titled(x, y, w, "Domains and TLS", "Refresh", Action::Refresh) + 18.0;
        if let Some(end) = self.unmanaged(x, y, w) {
            return end;
        }
        let get = |row: &desk::Row, key: &str| row.get(key).cloned().unwrap_or_default();
        let y = self.listing(x, y, w, &desk.domains, "No domain points at this cluster yet.", |row| {
            // provider/zone/name/type
            let dns = get(row, "dns");
            let words: Vec<&str> = dns.split('/').collect();
            let part = |at: usize| words.get(at).copied().unwrap_or_default().to_owned();
            (part(2), format!("{} {}, managed at {}", part(3), get(row, "address"), part(0)), get(row, "bindingName"))
        });
        self.offers(x, y, w, DOMAINS)
    }

    pub fn credentials(&mut self, x: f32, y: f32, w: f32) -> f32 {
        let Some(desk) = self.desk else { return y };
        let y = self.titled(x, y, w, "Credentials", "Refresh", Action::Refresh) + 18.0;
        let get = |row: &desk::Row, key: &str| row.get(key).cloned().unwrap_or_default();
        let y = self.listing(x, y, w, &desk.credentials, "No provider credentials on this Mac yet.", |row| {
            let scope = get(row, "scope");
            let shared = if get(row, "allowPropagateToProdigy") == "1" { "also given to clusters" } else { "stays on this Mac" };
            (get(row, "name"), if scope.is_empty() { shared.into() } else { format!("{scope}, {shared}") }, get(row, "provider"))
        });
        self.offers(x, y, w, CREDENTIALS)
    }

    pub fn update(&mut self, x: f32, y: f32, w: f32) -> f32 {
        let y = self.title(x, y, w, "Update Prodigy") + 18.0;
        if let Some(end) = self.unmanaged(x, y, w) {
            return end;
        }
        let state = self.state;
        let mut versions: Vec<(&str, usize)> = Vec::new();
        for machine in state.live.report.iter().flat_map(|report| &report.machines) {
            match versions.iter_mut().find(|(version, _)| *version == machine.version) {
                Some((_, count)) => *count += 1,
                None => versions.push((&machine.version, 1)),
            }
        }
        let running = match versions.as_slice() {
            [] => String::new(),
            [(version, count)] => format!("All {count} machines run Prodigy {version}."),
            many => many.iter().map(|(version, count)| format!("{} on {version}", plural(*count, "machine"))).collect::<Vec<_>>().join(", ") + ".",
        };
        let y = if running.is_empty() { y } else { self.note(x, y, w, &running) + 18.0 };
        let y = self.offers(x, y, w, UPDATE);
        self.note(x, y, w, "Run a bundle through a test cluster first, and update a live one only after that passes without downtime.") + 20.0
    }

    pub fn deploy(&mut self, x: f32, y: f32, w: f32) -> f32 {
        let Some(desk) = self.desk else { return y };
        let (ink, sub, warn, bad) = (self.ink(), self.sub(), self.p.theme.warn, self.p.theme.bad);
        let deploy = &desk.deploy;
        let title = deploy.plan.as_ref().map_or("Deploy an app".to_owned(), |plan| format!("Deploy {}", plan.name));
        let top = y;
        let mut y = self.title(x, y, w, &title) + 4.0;
        if let Some(end) = self.unmanaged(x, y + 14.0, w) {
            return end;
        }
        y = match &deploy.artifact {
            Some(artifact) => self.note(x, y, w, &format!("{}, {}", file_name(&artifact.path), size_text(artifact.bytes))),
            None => self.note(x, y, w, "Choose the app’s deployment plan and the container Discombobulator built."),
        } + 20.0;
        let split = w >= 820.0;
        let (left, beside) = if split { (w - 380.0, 340.0) } else { (w, w) };

        let run = deploy.run.and_then(|id| desk.run(id));
        let going = run.is_some_and(|run| run.outcome == Outcome::Running);
        if run.is_none() {
            let half = (left - 10.0) * 0.5;
            let plan_name = deploy.plan.as_ref().map(|plan| file_name(&plan.path).to_owned());
            let container_name = deploy.artifact.as_ref().map(|artifact| file_name(&artifact.path).to_owned());
            for (at, name, empty, action) in [(x, plan_name, "Choose the plan", Action::ChoosePlan), (x + half + 10.0, container_name, "Choose the container", Action::ChooseContainer)] {
                self.p.button(rect(at, y, half, 44.0), name.as_deref().unwrap_or(empty), 14.0, Kind::Plain, Some(Icon::Document), action);
            }
            y += 44.0 + 20.0;
        }
        if !deploy.notice.is_empty() {
            y += self.p.para(x, y, left, &deploy.notice, 14.0, Medium, bad) + 16.0;
        }
        let Some(plan) = &deploy.plan else { return y };

        let state = self.state;
        let application = state.live.report.iter().flat_map(|report| &report.applications).find(|application| application.name == plan.name);
        let newest = application.and_then(|application| application.deployments.iter().max_by_key(|deployment| deployment.version));
        let old = application.and_then(|application| application.deployments.iter().filter(|deployment| run.is_none() || deployment.version <= deploy.before).max_by_key(|deployment| deployment.version));
        let sent = newest.filter(|deployment| run.is_some() && deployment.version > deploy.before);

        y = self.section(x, y, left, &old.map_or("What it asks for".to_owned(), |old| format!("What changes from version {}", old.version)));
        let memory = |megabytes: u64| if megabytes < 1024 { format!("{megabytes} MB") } else { format!("{} GB", trim(megabytes as f64 / 1024.0)) };
        let each = old.and_then(|old| old.containers.first());
        let mut facts = vec![
            ("Containers", old.map(|old| old.target.to_string()), plan.containers.to_string()),
            ("Memory each", each.map(|each| memory(each.memory_mb)), memory(plan.memory_mb)),
            ("CPU each", each.map(|each| plural(each.cores as usize, "core")), plural(plan.cores as usize, "core")),
        ];
        if plan.stateful {
            // A stateful plan names its shape in ways a count does not cover.
            facts.remove(0);
        }
        let canaries = if plan.canaries == 0 { "None".to_owned() } else { format!("{} for {}", plan.canaries, plural(plan.canary_minutes as usize, "minute")) };
        facts.push(("Canaries", None, canaries));
        y = self.card(x, y, left, 2.0, |v, x, y, w| {
            let mut y = y;
            for (index, (name, before, after)) in facts.iter().enumerate() {
                if index > 0 {
                    v.p.rule(x, y, w);
                }
                v.p.text(x, y + 12.0, w * 0.25, name, 14.0, Regular, sub);
                v.p.text(x + w * 0.26, y + 12.0, w * 0.32, before.as_deref().unwrap_or_default(), 14.0, Regular, sub);
                let same = before.as_ref().is_none_or(|before| before == after);
                v.p.text(x + w * 0.6, y + 12.0, w * 0.4, after, 14.0, if same { Medium } else { Bold }, ink);
                y += 43.0;
            }
            y
        }) + 24.0;

        let built = deploy.artifact.as_ref().is_some_and(|artifact| artifact.built);
        if let (Some(_), None) = (&deploy.artifact, run) {
            y = self.section(x, y, left, "Checked before anything is sent");
            let short = state.live.issues.iter().flatten().find(|issue| issue.open() && issue.schema().is_some());
            y = self.card(x, y, left, 4.0, |v, x, y, w| {
                let good = v.p.theme.good;
                let mut y = y + 12.0;
                let (icon, color, title, note) = if built {
                    (Icon::Check, good, "The container was built by Discombobulator", "Mothership checks its digest, size and references when you deploy.")
                } else {
                    (Icon::Close, bad, "Discombobulator did not build this container", "Prodigy runs only containers that it built.")
                };
                v.p.icon(icon, x, y + 9.0, 18.0, color);
                v.p.text(x + 32.0, y, w - 32.0, title, 15.0, Semibold, ink);
                v.p.text(x + 32.0, y + 21.0, w - 32.0, note, 13.0, Regular, sub);
                y += 50.0;
                if let Some((issue, schema)) = short.and_then(|issue| Some((issue, issue.schema()?))) {
                    v.p.rule(x, y, w);
                    y += 12.0;
                    let width = v.p.button_width("Review budget", 13.0);
                    v.p.icon(Icon::Warning, x, y + 9.0, 18.0, warn);
                    v.p.text(x + 32.0, y, w - 44.0 - width, "The cluster may be short of room", 15.0, Semibold, ink);
                    v.p.text(x + 32.0, y + 21.0, w - 44.0 - width, &format!("{}.", issue.title()), 13.0, Regular, sub);
                    v.p.button(rect(x + w - width, y + 2.0, width, 34.0), "Review budget", 13.0, Kind::Plain, None, Action::Review { schema: schema.to_owned(), by: i64::from(issue.needs().max(1)) });
                    y += 50.0;
                }
                y
            }) + 24.0;
        }

        if let Some(run) = run {
            y = self.outcome(x, y, left, run) + 14.0;
            if !going {
                let label = "Deploy something else";
                let width = self.p.button_width(label, 15.0);
                self.p.button(rect(x, y, width, 42.0), label, 15.0, Kind::Plain, None, Action::ClearDeploy);
                y += 42.0 + 20.0;
            }
        } else if built {
            let label = format!("Deploy {}", plan.name);
            let width = self.p.button_width(&label, 15.0);
            self.p.button(rect(x, y, width, 44.0), &label, 15.0, Kind::Primary, None, Action::Deploy);
            let cancel = self.p.button_width("Cancel", 15.0);
            self.p.button(rect(x + width + 10.0, y, cancel, 44.0), "Cancel", 15.0, Kind::Plain, None, Action::ClearDeploy);
            if let Some(old) = old {
                let at = x + width + cancel + 24.0;
                self.p.text(at, y + 12.0, x + left - at, &format!("Version {} serves until the new one is healthy.", old.version), 13.0, Regular, sub);
            }
            y += 44.0 + 24.0;
        }

        // What will happen, and how far it has come.
        let (at, start) = if split { (x + left + 40.0, top + 10.0) } else { (x, y) };
        let mut end = self.section(at, start, beside, if run.is_some() { "What is happening" } else { "What will happen" });
        let failed = run.is_some_and(|run| matches!(run.outcome, Outcome::Failed(_))) || sent.is_some_and(|sent| sent.state == "failed");
        let reached = match (run, sent) {
            (None, _) => -1,
            (Some(_), None) => 0,
            (Some(_), Some(sent)) => match sent.state.as_str() {
                "none" | "waiting" | "canaries" => 1,
                "running" => 4,
                _ => 2,
            },
        };
        let mut steps = vec![(0, "Send the container", format!("To the cluster’s {}", plural(state.live.report.as_ref().map_or(0, |report| report.machines.len()), "machine")))];
        if plan.canaries > 0 {
            steps.push((1, "Start the canaries", format!("They take a share of traffic for {}", plural(plan.canary_minutes as usize, "minute"))));
        }
        steps.push((2, if old.is_some() { "Replace the rest" } else { "Start the containers" }, sent.map_or("Each healthy before the next".into(), |sent| format!("{} of {} healthy", sent.healthy, sent.target))));
        steps.push((3, "Finish", old.map_or("The app is serving".into(), |old| format!("Version {} stops", old.version))));
        end = self.card(at, end, beside, 8.0, |v, x, y, w| {
            let (accent, line_color, good) = (v.p.theme.accent, v.p.theme.line, v.p.theme.good);
            let mut y = y + 6.0;
            for (index, name, note) in &steps {
                let now = *index == reached || (*index == 2 && reached == 1 && plan.canaries == 0);
                if *index < reached {
                    v.p.icon(Icon::Check, x, y + 6.0, 20.0, good);
                } else if now && failed {
                    v.p.icon(Icon::Warning, x, y + 6.0, 20.0, bad);
                } else {
                    let panel = v.p.theme.panel;
                    v.p.fill(rect(x + 1.0, y + 7.0, 18.0, 18.0), 9.0, if now { accent } else { line_color });
                    v.p.fill(rect(x + 3.0, y + 9.0, 14.0, 14.0), 7.0, panel);
                }
                v.p.text(x + 34.0, y, w - 34.0, name, 15.0, if now { Semibold } else { Regular }, if now || *index < reached { ink } else { sub });
                v.p.text(x + 34.0, y + 21.0, w - 34.0, note, 13.0, Regular, sub);
                y += 54.0;
            }
            y - 4.0
        }) + 24.0;
        end = self.section(at, end, beside, "The same as the command");
        let typed = match run {
            Some(run) => run.command.clone(),
            None => format!(
                "mothership deploy {} @{} {}",
                self.cluster_name(),
                file_name(&plan.path),
                deploy.artifact.as_ref().map_or("…", |artifact| file_name(&artifact.path))
            ),
        };
        end = self.mono_box(at, end, beside, &typed) + 24.0;
        end.max(y)
    }

    /// How a run stands, with its last lines.
    fn outcome(&mut self, x: f32, y: f32, w: f32, run: &Run) -> f32 {
        let (sub, bad, ink) = (self.sub(), self.p.theme.bad, self.ink());
        self.card(x, y, w, 14.0, |v, x, y, w| {
            let time = took(run);
            let side = v.p.width(&time, 13.0, Regular) + 4.0;
            let mut y = y + match &run.outcome {
                Outcome::Running => v.p.text(x, y, w - side, "Mothership is working…", 15.0, Semibold, ink),
                Outcome::Done => {
                    v.p.state(x, y, Health::Good, "Mothership finished", 15.0);
                    line(15.0)
                }
                Outcome::Failed(why) => v.p.para(x, y, w - side - 10.0, why, 15.0, Semibold, bad),
            };
            v.p.right(x, y - line(13.0) - 2.0, w, &time, 13.0, Regular, sub);
            if let Some(last) = run.lines.iter().rev().find(|line| !line.trim().is_empty()) {
                y += 6.0;
                y += v.mono(x, y, w, std::iter::once(last.as_str()), sub);
            }
            y += 12.0;
            let width = v.p.button_width("Show everything", 13.0);
            v.p.button(rect(x, y, width, 34.0), "Show everything", 13.0, Kind::Plain, None, Action::OpenRun(run.id));
            y + 34.0
        })
    }

    pub fn operations(&mut self, x: f32, y: f32, w: f32) -> f32 {
        let Some(desk) = self.desk else { return y };
        let (ink, sub, bad) = (self.ink(), self.sub(), self.p.theme.bad);
        let mut y = self.title(x, y, w, "All operations") + 6.0;
        y = self.note(x, y, w, "Everything Mothership can do. Type to search.") + 16.0;
        if !desk.failure.is_empty() {
            y += self.p.para(x, y, w, &desk.failure, 14.0, Medium, bad) + 14.0;
        }
        let wanted = self.ui.filter.to_lowercase();
        if !wanted.is_empty() {
            let raised = self.p.theme.raised;
            self.p.fill(rect(x, y, w, 40.0), 10.0, raised);
            let filter = format!("{}|", self.ui.filter);
            self.p.text(x + 14.0, y + 10.0, w - 60.0, &filter, 15.0, Medium, ink);
            self.p.icon(Icon::Close, x + w - 32.0, y + 11.0, 18.0, sub);
            self.p.hit(rect(x + w - 44.0, y, 44.0, 40.0), Action::ClearFilter);
            y += 40.0 + 18.0;
        } else if !desk.runs.is_empty() {
            y = self.section(x, y, w, "Recent");
            y = self.card(x, y, w, 2.0, |v, x, y, w| {
                let mut y = y;
                for (index, run) in desk.runs.iter().rev().take(5).enumerate() {
                    if index > 0 {
                        v.p.rule(x, y, w);
                    }
                    v.p.press(rect(x - 8.0, y + 2.0, w + 16.0, 40.0), Action::OpenRun(run.id));
                    v.p.text(x, y + 11.0, w * 0.6, &run.name, 15.0, Medium, ink);
                    let (words, color) = match &run.outcome {
                        Outcome::Running => (format!("Running, {}", took(run)), sub),
                        Outcome::Done => (format!("Finished in {}", took(run)), sub),
                        Outcome::Failed(_) => ("Failed".into(), bad),
                    };
                    v.p.right(x + w * 0.6, y + 13.0, w * 0.4 - 22.0, &words, 13.0, Regular, color);
                    v.p.icon(Icon::Forward, x + w - 14.0, y + 15.0, 14.0, sub);
                    y += 44.0;
                }
                y
            }) + 24.0;
        }
        let mut found = 0;
        for (group, name) in desk::GROUPS.iter().enumerate() {
            let matching: Vec<_> = desk
                .operations
                .iter()
                .filter(|operation| desk::group(&operation.name) == group)
                .filter(|operation| wanted.is_empty() || operation.name.to_lowercase().contains(&wanted) || operation.about.to_lowercase().contains(&wanted))
                .collect();
            if matching.is_empty() {
                continue;
            }
            found += matching.len();
            y = self.section(x, y, w, name);
            y = self.card(x, y, w, 2.0, |v, x, y, w| {
                let mut y = y;
                for (index, operation) in matching.iter().enumerate() {
                    if index > 0 {
                        v.p.rule(x, y, w);
                    }
                    let tall = if operation.about.is_empty() { 44.0 } else { 58.0 };
                    v.p.press(rect(x - 8.0, y + 2.0, w + 16.0, tall - 4.0), Action::Operation(operation.syntax.clone()));
                    v.p.text(x, y + 10.0, w - 30.0, &desk::called(&desk.operations, operation), 15.0, Medium, ink);
                    if let Some(about) = operation.about.lines().next() {
                        v.p.text(x, y + 31.0, w - 30.0, about, 13.0, Regular, sub);
                    }
                    v.p.icon(Icon::Forward, x + w - 14.0, y + (tall - 14.0) * 0.5, 14.0, sub);
                    y += tall;
                }
                y
            }) + 24.0;
        }
        if found == 0 && !wanted.is_empty() {
            y = self.note(x, y, w, "Nothing matches.") + 20.0;
        }
        y
    }

    pub fn run(&mut self, id: u64, x: f32, y: f32, w: f32) -> f32 {
        let Some(run) = self.desk.and_then(|desk| desk.run(id)) else { return y };
        let (ink, sub, bad) = (self.ink(), self.sub(), self.p.theme.bad);
        let mut y = self.back(x, y, "Back");
        y = self.title(x, y, w, &run.name) + 6.0;
        y += match &run.outcome {
            Outcome::Running => self.p.text(x, y, w, &format!("Running for {}", took(run)), 15.0, Medium, sub),
            Outcome::Done => {
                self.p.state(x, y, Health::Good, &format!("Finished in {}", took(run)), 15.0);
                line(15.0)
            }
            Outcome::Failed(why) => self.p.para(x, y, w, why, 15.0, Medium, bad),
        } + 16.0;
        let mut at = x;
        let running = run.outcome == Outcome::Running;
        for (label, action) in running.then_some(("Stop", Action::StopRun(id))).into_iter().chain([("Copy output", Action::CopyRun(id))]) {
            let width = self.p.button_width(label, 14.0);
            self.p.button(rect(at, y, width, 36.0), label, 14.0, Kind::Plain, None, action);
            at += width + 10.0;
        }
        y += 36.0 + 18.0;
        y = self.mono_box(x, y, w, &run.command) + 14.0;
        if run.lines.is_empty() {
            return y;
        }
        self.card(x, y, w, 14.0, |v, x, y, w| y + v.mono(x, y, w, run.lines.iter().map(String::as_str), ink)) + 24.0
    }

    /// The pages a Mac with Mothership adds, or `None` for the shared ones.
    pub fn desk_page(&mut self, x: f32, y: f32, w: f32) -> Option<f32> {
        self.desk?;
        if let Some(id) = self.ui.run {
            return Some(self.run(id, x, y, w));
        }
        Some(match self.ui.page {
            Page::Clusters => self.registry(x, y, w),
            Page::Deploy => self.deploy(x, y, w),
            Page::Domains => self.domains(x, y, w),
            Page::Credentials => self.credentials(x, y, w),
            Page::Update => self.update(x, y, w),
            Page::Operations => self.operations(x, y, w),
            _ => return None,
        })
    }

    pub fn working(desk: Option<&DeskState>) -> bool {
        desk.is_some_and(|desk| desk.runs.iter().any(|run| run.outcome == Outcome::Running))
    }
}

fn trim(value: f64) -> String {
    if value.fract() == 0.0 { format!("{value:.0}") } else { format!("{value:.1}") }
}
