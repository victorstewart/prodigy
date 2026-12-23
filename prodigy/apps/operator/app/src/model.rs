//! What the cluster reports, and what the screens say about it.

use serde::Deserialize;

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Report {
    pub machines: Vec<Machine>,
    pub applications: Vec<Application>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Machine {
    pub id: String,
    pub state: String,
    pub brain: bool,
    pub master: bool,
    pub reachable: bool,
    pub ready: bool,
    pub retiring: bool,
    pub rebooting: bool,
    #[serde(rename = "updatingOS")]
    pub updating_os: bool,
    pub hardware_failure: bool,
    pub uptime_ms: i64,
    pub region: String,
    pub zone: String,
    pub schema: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub addresses: Vec<String>,
    pub cores: u32,
    #[serde(rename = "memoryMB")]
    pub memory_mb: u64,
    #[serde(rename = "storageMB")]
    pub storage_mb: u64,
    pub version: String,
    pub containers: Vec<String>,
    pub hardware: Hardware,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Hardware {
    pub cpu: String,
    pub physical_cores: u32,
    #[serde(rename = "memoryMB")]
    pub memory_mb: u64,
    pub disks: Vec<Disk>,
    pub nics: Vec<Nic>,
    pub gpus: Vec<Gpu>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Disk {
    pub kind: String,
    #[serde(rename = "sizeMB")]
    pub size_mb: u64,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Nic {
    pub mbps: u64,
    pub up: bool,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Gpu {
    pub model: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Application {
    pub id: u16,
    pub name: String,
    pub deployments: Vec<Deployment>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Deployment {
    pub id: u64,
    pub version: u64,
    pub state: String,
    pub since_ms: i64,
    pub target: u32,
    pub healthy: u32,
    pub crashes: u32,
    pub hold: String,
    pub containers: Vec<Container>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Container {
    pub id: String,
    pub cores: u32,
    #[serde(rename = "memoryMB")]
    pub memory_mb: u64,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Load {
    pub machines: Vec<MachineLoad>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct MachineLoad {
    pub id: String,
    pub span_ms: u32,
    pub cpu_permille: u32,
    pub memory_total: u64,
    pub memory_used: u64,
    pub storage_total: u64,
    pub storage_used: u64,
    pub received: u64,
    pub sent: u64,
    pub containers: Vec<ContainerLoad>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ContainerLoad {
    pub id: String,
    pub deployment: u64,
    pub cpu_millis: u32,
    pub memory: u64,
    pub offers_metrics: bool,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Issues {
    pub issues: Vec<Issue>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Issue {
    pub id: u64,
    pub kind: String,
    pub application: u16,
    pub subject: String,
    pub detail: String,
    pub opened_at_ms: i64,
    pub resolved_at_ms: i64,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Budgets {
    pub budgets: Vec<Budget>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Budget {
    pub schema: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub lifetime: String,
    pub budget: u32,
    pub machines: u32,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Metrics {
    pub pending: bool,
    pub age_ms: i64,
    pub metrics: Vec<Metric>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Metric {
    pub group: String,
    pub name: String,
    pub unit: String,
    pub value: f64,
    pub step_seconds: u32,
    pub history: Vec<f64>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Access {
    pub id: String,
    pub name: String,
    pub role: String,
    pub state: String,
    pub secret: String,
    pub expires_at_ms: i64,
    pub devices: Vec<Device>,
    pub waiting: Vec<Waiting>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Device {
    pub id: String,
    pub name: String,
    pub role: String,
    pub enrolled_at_ms: i64,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Waiting {
    pub id: String,
    pub name: String,
    pub role: String,
    pub state: String,
    pub code: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Health {
    Good,
    Warn,
    Bad,
}

const GB: f64 = 1024.0 * 1024.0 * 1024.0;

impl Machine {
    /// Machines have no names; people know them by their private address.
    pub fn name(&self) -> String {
        let private = |text: &&String| {
            text.parse::<std::net::IpAddr>().is_ok_and(|address| match address {
                std::net::IpAddr::V4(v4) => v4.is_private(),
                std::net::IpAddr::V6(v6) => v6.is_unique_local(),
            })
        };
        let address = self.addresses.iter().find(private).or_else(|| self.addresses.first());
        address.cloned().unwrap_or_else(|| self.id.chars().skip(24).collect())
    }

    pub fn place(&self) -> &str {
        if self.zone.is_empty() { &self.region } else { &self.zone }
    }

    pub fn health(&self) -> (Health, &'static str) {
        if self.hardware_failure {
            (Health::Bad, "Hardware failed")
        } else if self.retiring {
            (Health::Warn, "Retiring")
        } else if self.updating_os {
            (Health::Warn, "Updating its system")
        } else if self.rebooting {
            (Health::Warn, "Restarting")
        } else if !self.reachable {
            (Health::Bad, "Not answering")
        } else if !self.ready {
            (Health::Warn, "Starting")
        } else {
            (Health::Good, "Healthy")
        }
    }

    pub fn hardware_text(&self) -> String {
        let hardware = &self.hardware;
        let mut parts = Vec::new();
        if !hardware.cpu.is_empty() {
            parts.push(hardware.cpu.clone());
        }
        parts.push(format!("{} cores", self.cores));
        parts.push(megabytes(if hardware.memory_mb > 0 { hardware.memory_mb } else { self.memory_mb }));
        for disk in &hardware.disks {
            parts.push(format!("{} {}", megabytes(disk.size_mb), disk.kind).trim_end().to_owned());
        }
        let nics: Vec<u64> = hardware.nics.iter().filter(|nic| nic.up && nic.mbps > 0).map(|nic| nic.mbps).collect();
        if let Some(first) = nics.first() {
            let speed = if *first >= 1000 { format!("{} Gb/s", first / 1000) } else { format!("{first} Mb/s") };
            parts.push(if nics.len() > 1 { format!("{} × {speed}", nics.len()) } else { speed });
        }
        parts.extend(hardware.gpus.iter().map(|gpu| gpu.model.clone()));
        parts.join(", ")
    }
}

impl Application {
    /// The deployment that serves, else the newest.
    pub fn current(&self) -> Option<&Deployment> {
        self.deployments
            .iter()
            .find(|deployment| deployment.state == "running")
            .or_else(|| self.deployments.iter().max_by_key(|deployment| deployment.version))
    }

    pub fn health(&self) -> (Health, String) {
        let Some(now) = self.current() else {
            return (Health::Good, "Not deployed".into());
        };
        let failed = now.state == "failed" || (now.healthy == 0 && now.target > 0);
        let health = if failed {
            Health::Bad
        } else if now.healthy < now.target {
            Health::Warn
        } else {
            Health::Good
        };
        (health, format!("{} of {} healthy", now.healthy, now.target))
    }
}

impl Report {
    pub fn application_of(&self, deployment: u64) -> Option<&Application> {
        self.applications
            .iter()
            .find(|application| application.deployments.iter().any(|known| known.id == deployment))
    }

    pub fn containers_healthy(&self) -> (u32, u32) {
        let current = self.applications.iter().filter_map(Application::current);
        current.fold((0, 0), |(healthy, target), now| (healthy + now.healthy, target + now.target))
    }

    /// One machine's containers, from its live load or else the report.
    pub fn containers_on(&self, machine: &Machine, load: Option<&MachineLoad>) -> Vec<Placed> {
        let named = |application: Option<&Application>| {
            application.map_or_else(|| ("Unknown".to_owned(), 0), |found| (found.name.clone(), found.id))
        };
        if let Some(load) = load.filter(|load| !load.containers.is_empty()) {
            return load
                .containers
                .iter()
                .map(|row| {
                    let (name, application) = named(self.application_of(row.deployment));
                    Placed { name, application, cpu_millis: Some(row.cpu_millis), memory: row.memory }
                })
                .collect();
        }
        let planned = |id: &String| {
            self.applications.iter().find_map(|application| {
                let mut containers = application.deployments.iter().flat_map(|known| &known.containers);
                let container = containers.find(|container| container.id == *id)?;
                let (name, number) = named(Some(application));
                Some(Placed { name, application: number, cpu_millis: None, memory: container.memory_mb << 20 })
            })
        };
        machine.containers.iter().filter_map(planned).collect()
    }
}

/// One container on one machine.
#[derive(Clone, Debug)]
pub struct Placed {
    pub name: String,
    pub application: u16,
    pub cpu_millis: Option<u32>,
    pub memory: u64,
}

/// The whole cluster's load.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Totals {
    pub cpu: f64,
    pub cores_used: f64,
    pub cores: f64,
    pub memory: f64,
    pub memory_used_gb: f64,
    pub memory_gb: f64,
    pub bits: f64,
}

impl Load {
    /// Two samples make a rate, so a cluster just asked has none yet.
    pub fn measured(&self) -> bool {
        self.machines.iter().any(|machine| machine.span_ms > 0)
    }

    pub fn totals(&self, report: &Report) -> Totals {
        let mut totals = Totals::default();
        for load in &self.machines {
            let machine = report.machines.iter().find(|machine| machine.id == load.id);
            let cores = machine.map_or(0.0, |machine| f64::from(machine.cores));
            totals.cores += cores;
            totals.cores_used += cores * f64::from(load.cpu_permille) / 1000.0;
            totals.memory_gb += load.memory_total as f64 / GB;
            totals.memory_used_gb += load.memory_used as f64 / GB;
            totals.bits += (load.received + load.sent) as f64 * 8.0;
        }
        totals.cpu = if totals.cores > 0.0 { totals.cores_used / totals.cores * 100.0 } else { 0.0 };
        totals.memory = if totals.memory_gb > 0.0 { totals.memory_used_gb / totals.memory_gb * 100.0 } else { 0.0 };
        totals
    }

    /// Cores and bytes in use by one application.
    pub fn of_application(&self, application: &Application) -> (f64, u64) {
        let rows = self.machines.iter().flat_map(|machine| &machine.containers);
        rows.filter(|row| application.deployments.iter().any(|known| known.id == row.deployment))
            .fold((0.0, 0), |(cores, memory), row| (cores + f64::from(row.cpu_millis) / 1000.0, memory + row.memory))
    }

    /// Applications whose containers answer for metrics.
    pub fn metric_sources(&self, report: &Report) -> Vec<u16> {
        let rows = self.machines.iter().flat_map(|machine| &machine.containers).filter(|row| row.offers_metrics);
        let mut sources: Vec<u16> = rows.filter_map(|row| Some(report.application_of(row.deployment)?.id)).collect();
        sources.sort_unstable();
        sources.dedup();
        sources
    }
}

fn number_after<'a>(text: &'a str, marker: &str) -> Option<&'a str> {
    let rest = &text[text.find(marker)? + marker.len()..];
    let end = rest.find(|letter: char| !letter.is_ascii_digit()).unwrap_or(rest.len());
    (end > 0).then_some(&rest[..end])
}

impl Issue {
    pub fn open(&self) -> bool {
        self.resolved_at_ms == 0
    }

    pub fn health(&self) -> Health {
        match self.kind.as_str() {
            "machineHardware" | "deploymentFailed" => Health::Bad,
            _ => Health::Warn,
        }
    }

    /// The machine schema a budget issue names ("Web on large").
    pub fn schema(&self) -> Option<&str> {
        (self.kind == "machineBudget").then_some(())?;
        self.subject.rsplit_once(" on ").map(|(_, schema)| schema)
    }

    /// How many more machines it asks for.
    pub fn needs(&self) -> u32 {
        number_after(&self.detail, "Needs ").and_then(|text| text.parse().ok()).unwrap_or(1)
    }

    pub fn title(&self) -> String {
        match self.kind.as_str() {
            "machineBudget" => {
                let name = self.subject.rsplit_once(" on ").map_or(self.subject.as_str(), |(name, _)| name);
                let words = ["no", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine"];
                let count = self.needs();
                let word = words.get(count as usize).map_or_else(|| count.to_string(), |word| (*word).to_owned());
                format!("{name} needs {word} more machine{}", if count == 1 { "" } else { "s" })
            }
            "machineUnavailable" => format!("{} stopped answering", self.subject),
            "machineHardware" => format!("Hardware failed in {}", self.subject),
            "deploymentFailed" => format!("{} failed", self.subject),
            "applicationDegraded" => format!("{} {} short of containers", self.subject, if self.open() { "is" } else { "was" }),
            "credential" => match self.detail.as_str() {
                "Expires soon" => format!("{} expires soon", self.subject),
                "Expired" => format!("{} expired", self.subject),
                _ => format!("{} is failing", self.subject),
            },
            _ => self.subject.clone(),
        }
    }

    pub fn text(&self) -> String {
        match self.kind.as_str() {
            "machineBudget" => {
                let schema = self.schema().unwrap_or("these");
                match number_after(&self.detail, "budget has ").and_then(|text| text.parse::<u32>().ok()) {
                    Some(left) if left > 0 => format!("The budget has room for only {left} more {schema} machine{}.", if left == 1 { "" } else { "s" }),
                    _ => format!("The budget for {schema} machines is used up."),
                }
            }
            "machineUnavailable" => "Its containers move to other machines while it is away.".into(),
            "credential" => "Replace it before the app that uses it stops working.".into(),
            _ => sentence(&self.detail),
        }
    }
}

fn sentence(text: &str) -> String {
    let text = text.trim();
    if text.is_empty() || text.ends_with(['.', '!', '?']) { text.to_owned() } else { format!("{text}.") }
}

pub fn megabytes(mb: u64) -> String {
    if mb >= 1000 * 1024 {
        format!("{:.1} TB", mb as f64 / 1024.0 / 1000.0)
    } else if mb >= 1024 {
        format!("{} GB", (mb as f64 / 1024.0).round())
    } else {
        format!("{mb} MB")
    }
}

pub fn bytes(count: u64) -> String {
    megabytes(count >> 20)
}

pub fn bits_per_second(bits: f64) -> String {
    match bits {
        bits if bits >= 1e9 => format!("{:.1} Gb/s", bits / 1e9),
        bits if bits >= 1e6 => format!("{:.0} Mb/s", bits / 1e6),
        bits => format!("{:.0} Kb/s", bits / 1e3),
    }
}

pub fn cores(count: f64) -> String {
    if count >= 9.95 { format!("{count:.0}") } else { format!("{count:.1}") }
}

pub fn grouped(value: f64) -> String {
    let digits = format!("{:.0}", value.abs());
    let mut out = String::new();
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index) % 3 == 0 {
            out.push(',');
        }
        out.push(digit);
    }
    if value < 0.0 && out != "0" { format!("-{out}") } else { out }
}

impl Metric {
    pub fn text(&self) -> String {
        match self.unit.as_str() {
            "percent" => format!("{:.1}%", self.value),
            "bytes" => bytes(self.value.max(0.0) as u64),
            "milliseconds" => format!("{} ms", grouped(self.value)),
            "perSecond" => format!("{}/s", grouped(self.value)),
            "dollars" => format!("${}", grouped(self.value)),
            _ if self.value.fract() != 0.0 && self.value.abs() < 100.0 => format!("{:.1}", self.value),
            _ => grouped(self.value),
        }
    }
}

/// "12 min", "3 hours", "2 days".
pub fn span(ms: i64) -> String {
    let minutes = ms.max(0) / 60_000;
    let plural = |count: i64, unit: &str| format!("{count} {unit}{}", if count == 1 { "" } else { "s" });
    match minutes {
        0 => "under a minute".into(),
        1..=59 => format!("{minutes} min"),
        60..=1439 => plural(minutes / 60, "hour"),
        _ => plural(minutes / 1440, "day"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn issue(kind: &str, subject: &str, detail: &str) -> Issue {
        Issue { kind: kind.into(), subject: subject.into(), detail: detail.into(), ..Issue::default() }
    }

    #[test]
    fn issues_read_as_sentences() {
        let budget = issue("machineBudget", "Web on large", "Needs 1 more, the budget has 0 left");
        assert_eq!(budget.title(), "Web needs one more machine");
        assert_eq!(budget.text(), "The budget for large machines is used up.");
        assert_eq!(budget.schema(), Some("large"));
        let more = issue("machineBudget", "Up on it on huge", "Needs 12 more, the budget has 3 left");
        assert_eq!(more.title(), "Up on it needs 12 more machines");
        assert_eq!(more.text(), "The budget has room for only 3 more huge machines.");
        assert_eq!(more.needs(), 12);
        assert_eq!(issue("deploymentFailed", "Links version 18", "It crashed").text(), "It crashed.");
        assert_eq!(issue("credential", "Push credential apple", "Expired").title(), "Push credential apple expired");
    }

    #[test]
    fn numbers_read_as_people_write_them() {
        assert_eq!(grouped(48_210.0), "48,210");
        assert_eq!(grouped(999.0), "999");
        assert_eq!(bits_per_second(1.84e9), "1.8 Gb/s");
        assert_eq!(megabytes(128 * 1024), "128 GB");
        assert_eq!(megabytes(1900 * 1024), "1.9 TB");
        assert_eq!((span(12 * 60_000), span(26 * 3_600_000)), ("12 min".into(), "1 day".into()));
    }

    #[test]
    fn load_adds_up_by_core() {
        let report: Report = serde_json::from_str(
            r#"{"machines":[{"id":"a","cores":10},{"id":"b","cores":30}],"applications":[{"id":4,"name":"Web","deployments":[{"id":9,"state":"running","target":2,"healthy":1}]}]}"#,
        )
        .unwrap();
        let load: Load = serde_json::from_str(
            r#"{"machines":[{"id":"a","spanMs":1,"cpuPermille":1000,"containers":[{"deployment":9,"cpuMillis":1500,"memory":5,"offersMetrics":true}]},{"id":"b","cpuPermille":0}]}"#,
        )
        .unwrap();
        assert_eq!(load.totals(&report).cpu, 25.0);
        assert_eq!(load.of_application(&report.applications[0]), (1.5, 5));
        assert_eq!(load.metric_sources(&report), [4]);
        assert_eq!(report.applications[0].health(), (Health::Warn, "1 of 2 healthy".into()));
    }
}
