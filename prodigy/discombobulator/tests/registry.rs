use discombobulator::registry::{
    ArtifactRecord, OciImportRecord, Registry, RemoteRecord, StorageRoot,
};
use std::process::Command;

#[test]
fn remote_add_list_remove_roundtrip() {
    let temp = tempfile::tempdir().unwrap();
    let binary = env!("CARGO_BIN_EXE_discombobulator");

    let added = Command::new(binary)
        .current_dir(temp.path())
        .args([
            "remote",
            "add",
            "dockerhub",
            "docker.io",
            "--prefix",
            "library",
        ])
        .output()
        .unwrap();
    assert!(
        added.status.success(),
        "{}",
        String::from_utf8_lossy(&added.stderr)
    );

    let listed = Command::new(binary)
        .current_dir(temp.path())
        .args(["remote", "list"])
        .output()
        .unwrap();
    assert!(
        listed.status.success(),
        "{}",
        String::from_utf8_lossy(&listed.stderr)
    );
    let stdout = String::from_utf8_lossy(&listed.stdout);
    assert!(stdout.contains("dockerhub\tdocker.io\tlibrary"));

    let removed = Command::new(binary)
        .current_dir(temp.path())
        .args(["remote", "remove", "dockerhub"])
        .output()
        .unwrap();
    assert!(
        removed.status.success(),
        "{}",
        String::from_utf8_lossy(&removed.stderr)
    );
}

#[test]
fn remote_fetch_unknown_remote_fails_clearly() {
    let temp = tempfile::tempdir().unwrap();
    let binary = env!("CARGO_BIN_EXE_discombobulator");

    let fetched = Command::new(binary)
        .current_dir(temp.path())
        .args([
            "remote",
            "fetch",
            "missing",
            "library/ubuntu:latest",
            "--arch",
            "x86_64",
        ])
        .output()
        .unwrap();
    assert!(!fetched.status.success());
    assert!(
        String::from_utf8_lossy(&fetched.stderr).contains("unknown remote missing"),
        "{}",
        String::from_utf8_lossy(&fetched.stderr)
    );
}

#[test]
fn remote_add_upsert_replaces_host_and_prefix() {
    let temp = tempfile::tempdir().unwrap();
    let binary = env!("CARGO_BIN_EXE_discombobulator");

    let first_add = Command::new(binary)
        .current_dir(temp.path())
        .args([
            "remote",
            "add",
            "dockerhub",
            "docker.io",
            "--prefix",
            "library",
        ])
        .output()
        .unwrap();
    assert!(
        first_add.status.success(),
        "{}",
        String::from_utf8_lossy(&first_add.stderr)
    );

    let second_add = Command::new(binary)
        .current_dir(temp.path())
        .args([
            "remote",
            "add",
            "dockerhub",
            "mirror.example.test",
            "--prefix",
            "mirrored/library",
        ])
        .output()
        .unwrap();
    assert!(
        second_add.status.success(),
        "{}",
        String::from_utf8_lossy(&second_add.stderr)
    );

    let listed = Command::new(binary)
        .current_dir(temp.path())
        .args(["remote", "list"])
        .output()
        .unwrap();
    assert!(
        listed.status.success(),
        "{}",
        String::from_utf8_lossy(&listed.stderr)
    );
    let stdout = String::from_utf8_lossy(&listed.stdout);
    assert!(stdout.contains("dockerhub\tmirror.example.test\tmirrored/library"));
    assert!(!stdout.contains("dockerhub\tdocker.io\tlibrary"));
}

fn open_registry_in(project: &std::path::Path) -> Registry {
    let storage = StorageRoot::discover(project.to_path_buf());
    storage.ensure_layout().unwrap();
    Registry::open(&storage).unwrap()
}

#[test]
fn an_import_is_found_only_through_the_host_and_prefix_it_came_from() {
    let temp = tempfile::tempdir().unwrap();
    let registry = open_registry_in(temp.path());
    let remote = |host: &str, prefix: Option<&str>| RemoteRecord {
        name: "base".to_string(),
        registry_host: host.to_string(),
        repository_prefix: prefix.map(str::to_string),
    };
    let import = |remote: &RemoteRecord, digest: &str| OciImportRecord {
        remote: remote.clone(),
        image: "sample:latest".to_string(),
        arch: "x86_64".to_string(),
        manifest_digest: digest.to_string(),
        path: format!("/imports/{digest}"),
    };
    let find = |remote: &RemoteRecord| {
        registry
            .lookup_oci_import(remote, "sample:latest", "x86_64")
            .unwrap()
            .map(|record| record.manifest_digest)
    };

    let first = remote("first.example.test", None);
    let second = remote("second.example.test", None);
    let prefixed = remote("first.example.test", Some("library"));
    registry.upsert_oci_import(&import(&first, "one")).unwrap();
    assert_eq!(find(&first).as_deref(), Some("one"));
    assert_eq!(find(&second), None);
    assert_eq!(find(&prefixed), None);

    registry.upsert_oci_import(&import(&second, "two")).unwrap();
    registry
        .upsert_oci_import(&import(&first, "three"))
        .unwrap();
    assert_eq!(find(&first).as_deref(), Some("three"));
    assert_eq!(find(&second).as_deref(), Some("two"));
    assert_eq!(registry.list_oci_import_paths().unwrap().len(), 2);
}

fn base_artifact(name: Option<(&str, &str)>, digest: &str) -> ArtifactRecord {
    ArtifactRecord {
        kind: "base".to_string(),
        arch: "x86_64".to_string(),
        name: name.map(|(name, _)| name.to_string()),
        tag: name.map(|(_, tag)| tag.to_string()),
        digest: digest.to_string(),
        path: format!("/artifacts/{digest}.zst"),
        size_bytes: 1,
    }
}

fn named_base(registry: &Registry, name: &str, tag: &str) -> Option<String> {
    registry
        .lookup_named_base(name, tag, "x86_64")
        .unwrap()
        .map(|record| {
            assert_eq!(record.name.as_deref(), Some(name));
            assert_eq!(record.tag.as_deref(), Some(tag));
            assert_eq!(record.path, format!("/artifacts/{}.zst", record.digest));
            record.digest
        })
}

#[test]
fn publishing_one_name_of_an_artifact_leaves_its_other_names() {
    let temp = tempfile::tempdir().unwrap();
    let registry = open_registry_in(temp.path());
    let publish = |name, digest| {
        registry
            .upsert_artifact(&base_artifact(name, digest))
            .unwrap()
    };
    let find = |name: &str, tag: &str| named_base(&registry, name, tag);

    publish(Some(("tools", "1")), "one");
    publish(Some(("tools", "latest")), "one");
    publish(None, "one");
    assert_eq!(find("tools", "1").as_deref(), Some("one"));
    assert_eq!(find("tools", "latest").as_deref(), Some("one"));

    publish(Some(("tools", "latest")), "two");
    assert_eq!(find("tools", "1").as_deref(), Some("one"));
    assert_eq!(find("tools", "latest").as_deref(), Some("two"));
    assert_eq!(find("tools", "2"), None);
    assert_eq!(registry.list_artifact_paths().unwrap().len(), 2);
}

#[test]
fn names_an_older_build_published_are_kept() {
    let temp = tempfile::tempdir().unwrap();
    let database = temp
        .path()
        .join(".discombobulator/registry/registry.sqlite");
    std::fs::create_dir_all(database.parent().unwrap()).unwrap();
    let older = rusqlite::Connection::open(&database).unwrap();
    older
        .execute_batch(
            "CREATE TABLE artifacts (
                digest TEXT PRIMARY KEY, kind TEXT NOT NULL, arch TEXT NOT NULL, name TEXT, tag TEXT,
                path TEXT NOT NULL, size_bytes INTEGER NOT NULL,
                created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, last_used_at INTEGER NOT NULL);
             INSERT INTO artifacts VALUES
                ('new', 'base', 'x86_64', 'tools', 'latest', '/artifacts/new.zst', 1, 1, 9, 9),
                ('old', 'base', 'x86_64', 'tools', 'latest', '/artifacts/old.zst', 1, 1, 5, 5),
                ('app', 'app', 'x86_64', NULL, NULL, '/artifacts/app.zst', 1, 1, 5, 5);",
        )
        .unwrap();
    let registry = open_registry_in(temp.path());
    let find = |registry: &Registry| named_base(registry, "tools", "latest");
    assert_eq!(find(&registry).as_deref(), Some("new"));

    registry
        .upsert_artifact(&base_artifact(Some(("tools", "latest")), "newer"))
        .unwrap();
    assert_eq!(
        find(&open_registry_in(temp.path())).as_deref(),
        Some("newer")
    );

    // The older build publishes the name once more.
    older
        .execute(
            "UPDATE artifacts SET name='tools', tag='latest', updated_at=99 WHERE digest='old'",
            [],
        )
        .unwrap();
    assert_eq!(find(&open_registry_in(temp.path())).as_deref(), Some("old"));
    assert_eq!(registry.list_artifact_paths().unwrap().len(), 4);
}

#[test]
fn an_import_recorded_without_its_registry_is_not_trusted() {
    let temp = tempfile::tempdir().unwrap();
    let database = temp
        .path()
        .join(".discombobulator/registry/registry.sqlite");
    std::fs::create_dir_all(database.parent().unwrap()).unwrap();
    rusqlite::Connection::open(&database)
        .unwrap()
        .execute_batch(
            "CREATE TABLE oci_imports (
                remote_name TEXT NOT NULL, image TEXT NOT NULL, arch TEXT NOT NULL,
                manifest_digest TEXT NOT NULL, path TEXT NOT NULL,
                created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, last_used_at INTEGER NOT NULL,
                PRIMARY KEY (remote_name, image, arch));
             INSERT INTO oci_imports VALUES ('base', 'sample:latest', 'x86_64', 'old', '/old', 1, 1, 1);",
        )
        .unwrap();
    let registry = open_registry_in(temp.path());
    let remote = RemoteRecord {
        name: "base".to_string(),
        registry_host: "first.example.test".to_string(),
        repository_prefix: None,
    };
    assert_eq!(
        registry
            .lookup_oci_import(&remote, "sample:latest", "x86_64")
            .unwrap(),
        None
    );
    assert!(registry.list_oci_import_paths().unwrap().is_empty());
}

#[cfg(target_os = "linux")]
#[test]
fn commands_fail_fast_when_not_run_as_root() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    // Only root can drop to an unprivileged user, so the check runs only as
    // root. It runs the binary as uid/gid 65534 (nobody; the group is named
    // nogroup on some distributions, so it is given by number) from a scratch
    // directory every ancestor of which that user can traverse: a guest's
    // TMPDIR under /root is not.
    if unsafe { libc_geteuid() } != 0 {
        return;
    }
    if Command::new("setpriv").arg("--version").output().is_err() {
        eprintln!("SKIP commands_fail_fast_when_not_run_as_root: setpriv (util-linux) is not installed");
        return;
    }

    let traversable = |dir: &std::path::Path| {
        dir.ancestors().all(|ancestor| {
            fs::metadata(ancestor).map(|meta| meta.permissions().mode() & 0o001 != 0).unwrap_or(false)
        })
    };
    let scratch_root = [std::env::temp_dir(), std::path::PathBuf::from("/tmp")]
        .into_iter()
        .find(|dir| traversable(dir))
        .expect("no scratch directory the unprivileged user can traverse (TMPDIR and /tmp)");
    let temp = tempfile::Builder::new().prefix("discombobulator-root-check-").tempdir_in(&scratch_root).unwrap();
    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o777)).unwrap();
    let binary = temp.path().join("discombobulator");
    fs::copy(env!("CARGO_BIN_EXE_discombobulator"), &binary).unwrap();
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)).unwrap();

    let remote_list = Command::new("setpriv")
        .current_dir(temp.path())
        .args([
            "--reuid",
            "65534",
            "--regid",
            "65534",
            "--clear-groups",
            "--",
            binary.to_str().unwrap(),
            "remote",
            "list",
        ])
        .output()
        .unwrap();
    assert!(remote_list.status.success());
    assert!(
        String::from_utf8_lossy(&remote_list.stdout)
            .trim()
            .is_empty(),
        "{}",
        String::from_utf8_lossy(&remote_list.stderr)
    );

    let discombobulator_file = temp.path().join("RootCheck.DiscombobuFile");
    std::fs::write(&discombobulator_file, "FROM scratch for x86_64\n").unwrap();
    let output_blob = temp.path().join("root-check.blob.zst");
    let build = Command::new("setpriv")
        .current_dir(temp.path())
        .args([
            "--reuid",
            "65534",
            "--regid",
            "65534",
            "--clear-groups",
            "--",
            binary.to_str().unwrap(),
            "build",
            "--file",
            discombobulator_file.to_str().unwrap(),
            "--output",
            output_blob.to_str().unwrap(),
            "--kind",
            "base",
        ])
        .output()
        .unwrap();
    assert!(!build.status.success());
    assert!(
        String::from_utf8_lossy(&build.stderr).contains("discombobulator must run as root"),
        "{}",
        String::from_utf8_lossy(&build.stderr)
    );
    assert!(!output_blob.exists());
}

#[cfg(unix)]
unsafe fn libc_geteuid() -> u32 {
    unsafe extern "C" {
        fn geteuid() -> u32;
    }

    unsafe { geteuid() }
}
