use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs;
use std::fs::OpenOptions;
use std::io::Read;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const LOCK_EXCLUSIVE: i32 = 2;
const LOCK_UNLOCK: i32 = 8;
// Bump when the same manifest unpacks to a different tree, or when older builds
// checked less of what they fetched, so that their imports are fetched again
// instead of reused.
const OCI_IMPORT_VERSION: &str = "v3";
const STREAMING_SHA256_THRESHOLD_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct StorageRoot {
    root: PathBuf,
}

impl StorageRoot {
    pub fn discover(cwd: PathBuf) -> Self {
        Self {
            root: cwd.join(".discombobulator"),
        }
    }

    pub fn ensure_layout(&self) -> Result<()> {
        for relative in [
            "registry",
            "locks",
            "cache",
            "imports/oci",
            "artifacts/apps",
            "artifacts/bases",
            "work",
            "tmp",
        ] {
            fs::create_dir_all(self.root.join(relative))?;
        }

        Ok(())
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn registry_db_path(&self) -> PathBuf {
        self.root.join("registry/registry.sqlite")
    }

    pub fn locks_dir(&self) -> PathBuf {
        self.root.join("locks")
    }

    pub fn imports_dir(&self) -> PathBuf {
        self.root.join("imports/oci")
    }

    pub fn work_dir(&self) -> PathBuf {
        self.root.join("work")
    }

    pub fn tmp_dir(&self) -> PathBuf {
        self.root.join("tmp")
    }

    pub fn step_cache_dir(&self, arch: &str) -> PathBuf {
        self.root.join("cache/steps").join(arch)
    }

    pub fn step_cache_root(&self, arch: &str, key: &str) -> PathBuf {
        self.step_cache_dir(arch).join(key)
    }

    pub fn import_root(&self, arch: &str, manifest_digest: &str) -> PathBuf {
        self.imports_dir().join(arch).join(format!(
            "{OCI_IMPORT_VERSION}-{}",
            manifest_digest.replace(':', "_")
        ))
    }

    pub fn artifact_dir(&self, kind: &str, arch: &str) -> PathBuf {
        let directory = match kind {
            "app" => "artifacts/apps",
            "base" => "artifacts/bases",
            other => panic!("unsupported artifact kind {other}"),
        };
        self.root.join(directory).join(arch)
    }

    pub fn artifact_blob_path(&self, kind: &str, arch: &str, artifact_key: &str) -> PathBuf {
        self.artifact_dir(kind, arch)
            .join(format!("{artifact_key}.zst"))
    }

    pub fn lock_path(&self, namespace: &str, key: &str) -> PathBuf {
        let mut hasher = Sha256::new();
        hasher.update(namespace.as_bytes());
        hasher.update(b"\n");
        hasher.update(key.as_bytes());
        let digest = hex::encode(hasher.finalize());
        self.locks_dir()
            .join(namespace)
            .join(format!("{digest}.lock"))
    }
}

pub struct Registry {
    connection: Connection,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RemoteRecord {
    pub name: String,
    pub registry_host: String,
    pub repository_prefix: Option<String>,
}

impl RemoteRecord {
    // NULL never equals NULL in a key, and no prefix means the same as an
    // empty one.
    fn import_prefix(&self) -> &str {
        self.repository_prefix.as_deref().unwrap_or_default()
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ArtifactRecord {
    pub kind: String,
    pub arch: String,
    pub name: Option<String>,
    pub tag: Option<String>,
    pub digest: String,
    pub path: String,
    pub size_bytes: i64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct OciImportRecord {
    pub remote: RemoteRecord,
    pub image: String,
    pub arch: String,
    pub manifest_digest: String,
    pub path: String,
}

impl Registry {
    pub fn open(storage: &StorageRoot) -> Result<Self> {
        let _schema_lock =
            FileLockGuard::acquire(&storage.locks_dir().join("registry-schema.lock"))?;
        let connection = Connection::open(storage.registry_db_path())?;
        connection.busy_timeout(Duration::from_secs(30))?;
        let registry = Self { connection };
        registry.ensure_schema()?;
        Ok(registry)
    }

    pub fn upsert_remote(
        &self,
        name: &str,
        registry_host: &str,
        repository_prefix: Option<&str>,
    ) -> Result<()> {
        let now = epoch_seconds();
        self.connection.execute(
         "INSERT INTO remotes (name, registry_host, repository_prefix, created_at, updated_at, last_used_at)
          VALUES (?1, ?2, ?3, ?4, ?4, ?4)
          ON CONFLICT(name) DO UPDATE SET
             registry_host=excluded.registry_host,
             repository_prefix=excluded.repository_prefix,
             updated_at=excluded.updated_at,
             last_used_at=excluded.last_used_at",
         params![name, registry_host, repository_prefix, now],
      )?;
        Ok(())
    }

    pub fn list_remotes(&self) -> Result<Vec<RemoteRecord>> {
        let mut statement = self.connection.prepare(
            "SELECT name, registry_host, repository_prefix
          FROM remotes
          ORDER BY name ASC",
        )?;

        let rows = statement.query_map([], |row| {
            Ok(RemoteRecord {
                name: row.get(0)?,
                registry_host: row.get(1)?,
                repository_prefix: row.get(2)?,
            })
        })?;

        let mut results = Vec::new();
        for row in rows {
            results.push(row?);
        }
        Ok(results)
    }

    pub fn remove_remote(&self, name: &str) -> Result<bool> {
        Ok(self
            .connection
            .execute("DELETE FROM remotes WHERE name=?1", params![name])?
            > 0)
    }

    pub fn lookup_remote(&self, name: &str) -> Result<Option<RemoteRecord>> {
        self.connection
            .query_row(
                "SELECT name, registry_host, repository_prefix FROM remotes WHERE name=?1",
                params![name],
                |row| {
                    Ok(RemoteRecord {
                        name: row.get(0)?,
                        registry_host: row.get(1)?,
                        repository_prefix: row.get(2)?,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn touch_remote_last_used(&self, name: &str) -> Result<()> {
        self.connection.execute(
            "UPDATE remotes SET last_used_at=?2 WHERE name=?1",
            params![name, epoch_seconds()],
        )?;
        Ok(())
    }

    pub fn upsert_artifact(&self, record: &ArtifactRecord) -> Result<()> {
        let now = epoch_seconds();
        let transaction = self.connection.unchecked_transaction()?;
        transaction.execute(
         "INSERT INTO artifacts (kind, arch, digest, path, size_bytes, created_at, updated_at, last_used_at)
          VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, ?6)
          ON CONFLICT(digest) DO UPDATE SET
             kind=excluded.kind,
             arch=excluded.arch,
             path=excluded.path,
             size_bytes=excluded.size_bytes,
             updated_at=excluded.updated_at,
             last_used_at=excluded.last_used_at",
         params![
            record.kind,
            record.arch,
            record.digest,
            record.path,
            record.size_bytes,
            now
         ],
      )?;
        // A name:tag names one artifact, and republishing it moves only that
        // name. An artifact may have any number of names.
        if let (Some(name), Some(tag)) = (&record.name, &record.tag) {
            transaction.execute(
                "INSERT OR REPLACE INTO artifact_names (kind, arch, name, tag, digest)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![record.kind, record.arch, name, tag, record.digest],
            )?;
        }
        transaction.commit()?;
        Ok(())
    }

    pub fn lookup_named_base(
        &self,
        name: &str,
        tag: &str,
        arch: &str,
    ) -> Result<Option<ArtifactRecord>> {
        self.connection
            .query_row(
                "SELECT artifacts.kind, artifacts.arch, artifact_names.name, artifact_names.tag, digest, path, size_bytes
                 FROM artifact_names JOIN artifacts USING (digest)
                 WHERE artifact_names.kind='base' AND artifact_names.name=?1 AND artifact_names.tag=?2 AND artifact_names.arch=?3",
                params![name, tag, arch],
                |row| {
                    Ok(ArtifactRecord {
                        kind: row.get(0)?,
                        arch: row.get(1)?,
                        name: row.get(2)?,
                        tag: row.get(3)?,
                        digest: row.get(4)?,
                        path: row.get(5)?,
                        size_bytes: row.get(6)?,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn list_artifact_paths(&self) -> Result<Vec<PathBuf>> {
        let mut statement = self
            .connection
            .prepare("SELECT path FROM artifacts ORDER BY path ASC")?;
        let rows = statement.query_map([], |row| row.get::<_, String>(0))?;
        let mut results = Vec::new();
        for row in rows {
            results.push(PathBuf::from(row?));
        }
        Ok(results)
    }

    // An import belongs to the registry host and repository prefix it was
    // fetched through, not to the name alone: a repointed remote starts without
    // imports, and one pointed back finds its own again.
    pub fn lookup_oci_import(
        &self,
        remote: &RemoteRecord,
        image: &str,
        arch: &str,
    ) -> Result<Option<OciImportRecord>> {
        self.connection
            .query_row(
                "SELECT manifest_digest, path
                 FROM remote_imports
                 WHERE remote_name=?1 AND registry_host=?2 AND repository_prefix=?3 AND image=?4 AND arch=?5",
                params![
                    remote.name,
                    remote.registry_host,
                    remote.import_prefix(),
                    image,
                    arch
                ],
                |row| {
                    Ok(OciImportRecord {
                        remote: remote.clone(),
                        image: image.to_string(),
                        arch: arch.to_string(),
                        manifest_digest: row.get(0)?,
                        path: row.get(1)?,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn upsert_oci_import(&self, record: &OciImportRecord) -> Result<()> {
        self.connection.execute(
            "INSERT INTO remote_imports (remote_name, registry_host, repository_prefix, image, arch, manifest_digest, path, created_at, updated_at, last_used_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8, ?8)
             ON CONFLICT(remote_name, registry_host, repository_prefix, image, arch) DO UPDATE SET
                manifest_digest=excluded.manifest_digest,
                path=excluded.path,
                updated_at=excluded.updated_at,
                last_used_at=excluded.last_used_at",
            params![
                record.remote.name,
                record.remote.registry_host,
                record.remote.import_prefix(),
                record.image,
                record.arch,
                record.manifest_digest,
                record.path,
                epoch_seconds()
            ],
        )?;
        Ok(())
    }

    pub fn list_oci_import_paths(&self) -> Result<Vec<PathBuf>> {
        let mut statement = self
            .connection
            .prepare("SELECT path FROM remote_imports ORDER BY path ASC")?;
        let rows = statement.query_map([], |row| row.get::<_, String>(0))?;
        let mut results = Vec::new();
        for row in rows {
            results.push(PathBuf::from(row?));
        }
        Ok(results)
    }

    pub fn touch_oci_import_last_used(
        &self,
        remote: &RemoteRecord,
        image: &str,
        arch: &str,
    ) -> Result<()> {
        self.connection.execute(
            "UPDATE remote_imports SET last_used_at=?6
             WHERE remote_name=?1 AND registry_host=?2 AND repository_prefix=?3 AND image=?4 AND arch=?5",
            params![
                remote.name,
                remote.registry_host,
                remote.import_prefix(),
                image,
                arch,
                epoch_seconds()
            ],
        )?;
        Ok(())
    }

    fn ensure_schema(&self) -> Result<()> {
        self.connection.execute_batch(
            "PRAGMA journal_mode=WAL;
          CREATE TABLE IF NOT EXISTS remotes (
             name TEXT PRIMARY KEY,
             registry_host TEXT NOT NULL,
             repository_prefix TEXT,
             created_at INTEGER NOT NULL,
             updated_at INTEGER NOT NULL,
             last_used_at INTEGER NOT NULL
          );
          CREATE TABLE IF NOT EXISTS artifacts (
             digest TEXT PRIMARY KEY,
             kind TEXT NOT NULL,
             arch TEXT NOT NULL,
             name TEXT,
             tag TEXT,
             path TEXT NOT NULL,
             size_bytes INTEGER NOT NULL,
             created_at INTEGER NOT NULL,
             updated_at INTEGER NOT NULL,
             last_used_at INTEGER NOT NULL
          );
          CREATE TABLE IF NOT EXISTS artifact_names (
             kind TEXT NOT NULL,
             arch TEXT NOT NULL,
             name TEXT NOT NULL,
             tag TEXT NOT NULL,
             digest TEXT NOT NULL,
             PRIMARY KEY (kind, arch, name, tag)
          );
          -- Older versions keyed their oci_imports table without the host and
          -- the prefix. Which registry such a row came from is unknown, so
          -- that table is left to them and its images are fetched again.
          CREATE TABLE IF NOT EXISTS remote_imports (
             remote_name TEXT NOT NULL,
             registry_host TEXT NOT NULL,
             repository_prefix TEXT NOT NULL,
             image TEXT NOT NULL,
             arch TEXT NOT NULL,
             manifest_digest TEXT NOT NULL,
             path TEXT NOT NULL,
             created_at INTEGER NOT NULL,
             updated_at INTEGER NOT NULL,
             last_used_at INTEGER NOT NULL,
             PRIMARY KEY (remote_name, registry_host, repository_prefix, image, arch)
          );",
        )?;
        self.move_names_out_of_artifacts()
    }

    // Older versions kept the only name an artifact could have in its own row,
    // and one that still runs on this registry does so again.
    fn move_names_out_of_artifacts(&self) -> Result<()> {
        let named: bool = self.connection.query_row(
            "SELECT EXISTS (SELECT 1 FROM artifacts WHERE name IS NOT NULL AND tag IS NOT NULL)",
            [],
            |row| row.get(0),
        )?;
        if named {
            self.connection.execute_batch(
                "BEGIN IMMEDIATE;
              INSERT OR REPLACE INTO artifact_names (kind, arch, name, tag, digest)
                 SELECT kind, arch, name, tag, digest FROM artifacts
                 WHERE name IS NOT NULL AND tag IS NOT NULL
                 ORDER BY updated_at ASC, rowid ASC;
              UPDATE artifacts SET name=NULL, tag=NULL WHERE name IS NOT NULL;
              COMMIT;",
            )?;
        }
        Ok(())
    }
}

pub fn sha256_file(path: &Path) -> Result<String> {
    let metadata =
        fs::metadata(path).with_context(|| format!("failed to stat {}", path.display()))?;
    if metadata.len() <= STREAMING_SHA256_THRESHOLD_BYTES {
        let bytes = fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
        return Ok(hex::encode(Sha256::digest(bytes)));
    }

    let mut file =
        fs::File::open(path).with_context(|| format!("failed to open {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .with_context(|| format!("failed to read {}", path.display()))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn epoch_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

struct FileLockGuard {
    file: fs::File,
}

impl FileLockGuard {
    fn acquire(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(path)
            .with_context(|| format!("failed to open lock file {}", path.display()))?;
        let result = unsafe { libc_flock(file.as_raw_fd(), LOCK_EXCLUSIVE) };
        if result != 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("failed to lock {}", path.display()));
        }
        Ok(Self { file })
    }
}

impl Drop for FileLockGuard {
    fn drop(&mut self) {
        let _ = unsafe { libc_flock(self.file.as_raw_fd(), LOCK_UNLOCK) };
    }
}

unsafe extern "C" {
    fn flock(fd: i32, operation: i32) -> i32;
}

unsafe fn libc_flock(fd: i32, operation: i32) -> i32 {
    unsafe { flock(fd, operation) }
}
