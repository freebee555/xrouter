//! Single-file publication. Callers serialize writers for each destination.
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

pub fn read_file_limited(path: &str, max_bytes: usize) -> std::io::Result<Vec<u8>> {
    let file = std::fs::File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "expected regular file",
        ));
    }
    if meta.len() > max_bytes as u64 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("file exceeds max allowed size ({max_bytes} bytes)"),
        ));
    }
    let mut data = Vec::new();
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut data)?;
    if data.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("file exceeds max allowed size ({max_bytes} bytes)"),
        ));
    }
    Ok(data)
}

struct Temp(PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        if !self.0.as_os_str().is_empty() {
            let _ = fs::remove_file(&self.0);
        }
    }
}

impl Temp {
    fn create(dir: &Path, fill: impl FnOnce(&mut File) -> io::Result<()>) -> io::Result<Self> {
        let path = dir.join(format!(".xroutertmp-{:032x}", rand::random::<u128>()));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&path)?;
        let tmp = Self(path);
        fill(&mut file)?;
        file.sync_all()?;
        Ok(tmp)
    }

    fn publish(mut self, path: &Path) -> io::Result<()> {
        fs::rename(&self.0, path)?;
        self.0.clear();
        Ok(())
    }
}

pub(crate) struct PendingWrite {
    path: PathBuf,
    new: Temp,
    backup: Option<(Temp, PathBuf)>,
    #[cfg(unix)]
    dir: File,
}

impl PendingWrite {
    pub fn prepare(path: &str, data: &[u8], backup: bool) -> io::Result<Self> {
        let dest = Path::new(path);
        let dir = dest
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        fs::create_dir_all(dir)?;
        let exists = match fs::symlink_metadata(dest) {
            Ok(meta) if meta.is_file() => true,
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "expected regular file",
                ))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => false,
            Err(e) => return Err(e),
        };
        let new = Temp::create(dir, |file| file.write_all(data))?;
        let backup = if exists && backup {
            let mut old = File::open(dest)?;
            let copy = Temp::create(dir, |file| io::copy(&mut old, file).map(|_| ()))?;
            Some((copy, PathBuf::from(format!("{path}.bak"))))
        } else {
            None
        };
        Ok(Self {
            path: dest.to_owned(),
            new,
            backup,
            #[cfg(unix)]
            dir: File::open(dir)?,
        })
    }

    pub fn commit(self) -> io::Result<()> {
        if let Some((backup, path)) = self.backup {
            backup.publish(&path)?;
            #[cfg(unix)]
            self.dir.sync_all()?;
        }
        self.new.publish(&self.path)?;
        #[cfg(unix)]
        self.dir.sync_all()?;
        Ok(())
    }
}

pub(crate) fn write(path: &str, data: &[u8], backup: bool) -> io::Result<()> {
    if path.is_empty() {
        return Ok(());
    }
    PendingWrite::prepare(path, data, backup)?.commit()
}

// A successful recovery must not rotate the broken primary over the backup.
pub(crate) fn load<T>(
    path: &str,
    max: usize,
    decode: impl Fn(&[u8]) -> crate::error::Result<T>,
) -> crate::error::Result<Option<T>> {
    use crate::error::CowError;
    let read = |p: &str| -> crate::error::Result<Option<_>> {
        let data = match read_file_limited(p, max) {
            Ok(data) => data,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        Ok(Some((decode(&data)?, data)))
    };
    let primary = match read(path) {
        Ok(Some((value, _))) => return Ok(Some(value)),
        other => other,
    };
    match read(&format!("{path}.bak")) {
        Ok(Some((value, data))) => {
            tracing::warn!("recovering {path} from validated backup");
            if let Err(e) = write(path, &data, false) {
                tracing::error!("failed to repair {path}: {e}");
            }
            Ok(Some(value))
        }
        Ok(None) => primary.map(|_| None),
        Err(e) => Err(CowError::Message(format!(
            "no valid primary for {path}, backup failed: {e}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::observability::faults::FaultStore;
    use crate::route::sitestat::SiteStat;

    #[test]
    fn fault_flush_retries_and_recovers_backup() {
        let dir = std::env::temp_dir().join(format!("xrouter-fault-{}", rand::random::<u64>()));
        let path = dir.join("faults.json");
        let name = path.to_str().unwrap();
        let faults = FaultStore::default();
        faults.load(name).unwrap();
        faults.record("dns", "test", "", "timeout");
        fs::write(&dir, b"busy").unwrap();
        assert!(faults.flush().is_err());
        fs::remove_file(&dir).unwrap();
        faults.flush().unwrap();
        let first = fs::read(&path).unwrap();
        faults.record("dns", "other", "", "timeout");
        faults.flush().unwrap();
        fs::write(&path, b"[").unwrap();
        let restored = FaultStore::default();
        restored.load(name).unwrap();
        assert_eq!(restored.count(), 1);
        assert_eq!(fs::read(&path).unwrap(), first);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o077, 0);
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn missing_primary_stat_recovers_from_backup() {
        let dir = std::env::temp_dir().join(format!("xrouter-stat-{}", rand::random::<u64>()));
        let cfg = crate::config::Config {
            stat_file: dir.join("stat").to_string_lossy().into_owned(),
            direct_file: String::new(),
            proxy_file: String::new(),
            block_file: String::new(),
            ..Default::default()
        };
        SiteStat::new().store(&cfg.stat_file).unwrap();
        fs::rename(&cfg.stat_file, dir.join("stat.bak")).unwrap();
        SiteStat::new().load_with_backup(&cfg);
        assert_eq!(
            fs::read(&cfg.stat_file).unwrap(),
            fs::read(dir.join("stat.bak")).unwrap()
        );
        fs::remove_dir_all(dir).unwrap();
    }
}
