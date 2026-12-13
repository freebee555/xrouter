#[cfg(unix)]
pub(crate) fn get_nofile_limit() -> Option<(u64, u64)> {
    let mut rlim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let rc = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) };
    if rc == 0 {
        Some((rlim.rlim_cur, rlim.rlim_max))
    } else {
        None
    }
}

#[cfg(not(unix))]
pub(crate) fn get_nofile_limit() -> Option<(u64, u64)> {
    None
}

use std::time::{Duration, Instant};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

const SAMPLE_INTERVAL: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Resources {
    pub cpu_percent: Option<f64>,
    pub rss_bytes: Option<u64>,
    pub peak_rss_bytes: Option<u64>,
    pub open_fds: Option<usize>,
    pub fd_limit: Option<u64>,
    pub threads: Option<u32>,
    pub tokio_workers: Option<usize>,
    pub tokio_tasks: Option<usize>,
    pub sample_age_ms: u64,
}

#[derive(Debug)]
struct Sample {
    at: Instant,
    cpu: Option<Duration>,
    values: Resources,
}

#[derive(Debug)]
pub(crate) struct Monitor(Mutex<Sample>);

impl Default for Monitor {
    fn default() -> Self {
        Self(Mutex::new(Sample::read()))
    }
}

fn utilization(previous: &Sample, next: &Sample) -> Option<f64> {
    let wall = next.at.checked_duration_since(previous.at)?;
    let cpu = next.cpu?.checked_sub(previous.cpu?)?;
    // One fully occupied logical CPU is 100%. Parallel work can exceed 100%.
    (!wall.is_zero()).then(|| cpu.as_secs_f64() * 100.0 / wall.as_secs_f64())
}

impl Monitor {
    pub(crate) fn snapshot(&self) -> Resources {
        let (mut values, age) = {
            let sample = self.0.lock();
            (sample.values, sample.at.elapsed())
        };
        values.sample_age_ms = age.as_millis() as u64;
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let metrics = handle.metrics();
            values.tokio_workers = Some(metrics.num_workers());
            values.tokio_tasks = Some(metrics.num_alive_tasks());
        }
        values
    }

    // Independent of dashboard polling frequency and number of viewers.
    pub(crate) async fn run(&self) {
        let mut interval = tokio::time::interval(SAMPLE_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        interval.tick().await;
        loop {
            interval.tick().await;
            if let Ok(mut next) = tokio::task::spawn_blocking(Sample::read).await {
                let mut previous = self.0.lock();
                next.values.cpu_percent = utilization(&previous, &next);
                *previous = next;
            }
        }
    }
}

impl Sample {
    fn read() -> Self {
        let mut values = Resources::default();
        let at = Instant::now();
        #[cfg(unix)]
        let cpu = {
            // SAFETY: getrusage writes a complete rusage on success.
            let mut ru = std::mem::MaybeUninit::<libc::rusage>::uninit();
            if unsafe { libc::getrusage(libc::RUSAGE_SELF, ru.as_mut_ptr()) } == 0 {
                let ru = unsafe { ru.assume_init() };
                #[cfg(target_os = "macos")]
                {
                    values.peak_rss_bytes = u64::try_from(ru.ru_maxrss).ok().filter(|v| *v > 0);
                }
                let duration = |t: libc::timeval| {
                    Duration::from_secs(t.tv_sec as u64) + Duration::from_micros(t.tv_usec as u64)
                };
                Some(duration(ru.ru_utime) + duration(ru.ru_stime))
            } else {
                None
            }
        };
        #[cfg(not(unix))]
        let cpu = None;
        #[cfg(unix)]
        {
            values.fd_limit = get_nofile_limit()
                .map(|(soft, _)| soft)
                .filter(|v| *v != libc::RLIM_INFINITY);
        }
        #[cfg(target_os = "linux")]
        {
            if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
                parse_status(&status, &mut values);
            }
            values.open_fds = linux_fd_count();
        }
        #[cfg(target_os = "macos")]
        read_macos(&mut values);
        Self { at, cpu, values }
    }
}

#[cfg(any(target_os = "linux", test))]
fn parse_status(status: &str, values: &mut Resources) {
    for line in status.lines() {
        let Some((key, raw)) = line.split_once(':') else {
            continue;
        };
        match key {
            "VmRSS" | "VmHWM" => {
                let bytes = raw
                    .trim()
                    .strip_suffix("kB")
                    .and_then(|kb| kb.trim().parse::<u64>().ok())
                    .and_then(|kb| kb.checked_mul(1024));
                if key == "VmRSS" {
                    values.rss_bytes = bytes;
                } else {
                    values.peak_rss_bytes = bytes;
                }
            }
            "Threads" => values.threads = raw.trim().parse().ok(),
            _ => {}
        }
    }
}

#[cfg(target_os = "linux")]
fn linux_fd_count() -> Option<usize> {
    let mut n = 0usize;
    for entry in std::fs::read_dir("/proc/self/fd").ok()? {
        entry.ok()?;
        n += 1;
    }
    // The directory descriptor itself was open during enumeration.
    n.checked_sub(1)
}

#[cfg(target_os = "macos")]
fn read_macos(values: &mut Resources) {
    use std::mem::{size_of, MaybeUninit};
    let pid = std::process::id() as i32;
    let mut task = MaybeUninit::<libc::proc_taskinfo>::uninit();
    let size = size_of::<libc::proc_taskinfo>() as i32;
    // SAFETY: each proc_pidinfo call receives a writable buffer of the given
    // size. Only a complete task record is read. FD entries are counted only.
    let written = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTASKINFO,
            0,
            task.as_mut_ptr().cast(),
            size,
        )
    };
    if written == size {
        let info = unsafe { task.assume_init() };
        values.rss_bytes = Some(info.pti_resident_size);
        values.threads = info.pti_threadnum.try_into().ok();
    }
    let stride = size_of::<libc::proc_fdinfo>();
    let mut count = 128;
    while count <= 1 << 20 {
        let mut buf = Vec::<libc::proc_fdinfo>::with_capacity(count);
        let size = (count * stride) as i32;
        let written = unsafe {
            libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, buf.as_mut_ptr().cast(), size)
        };
        if written <= 0 {
            break;
        }
        if written < size {
            values.open_fds = Some(written as usize / stride);
            break;
        }
        count *= 2;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_uses_kernel_units_and_preserves_missing_fields() {
        let mut v = Resources::default();
        parse_status(
            "Name:\txrouter\nVmRSS:\t1234 kB\nVmHWM: 2048 kB\nThreads: 11\n",
            &mut v,
        );
        assert_eq!(v.rss_bytes, Some(1234 * 1024));
        assert_eq!(v.peak_rss_bytes, Some(2048 * 1024));
        assert_eq!(v.threads, Some(11));
        let mut unavailable = Resources::default();
        parse_status("VmRSS: unknown\nThreads: ?\n", &mut unavailable);
        assert!(unavailable.rss_bytes.is_none() && unavailable.threads.is_none());
        assert!(serde_json::to_value(unavailable).unwrap()["cpuPercent"].is_null());
    }

    #[test]
    fn cpu_uses_elapsed_time_and_parallel_cores() {
        let at = Instant::now();
        let sample = |elapsed, cpu| Sample {
            at: at + Duration::from_secs(elapsed),
            cpu: Some(Duration::from_secs(cpu)),
            values: Resources::default(),
        };
        assert_eq!(utilization(&sample(0, 1), &sample(2, 4)), Some(150.0));
        assert_eq!(utilization(&sample(0, 1), &sample(4, 1)), Some(0.0));
        assert_eq!(utilization(&sample(0, 1), &sample(0, 2)), None);
        assert_eq!(utilization(&sample(0, 4), &sample(1, 3)), None);
    }

    #[tokio::test]
    async fn live_tasks_follow_runtime_and_sampling_survives_counter_reset() {
        let health = std::sync::Arc::new(super::super::health::RuntimeHealth::new());
        let baseline = health.snapshot(0).resources;
        assert_eq!(baseline.cpu_percent, None);
        assert_eq!(baseline.tokio_workers, Some(1));
        let h = health.clone();
        let job = tokio::spawn(async move { h.monitor.run().await });
        health.reset_counters();
        let running = health.snapshot(0).resources;
        assert!(running.tokio_tasks.unwrap() > baseline.tokio_tasks.unwrap());
        #[cfg(unix)]
        tokio::time::timeout(Duration::from_secs(8), async {
            while health.snapshot(0).resources.cpu_percent.is_none() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
        job.abort();
        let _ = job.await;
    }
}
