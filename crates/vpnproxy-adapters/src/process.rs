use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use uuid::Uuid;

use vpnproxy_core::redactor::{LogRingBuffer, LogStream};

/// A child process spawned in its own process group with redacted log capture.
pub struct SupervisedChild {
    pub pid: u32,
    pub start_ticks: Option<u64>,
    pub child: Child,
}

impl SupervisedChild {
    pub fn is_running(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    pub async fn terminate(&mut self, grace: Duration) {
        terminate_process_group(self.pid, grace).await;
        let _ = self.child.wait().await;
    }
}

/// Spawns `cmd` in its own process group (`setpgid`) with `PR_SET_PDEATHSIG(SIGTERM)`
/// on Linux, piping stdout/stderr through `LogRingBuffer` so secrets are redacted before storage.
pub fn spawn_supervised_command(
    cmd: &mut Command,
    logs: LogRingBuffer,
) -> std::io::Result<SupervisedChild> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    #[cfg(target_os = "linux")]
    {
        // SAFETY: `setpgid` and `prctl` are async-signal-safe syscalls.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }

    let mut child = cmd.spawn()?;
    let pid = child.id().ok_or_else(|| {
        std::io::Error::other("child process exited immediately before PID could be read")
    })?;
    let start_ticks = read_process_start_ticks(pid);

    if let Some(stdout) = child.stdout.take() {
        let sink = logs.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                sink.push(LogStream::Stdout, &line);
            }
        });
    }

    if let Some(stderr) = child.stderr.take() {
        let sink = logs;
        tokio::spawn(async move {
            let mut lines = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                sink.push(LogStream::Stderr, &line);
            }
        });
    }

    Ok(SupervisedChild {
        pid,
        start_ticks,
        child,
    })
}

/// Reads field 22 (`starttime` in clock ticks) from Linux `/proc/<pid>/stat`.
/// Used to verify PID identity before reaping orphans across daemon restarts.
pub fn read_process_start_ticks(pid: u32) -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let close_paren = stat.rfind(')')?;
        let rest = stat.get(close_paren + 2..)?;
        // After ") ", field 3 (`state`) is index 0, so field 22 (`starttime`) is index 19.
        rest.split_whitespace().nth(19)?.parse::<u64>().ok()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        None
    }
}

/// Returns `true` if `pid` exists and (when `expected_start_ticks` is provided) matches
/// the recorded process start ticks to avoid PID-reuse false positives.
pub fn is_process_alive(pid: u32, expected_start_ticks: Option<u64>) -> bool {
    #[cfg(unix)]
    {
        // SAFETY: kill with signal 0 only checks process existence.
        let exists = unsafe { libc::kill(pid as libc::pid_t, 0) } == 0
            || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM);
        if !exists {
            return false;
        }
        if let Some(expected) = expected_start_ticks {
            return read_process_start_ticks(pid) == Some(expected);
        }
        true
    }
    #[cfg(not(unix))]
    {
        let _ = (pid, expected_start_ticks);
        false
    }
}

/// Sends `SIGTERM` to process group `-pid` (fallback `pid`), waits up to `grace`,
/// and escalates to `SIGKILL` if the process still exists.
pub async fn terminate_process_group(pid: u32, grace: Duration) {
    #[cfg(unix)]
    {
        let pgid = -(pid as libc::pid_t);
        // SAFETY: sending SIGTERM to managed child process group.
        let res = unsafe { libc::kill(pgid, libc::SIGTERM) };
        if res != 0 {
            let _ = unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
        }

        let deadline = tokio::time::Instant::now() + grace;
        while tokio::time::Instant::now() < deadline {
            if !is_process_alive(pid, None) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        // Escalate to SIGKILL if still running.
        let res = unsafe { libc::kill(pgid, libc::SIGKILL) };
        if res != 0 {
            let _ = unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (pid, grace);
    }
}

/// Ephemeral `0600` runtime file placed in `$XDG_RUNTIME_DIR` (tmpfs) when available
/// and unlinked automatically on drop.
pub struct EphemeralRuntimeFile {
    path: PathBuf,
}

impl EphemeralRuntimeFile {
    pub fn write(prefix: &str, contents: &[u8]) -> std::io::Result<Self> {
        let base_dir = runtime_base_dir();
        fs::create_dir_all(&base_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&base_dir, fs::Permissions::from_mode(0o700));
        }

        let file_name = format!("{prefix}-{}.conf", Uuid::new_v4());
        let path = base_dir.join(file_name);

        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        let mut file = opts.open(&path)?;
        file.write_all(contents)?;
        file.sync_all()?;

        Ok(Self { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for EphemeralRuntimeFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn runtime_base_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR")
        && !xdg.trim().is_empty()
    {
        return PathBuf::from(xdg).join("vpnproxy-runtime");
    }
    std::env::temp_dir().join("vpnproxy-runtime")
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use vpnproxy_core::redactor::LogRedactor;

    use super::*;

    #[test]
    fn ephemeral_runtime_file_has_0600_mode_and_unlinks_on_drop() {
        let file = EphemeralRuntimeFile::write("test", b"BindAddress = 127.0.0.1:1083\n").unwrap();
        let path = file.path().to_path_buf();
        assert!(path.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        drop(file);
        assert!(!path.exists());
    }

    #[test]
    fn reads_current_process_start_ticks_on_linux() {
        let pid = std::process::id();
        let ticks = read_process_start_ticks(pid);
        #[cfg(target_os = "linux")]
        {
            assert!(ticks.is_some());
            assert!(is_process_alive(pid, ticks));
            assert!(!is_process_alive(pid, Some(ticks.unwrap().wrapping_add(1))));
        }
    }

    #[tokio::test]
    async fn supervised_child_redacts_stdout_and_terminates_cleanly() {
        let redactor = Arc::new(LogRedactor::with_defaults());
        let logs = LogRingBuffer::new(16, redactor);
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "echo 'password=leaked_value'; sleep 5"]);

        let mut supervised = spawn_supervised_command(&mut cmd, logs.clone()).unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;

        let entries = logs.tail(10);
        assert!(
            entries
                .iter()
                .any(|e| e.message.contains("password=[REDACTED]"))
        );
        assert!(!entries.iter().any(|e| e.message.contains("leaked_value")));

        supervised.terminate(Duration::from_millis(300)).await;
        assert!(!supervised.is_running());
    }
}
