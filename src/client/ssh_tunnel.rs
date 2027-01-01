//! Built-in OpenSSH TCP forwarding transport.
//!
//! On restrictive networks where Toloo's direct native, WebSocket, or
//! SSH-mimic handshakes are selectively dropped after the first flight but
//! ordinary OpenSSH works, the client can spawn the system `ssh` binary with
//! a dedicated restricted key and forward a loopback port to the relay's
//! internal WebSocket listener. Toloo then runs its normal Noise_IKpsk2-over-
//! WebSocket protocol over that local tunnel.

#![cfg_attr(any(target_os = "android", target_os = "ios"), allow(dead_code))]

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::client::ssh_native::NativeTunnel;

/// Restricted relay SSH account; authorized only for TCP forwarding to the
/// internal relay WebSocket listener.
pub const TUNNEL_USER: &str = "toloo-tunnel";
/// Remote loopback target exposed by the relay's internal WebSocket listener.
pub const TUNNEL_REMOTE_HOST: &str = "127.0.0.1";
/// Relay-local WebSocket listener port.
pub const TUNNEL_REMOTE_PORT: u16 = 55502;

const TUNNEL_PRIVATE_KEY: &str = include_str!("../../assets/toloo_ssh_tunnel_ed25519");
const READY_TIMEOUT: Duration = Duration::from_secs(15);
const PROBE_CONNECT_TIMEOUT: Duration = Duration::from_millis(200);

#[cfg(unix)]
const NULL_DEVICE: &str = "/dev/null";
#[cfg(not(unix))]
const NULL_DEVICE: &str = "NUL";

/// A live loopback SSH port-forward child process.
///
/// The child is killed and the temporary key file removed when this value is
/// dropped.
pub struct SshTunnel {
    child: Option<Child>,
    key_path: Option<PathBuf>,
    native: Option<NativeTunnel>,
    local_port: u16,
}

impl SshTunnel {
    /// Spawn the real-SSH tunnel. Mobile platforms use the built-in native
    /// SSH-2 client; desktop tries the system `ssh` binary first and falls
    /// back to the native client when unavailable.
    pub fn spawn(host: &str, ssh_port: u16) -> Result<Self, String> {
        #[cfg(any(target_os = "android", target_os = "ios"))]
        {
            Self::spawn_native(host, ssh_port)
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            if std::env::var("TOLOO_SSH_NATIVE")
                .ok()
                .is_some_and(|value| !value.trim().is_empty() && value.trim() != "0")
            {
                return Self::spawn_native(host, ssh_port);
            }
            match Self::spawn_system(host, ssh_port) {
                Ok(tunnel) => Ok(tunnel),
                Err(system_error) => match Self::spawn_native(host, ssh_port) {
                    Ok(tunnel) => Ok(tunnel),
                    Err(native_error) => Err(format!(
                        "system ssh failed: {system_error}; native ssh failed: {native_error}"
                    )),
                },
            }
        }
    }

    fn spawn_native(host: &str, ssh_port: u16) -> Result<Self, String> {
        let native = NativeTunnel::spawn(host, ssh_port)?;
        let local_port = native.local_port();
        Ok(Self {
            child: None,
            key_path: None,
            native: Some(native),
            local_port,
        })
    }

    /// Spawn `ssh -N -L 127.0.0.1:<ephemeral>:127.0.0.1:55502` to `host`.
    fn spawn_system(host: &str, ssh_port: u16) -> Result<Self, String> {
        let local_port = reserve_loopback_port()?;
        let key_path = write_key_file()?;
        let ssh = ssh_binary();
        let local_forward =
            format!("{TUNNEL_REMOTE_HOST}:{local_port}:{TUNNEL_REMOTE_HOST}:{TUNNEL_REMOTE_PORT}");
        let destination = format!("{}@{host}", TUNNEL_USER);
        let mut command = Command::new(&ssh);
        command
            .arg("-F")
            .arg(NULL_DEVICE)
            .arg("-N")
            .arg("-T")
            .arg("-o")
            .arg("ExitOnForwardFailure=yes")
            .arg("-o")
            .arg("StrictHostKeyChecking=no")
            .arg("-o")
            .arg(format!("UserKnownHostsFile={NULL_DEVICE}"))
            .arg("-o")
            .arg(format!("GlobalKnownHostsFile={NULL_DEVICE}"))
            .arg("-o")
            .arg("IdentitiesOnly=yes")
            .arg("-o")
            .arg("BatchMode=yes")
            .arg("-o")
            .arg("PasswordAuthentication=no")
            .arg("-o")
            .arg("PreferredAuthentications=publickey")
            .arg("-o")
            .arg("ConnectTimeout=12")
            .arg("-o")
            .arg("ServerAliveInterval=20")
            .arg("-o")
            .arg("ServerAliveCountMax=3")
            .arg("-o")
            .arg("LogLevel=ERROR")
            .arg("-i")
            .arg(&key_path)
            .arg("-p")
            .arg(ssh_port.to_string())
            .arg("-L")
            .arg(&local_forward)
            .arg(&destination)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = command.spawn().map_err(|error| {
            let _ = fs::remove_file(&key_path);
            format!("cannot start {}: {error}", ssh.display())
        })?;
        let local_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, local_port));
        let deadline = Instant::now() + READY_TIMEOUT;
        loop {
            if TcpStream::connect_timeout(&local_addr, PROBE_CONNECT_TIMEOUT).is_ok() {
                return Ok(Self {
                    child: Some(child),
                    key_path: Some(key_path),
                    native: None,
                    local_port,
                });
            }
            match child.try_wait() {
                Ok(Some(status)) => {
                    let _ = fs::remove_file(&key_path);
                    return Err(format!("ssh tunnel exited ({status})"));
                }
                Ok(None) => {}
                Err(error) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = fs::remove_file(&key_path);
                    return Err(format!("ssh tunnel state error: {error}"));
                }
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                let _ = fs::remove_file(&key_path);
                return Err(format!(
                    "ssh tunnel did not open local port {local_port} within {}s",
                    READY_TIMEOUT.as_secs()
                ));
            }
            thread::sleep(Duration::from_millis(100));
        }
    }

    /// Loopback WebSocket base URL carrying the forwarded stream.
    pub fn ws_base_url(&self) -> String {
        format!("ws://127.0.0.1:{}", self.local_port)
    }
}

impl Drop for SshTunnel {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(path) = self.key_path.take() {
            let _ = fs::remove_file(path);
        }
        self.native.take();
    }
}

fn reserve_loopback_port() -> Result<u16, String> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .map_err(|error| format!("cannot reserve local tunnel port: {error}"))?;
    listener
        .local_addr()
        .map(|address| address.port())
        .map_err(|error| format!("cannot read local tunnel port: {error}"))
}

fn write_key_file() -> Result<PathBuf, String> {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or_default();
    let path = std::env::temp_dir().join(format!(
        "toloo-ssh-tunnel-{}-{stamp}.key",
        std::process::id()
    ));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&path)
        .map_err(|error| format!("cannot create SSH tunnel key file: {error}"))?;
    file.write_all(TUNNEL_PRIVATE_KEY.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|error| format!("cannot write SSH tunnel key file: {error}"))?;
    Ok(path)
}

fn ssh_binary() -> PathBuf {
    if let Ok(value) = std::env::var("TOLOO_SSH_BINARY") {
        let trimmed = value.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    for candidate in ["/usr/bin/ssh", "/bin/ssh", "/usr/local/bin/ssh"] {
        let path = Path::new(candidate);
        if path.is_file() {
            return path.to_path_buf();
        }
    }
    PathBuf::from("ssh")
}
