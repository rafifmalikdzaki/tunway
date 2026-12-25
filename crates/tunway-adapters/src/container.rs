use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Stdio;

use tokio::process::Command;
use tunway_core::adapter::AdapterError;
use tunway_core::config::ContainerRuntime;

pub const MANAGED_LABEL: &str = "tunway.managed=true";
pub const CONTAINER_SOCKS_PORT: u16 = 1080;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolvedRuntime {
    Podman,
    Docker,
}

impl ResolvedRuntime {
    pub fn binary(&self) -> &'static str {
        match self {
            Self::Podman => "podman",
            Self::Docker => "docker",
        }
    }
}

/// Resolves the container CLI binary according to `security.container_runtime`,
/// preferring rootless `podman` first under `ContainerRuntime::Auto`.
pub fn detect_container_runtime(
    preference: ContainerRuntime,
) -> Result<ResolvedRuntime, AdapterError> {
    match preference {
        ContainerRuntime::Podman => {
            if binary_exists("podman") {
                Ok(ResolvedRuntime::Podman)
            } else {
                Err(AdapterError::SpawnFailed {
                    binary: "podman".to_string(),
                    detail: "podman is not installed on PATH; install podman or set security.container_runtime = \"docker\"".to_string(),
                })
            }
        }
        ContainerRuntime::Docker => {
            if binary_exists("docker") {
                Ok(ResolvedRuntime::Docker)
            } else {
                Err(AdapterError::SpawnFailed {
                    binary: "docker".to_string(),
                    detail: "docker is not installed on PATH; install docker or set security.container_runtime = \"podman\"".to_string(),
                })
            }
        }
        ContainerRuntime::Auto => {
            if binary_exists("podman") {
                Ok(ResolvedRuntime::Podman)
            } else if binary_exists("docker") {
                Ok(ResolvedRuntime::Docker)
            } else {
                Err(AdapterError::SpawnFailed {
                    binary: "podman/docker".to_string(),
                    detail: "neither podman nor docker was found on PATH; install rootless podman (`tunway doctor`)".to_string(),
                })
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct VolumeMount {
    pub host_path: PathBuf,
    pub container_path: String,
    pub read_only: bool,
}

#[derive(Debug, Clone)]
pub struct ContainerRunSpec {
    pub container_name: String,
    pub profile_id: String,
    pub image: String,
    pub host_socks_bind: SocketAddr,
    pub mounts: Vec<VolumeMount>,
    pub command_args: Vec<String>,
}

/// Builds rootless container `run` arguments that confine `CAP_NET_ADMIN` and `/dev/net/tun`
/// to the container, bind the published SOCKS5 port strictly to `host_socks_bind`, and
/// tag the container with `tunway.managed=true` for orphan reaping.
///
/// Never passes credentials via CLI arguments or `-e` flags.
pub fn build_container_run_args(runtime: ResolvedRuntime, spec: &ContainerRunSpec) -> Vec<String> {
    let mut args = vec![
        "run".to_string(),
        "--rm".to_string(),
        "--name".to_string(),
        spec.container_name.clone(),
        "--label".to_string(),
        MANAGED_LABEL.to_string(),
        "--label".to_string(),
        format!("tunway.profile={}", spec.profile_id),
        "--cap-drop".to_string(),
        "ALL".to_string(),
        "--cap-add".to_string(),
        "NET_ADMIN".to_string(),
        "--device".to_string(),
        "/dev/net/tun:/dev/net/tun".to_string(),
        "--publish".to_string(),
        format!("{}:{CONTAINER_SOCKS_PORT}", spec.host_socks_bind),
    ];

    for mount in &spec.mounts {
        let opts = match (runtime, mount.read_only) {
            (ResolvedRuntime::Podman, true) => "ro,Z",
            (ResolvedRuntime::Podman, false) => "Z",
            (ResolvedRuntime::Docker, true) => "ro",
            (ResolvedRuntime::Docker, false) => "rw",
        };
        args.push("--volume".to_string());
        args.push(format!(
            "{}:{}:{opts}",
            mount.host_path.display(),
            mount.container_path
        ));
    }

    args.push(spec.image.clone());
    args.extend(spec.command_args.iter().cloned());
    args
}

/// Stops and removes a managed container by name/ID. Best-effort and idempotent.
pub async fn stop_container(preference: ContainerRuntime, container_id: &str) {
    let Ok(runtime) = detect_container_runtime(preference) else {
        return;
    };
    let _ = Command::new(runtime.binary())
        .args(["rm", "-f", container_id])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await;
}

fn binary_exists(name: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|dir| dir.join(name).is_file())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_least_privilege_container_args_with_localhost_publish_and_label() {
        let spec = ContainerRunSpec {
            container_name: "tunway-work-forti-abc123".to_string(),
            profile_id: "work-forti".to_string(),
            image: "tunway-openfortivpn:latest".to_string(),
            host_socks_bind: "127.0.0.1:1082".parse().unwrap(),
            mounts: vec![VolumeMount {
                host_path: PathBuf::from("/run/user/1000/tunway/forti.conf"),
                container_path: "/run/tunway/forti.conf".to_string(),
                read_only: true,
            }],
            command_args: vec!["--config".to_string(), "/run/tunway/forti.conf".to_string()],
        };

        let args = build_container_run_args(ResolvedRuntime::Podman, &spec);
        assert!(args.contains(&"tunway.managed=true".to_string()));
        assert!(args.contains(&"tunway.profile=work-forti".to_string()));
        assert!(args.contains(&"ALL".to_string()));
        assert!(args.contains(&"NET_ADMIN".to_string()));
        assert!(args.contains(&"127.0.0.1:1082:1080".to_string()));
        assert!(
            args.contains(
                &"/run/user/1000/tunway/forti.conf:/run/tunway/forti.conf:ro,Z".to_string()
            )
        );
        assert!(!args.contains(&"-e".to_string()));
        assert!(!args.contains(&"--env".to_string()));
    }
}
