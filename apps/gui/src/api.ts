import { invoke } from "@tauri-apps/api/core";
import type { DashboardState, LogsPayload, ProfileSnapshot } from "./types";

declare global {
  interface Window {
    __TAURI_INTERNALS__?: unknown;
  }
}

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

const SAMPLE_PROFILES: ProfileSnapshot[] = [
  {
    id: "home-wg",
    kind: "wireguard",
    isolation: "userspace",
    status: "healthy",
    dedicated_socks_port: 1083,
    proxy_url: "socks5h://127.0.0.1:1083",
    latency_ms: 14,
    started_at: new Date(Date.now() - 18 * 60_000).toISOString(),
    last_error: null,
  },
  {
    id: "mesh-nb",
    kind: "netbird",
    isolation: "userspace",
    status: "healthy",
    dedicated_socks_port: 1084,
    proxy_url: "socks5h://127.0.0.1:1084",
    latency_ms: 27,
    started_at: new Date(Date.now() - 42 * 60_000).toISOString(),
    last_error: null,
  },
  {
    id: "work-forti",
    kind: "openfortivpn",
    isolation: "container",
    status: "stopped",
    dedicated_socks_port: 1082,
    proxy_url: null,
    latency_ms: null,
    started_at: null,
    last_error: null,
  },
  {
    id: "client-ovpn",
    kind: "openvpn",
    isolation: "container",
    status: "stopped",
    dedicated_socks_port: 1085,
    proxy_url: null,
    latency_ms: null,
    started_at: null,
    last_error: null,
  },
];

let sampleState: ProfileSnapshot[] = SAMPLE_PROFILES.map((p) => ({ ...p }));

const sampleLogs: Record<string, LogsPayload["entries"]> = {
  "home-wg": [
    {
      timestamp: new Date(Date.now() - 18 * 60_000).toISOString(),
      stream: "system",
      message: "wireproxy ready on socks5h://127.0.0.1:1083 (pid 4821)",
    },
    {
      timestamp: new Date(Date.now() - 60_000).toISOString(),
      stream: "stdout",
      message: "handshake complete with peer 203.0.113.10:51820 (PrivateKey = [REDACTED])",
    },
  ],
  "mesh-nb": [
    {
      timestamp: new Date(Date.now() - 42 * 60_000).toISOString(),
      stream: "system",
      message: "netbird netstack listener bound to 127.0.0.1:1084 (full-restart recovery enabled)",
    },
  ],
  "work-forti": [],
  "client-ovpn": [],
};

export async function fetchDashboardState(): Promise<DashboardState> {
  if (isTauriRuntime()) {
    const res = await invoke<Omit<DashboardState, "is_sample">>("fetch_dashboard_state");
    return { ...res, is_sample: false };
  }

  return {
    daemon_running: true,
    socket_path: "/run/user/1000/vpnproxy.sock",
    daemon: {
      version: "0.1.0",
      pid: 4812,
      socket_path: "/run/user/1000/vpnproxy.sock",
      started_at: new Date(Date.now() - 55 * 60_000).toISOString(),
      profile_count: sampleState.length,
    },
    profiles: sampleState.map((p) => ({ ...p })),
    error: null,
    is_sample: true,
  };
}

export async function connectTunnel(profileId: string): Promise<ProfileSnapshot> {
  if (isTauriRuntime()) {
    return invoke<ProfileSnapshot>("connect_tunnel", { profileId });
  }
  sampleState = sampleState.map((p) =>
    p.id === profileId
      ? {
          ...p,
          status: "healthy",
          proxy_url: `socks5h://127.0.0.1:${p.dedicated_socks_port}`,
          latency_ms: 19,
          started_at: new Date().toISOString(),
          last_error: null,
        }
      : p
  );
  const found = sampleState.find((p) => p.id === profileId)!;
  sampleLogs[profileId] = [
    ...(sampleLogs[profileId] ?? []),
    {
      timestamp: new Date().toISOString(),
      stream: "system",
      message: `sample preview connected ${profileId} on ${found.proxy_url}`,
    },
  ];
  return { ...found };
}

export async function disconnectTunnel(profileId: string): Promise<ProfileSnapshot> {
  if (isTauriRuntime()) {
    return invoke<ProfileSnapshot>("disconnect_tunnel", { profileId });
  }
  sampleState = sampleState.map((p) =>
    p.id === profileId
      ? {
          ...p,
          status: "stopped",
          proxy_url: null,
          latency_ms: null,
          started_at: null,
          last_error: null,
        }
      : p
  );
  const found = sampleState.find((p) => p.id === profileId)!;
  sampleLogs[profileId] = [
    ...(sampleLogs[profileId] ?? []),
    {
      timestamp: new Date().toISOString(),
      stream: "system",
      message: `sample preview disconnected ${profileId}`,
    },
  ];
  return { ...found };
}

export async function restartTunnel(profileId: string): Promise<ProfileSnapshot> {
  if (isTauriRuntime()) {
    return invoke<ProfileSnapshot>("restart_tunnel", { profileId });
  }
  await disconnectTunnel(profileId);
  return connectTunnel(profileId);
}

export async function fetchProfileLogs(profileId: string, lines = 40): Promise<LogsPayload> {
  if (isTauriRuntime()) {
    return invoke<LogsPayload>("fetch_profile_logs", { profileId, lines });
  }
  return {
    profile_id: profileId,
    entries: (sampleLogs[profileId] ?? []).slice(-lines),
  };
}
