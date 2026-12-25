export type ProfileType = "wireguard" | "netbird" | "openvpn" | "openfortivpn";
export type IsolationMode = "userspace" | "container" | "netns";
export type TunnelStatus = "starting" | "healthy" | "degraded" | "stopped";

export interface DaemonInfo {
  version: string;
  pid: number;
  socket_path: string;
  started_at: string;
  profile_count: number;
}

export interface ProfileSnapshot {
  id: string;
  kind: ProfileType;
  isolation: IsolationMode;
  status: TunnelStatus;
  dedicated_socks_port: number;
  proxy_url: string | null;
  latency_ms: number | null;
  started_at: string | null;
  last_error: string | null;
}

export interface LogEntry {
  timestamp: string;
  stream: "stdout" | "stderr" | "system";
  message: string;
}

export interface LogsPayload {
  profile_id: string;
  entries: LogEntry[];
}

export interface RouteConfig {
  priority: number;
  match_domains: string[];
  match_cidrs: string[];
  target_profile: string;
  dns_strategy: "remote" | "local";
}

export interface EphemeralRuleRecord {
  rule_id: string;
  match_expr: string;
  target_profile: string;
  created_by: string;
  created_at: string;
  expires_at: string;
}

export interface RoutesPayload {
  default_outbound: string;
  pac_url: string;
  static_routes: RouteConfig[];
  ephemeral_rules: EphemeralRuleRecord[];
}

export interface RouteExplanation {
  input: string;
  normalized_target: string;
  target_profile: string;
  source: "ephemeral" | "static" | "default";
  matched_pattern: string | null;
  rule_ref: string | null;
  dns_strategy: "remote" | "local";
  proxy_url: string | null;
  reason: string;
}

export interface DashboardState {
  daemon_running: boolean;
  socket_path: string;
  daemon: DaemonInfo | null;
  profiles: ProfileSnapshot[];
  error: string | null;
  is_sample: boolean;
}

export function protocolLabel(kind: ProfileType): string {
  switch (kind) {
    case "wireguard":
      return "WireGuard";
    case "netbird":
      return "NetBird";
    case "openvpn":
      return "OpenVPN";
    case "openfortivpn":
      return "Fortinet";
  }
}

export function statusLabel(status: TunnelStatus): string {
  switch (status) {
    case "healthy":
      return "Connected";
    case "starting":
      return "Starting";
    case "degraded":
      return "Degraded";
    case "stopped":
      return "Stopped";
  }
}

export function socks5hUrl(profile: ProfileSnapshot): string {
  return profile.proxy_url ?? `socks5h://127.0.0.1:${profile.dedicated_socks_port}`;
}

export function proxyExportSnippet(profile: ProfileSnapshot): string {
  const url = socks5hUrl(profile);
  return [
    `export ALL_PROXY='${url}'`,
    `export HTTP_PROXY='${url}'`,
    `export HTTPS_PROXY='${url}'`,
    `export NO_PROXY='localhost,127.0.0.1,::1'`,
  ].join("\n");
}
