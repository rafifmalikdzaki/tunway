import { invoke } from "@tauri-apps/api/core";
import type {
  DashboardState,
  EphemeralRuleRecord,
  LogsPayload,
  ProfileSnapshot,
  RouteExplanation,
  RoutesPayload,
} from "./types";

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
    socket_path: "/run/user/1000/tunway.sock",
    daemon: {
      version: "0.1.0",
      pid: 4812,
      socket_path: "/run/user/1000/tunway.sock",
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

let sampleEphemeralRules: EphemeralRuleRecord[] = [
  {
    rule_id: "rule-demo01",
    match_expr: "*.staging.internal",
    target_profile: "home-wg",
    created_by: "gui",
    created_at: new Date(Date.now() - 5 * 60_000).toISOString(),
    expires_at: new Date(Date.now() + 25 * 60_000).toISOString(),
  },
];

const SAMPLE_STATIC_ROUTES: RoutesPayload["static_routes"] = [
  {
    priority: 10,
    match_domains: ["*.corp.internal", "gitlab.corp.example"],
    match_cidrs: ["10.10.0.0/16"],
    target_profile: "work-forti",
    dns_strategy: "remote",
  },
  {
    priority: 20,
    match_domains: [],
    match_cidrs: ["100.64.0.0/10"],
    target_profile: "mesh-nb",
    dns_strategy: "remote",
  },
];

export async function fetchRoutes(): Promise<RoutesPayload> {
  if (isTauriRuntime()) {
    return invoke<RoutesPayload>("fetch_routes");
  }
  return {
    default_outbound: "direct",
    pac_url: "http://127.0.0.1:1089/proxy.pac",
    static_routes: SAMPLE_STATIC_ROUTES,
    ephemeral_rules: sampleEphemeralRules.map((r) => ({ ...r })),
  };
}

export async function explainRoute(target: string): Promise<RouteExplanation> {
  if (isTauriRuntime()) {
    return invoke<RouteExplanation>("explain_route", { target });
  }
  const normalized = target
    .trim()
    .replace(/^[a-zA-Z0-9+.-]+:\/\//, "")
    .split(/[/?#]/)[0]
    .replace(/:\d+$/, "")
    .toLowerCase();

  for (const rule of [...sampleEphemeralRules].reverse()) {
    const suffix = rule.match_expr.startsWith("*.") ? rule.match_expr.slice(1) : null;
    if ((suffix && normalized.endsWith(suffix)) || normalized === rule.match_expr) {
      const profile = sampleState.find((p) => p.id === rule.target_profile);
      return {
        input: target,
        normalized_target: normalized,
        target_profile: rule.target_profile,
        source: "ephemeral",
        matched_pattern: rule.match_expr,
        rule_ref: rule.rule_id,
        dns_strategy: "remote",
        proxy_url: profile ? `socks5h://127.0.0.1:${profile.dedicated_socks_port}` : null,
        reason: `Matched temporary rule '${rule.rule_id}' (${rule.match_expr}) -> ${rule.target_profile}`,
      };
    }
  }

  if (normalized.endsWith(".corp.internal") || normalized === "gitlab.corp.example") {
    return {
      input: target,
      normalized_target: normalized,
      target_profile: "work-forti",
      source: "static",
      matched_pattern: "*.corp.internal",
      rule_ref: "priority:10",
      dns_strategy: "remote",
      proxy_url: "socks5h://127.0.0.1:1082",
      reason: "Matched static route priority 10 (*.corp.internal) -> work-forti",
    };
  }

  return {
    input: target,
    normalized_target: normalized,
    target_profile: "direct",
    source: "default",
    matched_pattern: null,
    rule_ref: null,
    dns_strategy: "remote",
    proxy_url: null,
    reason: "No route matched; using default outbound 'direct'",
  };
}

export async function addEphemeralRule(
  matchExpr: string,
  targetProfile: string,
  ttlMinutes: number
): Promise<EphemeralRuleRecord> {
  if (isTauriRuntime()) {
    return invoke<EphemeralRuleRecord>("add_ephemeral_rule", {
      matchExpr,
      targetProfile,
      ttlMinutes,
    });
  }
  const clamped = Math.min(60, Math.max(1, Math.round(ttlMinutes)));
  const record: EphemeralRuleRecord = {
    rule_id: `rule-${Math.random().toString(16).slice(2, 8)}`,
    match_expr: matchExpr.trim(),
    target_profile: targetProfile,
    created_by: "gui",
    created_at: new Date().toISOString(),
    expires_at: new Date(Date.now() + clamped * 60_000).toISOString(),
  };
  sampleEphemeralRules = [...sampleEphemeralRules, record];
  return record;
}

export async function removeEphemeralRule(ruleId: string): Promise<string> {
  if (isTauriRuntime()) {
    return invoke<string>("remove_ephemeral_rule", { ruleId });
  }
  sampleEphemeralRules = sampleEphemeralRules.filter((r) => r.rule_id !== ruleId);
  return ruleId;
}
