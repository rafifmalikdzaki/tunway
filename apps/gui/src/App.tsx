import { type FormEvent, useCallback, useEffect, useMemo, useState } from "react";
import {
  addEphemeralRule,
  connectTunnel,
  disconnectTunnel,
  explainRoute,
  fetchDashboardState,
  fetchProfileLogs,
  fetchRoutes,
  removeEphemeralRule,
  restartTunnel,
} from "./api";
import {
  type DashboardState,
  type LogEntry,
  type ProfileSnapshot,
  type RouteExplanation,
  type RoutesPayload,
  protocolLabel,
  proxyExportSnippet,
  socks5hUrl,
  statusLabel,
} from "./types";

type StatusFilter = "all" | "connected" | "stopped";

function formatClock(iso: string | Date): string {
  const date = typeof iso === "string" ? new Date(iso) : iso;
  return date.toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
}

export default function App() {
  const [state, setState] = useState<DashboardState | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [filter, setFilter] = useState<StatusFilter>("all");
  const [paused, setPaused] = useState(false);
  const [busyProfile, setBusyProfile] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [routes, setRoutes] = useState<RoutesPayload | null>(null);
  const [routeTarget, setRouteTarget] = useState("db.corp.internal");
  const [routeResult, setRouteResult] = useState<RouteExplanation | null>(null);
  const [newRulePattern, setNewRulePattern] = useState("");
  const [newRuleProfile, setNewRuleProfile] = useState("");
  const [newRuleTtl, setNewRuleTtl] = useState(30);
  const [updatedAt, setUpdatedAt] = useState<Date | null>(null);

  const loadState = useCallback(async () => {
    try {
      const next = await fetchDashboardState();
      setState(next);
      setUpdatedAt(new Date());
      setSelectedId((prev) => {
        if (prev && next.profiles.some((p) => p.id === prev)) {
          return prev;
        }
        return next.profiles[0]?.id ?? null;
      });
      setNewRuleProfile((prev) => {
        if (prev && next.profiles.some((p) => p.id === prev)) {
          return prev;
        }
        return next.profiles[0]?.id ?? "";
      });
      if (next.daemon_running) {
        try {
          const nextRoutes = await fetchRoutes();
          setRoutes(nextRoutes);
        } catch {
          setRoutes(null);
        }
      }
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  const loadLogs = useCallback(async (profileId: string) => {
    try {
      const payload = await fetchProfileLogs(profileId, 40);
      setLogs(payload.entries);
    } catch {
      setLogs([]);
    }
  }, []);

  useEffect(() => {
    void loadState();
  }, [loadState]);

  useEffect(() => {
    if (paused) return;
    const timer = window.setInterval(() => {
      void loadState();
    }, 4000);
    return () => window.clearInterval(timer);
  }, [paused, loadState]);

  useEffect(() => {
    if (selectedId && state?.daemon_running) {
      void loadLogs(selectedId);
    } else {
      setLogs([]);
    }
  }, [selectedId, state?.daemon_running, loadLogs]);

  const profiles = state?.profiles ?? [];
  const connectedCount = useMemo(
    () => profiles.filter((p) => p.status === "healthy" || p.status === "degraded").length,
    [profiles]
  );

  const filteredProfiles = useMemo(() => {
    if (filter === "connected") {
      return profiles.filter((p) => p.status === "healthy" || p.status === "degraded");
    }
    if (filter === "stopped") {
      return profiles.filter((p) => p.status === "stopped");
    }
    return profiles;
  }, [profiles, filter]);

  const selectedProfile: ProfileSnapshot | null = useMemo(() => {
    if (!selectedId) return null;
    return profiles.find((p) => p.id === selectedId) ?? null;
  }, [profiles, selectedId]);

  async function handleConnect(profile: ProfileSnapshot) {
    setBusyProfile(profile.id);
    setActionError(null);
    try {
      const updated = await connectTunnel(profile.id);
      setNotice(`Connected ${updated.id} on ${socks5hUrl(updated)}.`);
      await loadState();
      await loadLogs(updated.id);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyProfile(null);
    }
  }

  async function handleDisconnect(profile: ProfileSnapshot) {
    setBusyProfile(profile.id);
    setActionError(null);
    try {
      const updated = await disconnectTunnel(profile.id);
      setNotice(`Disconnected ${updated.id}.`);
      await loadState();
      await loadLogs(updated.id);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyProfile(null);
    }
  }

  async function handleRestart(profile: ProfileSnapshot) {
    setBusyProfile(profile.id);
    setActionError(null);
    try {
      const updated = await restartTunnel(profile.id);
      setNotice(`Restarted ${updated.id} on ${socks5hUrl(updated)}.`);
      await loadState();
      await loadLogs(updated.id);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyProfile(null);
    }
  }

  async function handleCopyProxy(profile: ProfileSnapshot) {
    const text = proxyExportSnippet(profile);
    try {
      await navigator.clipboard.writeText(text);
      setNotice(`Copied socks5h export lines for ${profile.id}.`);
    } catch {
      setNotice(`Copy ready below for ${profile.id} (${socks5hUrl(profile)}).`);
    }
  }

  async function handleTestRoute(e: FormEvent) {
    e.preventDefault();
    const target = routeTarget.trim();
    if (!target) return;
    setActionError(null);
    try {
      const explanation = await explainRoute(target);
      setRouteResult(explanation);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    }
  }

  async function handleAddTempRule(e: FormEvent) {
    e.preventDefault();
    const pattern = newRulePattern.trim();
    if (!pattern || !newRuleProfile) return;
    setActionError(null);
    try {
      const created = await addEphemeralRule(pattern, newRuleProfile, newRuleTtl);
      setNewRulePattern("");
      setNotice(
        `Added temporary route ${created.match_expr} -> ${created.target_profile} (${newRuleTtl} min).`
      );
      await loadState();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    }
  }

  async function handleRemoveTempRule(ruleId: string) {
    setActionError(null);
    try {
      await removeEphemeralRule(ruleId);
      setNotice(`Removed temporary route ${ruleId}.`);
      await loadState();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    }
  }

  return (
    <main className="ts-telemetry">
      <header className="title">
        <h1>VPN proxy tunnels</h1>
        <p className="subtitle">
          {state?.is_sample ? (
            <>Sample preview in browser — run <code>make gui-dev</code> for live daemon control.</>
          ) : state?.daemon_running && state.daemon ? (
            <>
              Daemon PID {state.daemon.pid} · Localhost only (127.0.0.1) · Socket 0600
            </>
          ) : (
            <>Daemon is not running. Start it with <code>tunway daemon</code>.</>
          )}
        </p>
      </header>

      <div className="tools" role="toolbar" aria-label="Tunnel view controls">
        <div className="segmented" role="group" aria-label="Filter tunnels by state">
          {(["all", "connected", "stopped"] as const).map((key) => (
            <button
              key={key}
              type="button"
              className={filter === key ? "seg-btn is-active" : "seg-btn"}
              aria-pressed={filter === key}
              onClick={() => setFilter(key)}
            >
              {key === "all"
                ? `All (${profiles.length})`
                : key === "connected"
                  ? `Connected (${connectedCount})`
                  : `Stopped (${profiles.length - connectedCount})`}
            </button>
          ))}
        </div>

        <button type="button" className="btn-secondary" onClick={() => void loadState()}>
          Refresh status
        </button>

        <button
          type="button"
          className="btn-secondary"
          aria-pressed={paused}
          onClick={() => setPaused((p) => !p)}
        >
          {paused ? "Resume updates" : "Pause updates"}
        </button>
      </div>

      <section className="scope" aria-live="polite">
        <div className="reading">
          <span className="reading-value">
            {connectedCount} of {profiles.length}
          </span>
          <span className="reading-unit">tunnels connected</span>
        </div>
        <div className="reading-meta">
          <span>Remote DNS via socks5h://</span>
          <span aria-hidden="true">·</span>
          <span>
            {paused
              ? "Updates paused"
              : updatedAt
                ? `Updated ${formatClock(updatedAt)}`
                : "Checking daemon"}
          </span>
        </div>
      </section>

      {(notice || actionError || state?.error) && (
        <div className="feedback-row" role="status" aria-live="polite">
          {actionError && <p className="feedback feedback-error">{actionError}</p>}
          {!actionError && state?.error && (
            <p className="feedback feedback-error">{state.error}</p>
          )}
          {notice && <p className="feedback feedback-ok">{notice}</p>}
        </div>
      )}

      <section className="work" aria-label="Configured VPN profiles">
        {filteredProfiles.length === 0 ? (
          <div className="empty-state">
            <p>
              {profiles.length === 0
                ? "No profiles are configured yet. Create a starter config with tunway init."
                : `No ${filter} tunnels right now (${profiles.length} configured in total).`}
            </p>
            {filter !== "all" && (
              <button
                type="button"
                className="btn-secondary"
                onClick={() => setFilter("all")}
              >
                Show all tunnels
              </button>
            )}
          </div>
        ) : (
          <table className="tunnel-table">
            <thead>
              <tr>
                <th scope="col">Profile</th>
                <th scope="col">Protocol</th>
                <th scope="col">State</th>
                <th scope="col">Local proxy</th>
                <th scope="col">Latency</th>
                <th scope="col" className="col-actions">
                  Actions
                </th>
              </tr>
            </thead>
            <tbody>
              {filteredProfiles.map((profile) => {
                const isSelected = profile.id === selectedId;
                const isBusy = busyProfile === profile.id;
                const isRunning =
                  profile.status === "healthy" ||
                  profile.status === "degraded" ||
                  profile.status === "starting";

                return (
                  <tr
                    key={profile.id}
                    className={isSelected ? "is-selected" : undefined}
                    onClick={() => setSelectedId(profile.id)}
                  >
                    <td className="cell-profile">
                      <button
                        type="button"
                        className="row-select"
                        aria-current={isSelected ? "true" : undefined}
                        onClick={() => setSelectedId(profile.id)}
                      >
                        <span className="profile-name">{profile.id}</span>
                        <span className="profile-isolation">{profile.isolation}</span>
                      </button>
                    </td>
                    <td>{protocolLabel(profile.kind)}</td>
                    <td>
                      <span className={`state-text state-${profile.status}`}>
                        <span className="state-dot" aria-hidden="true" />
                        {statusLabel(profile.status)}
                      </span>
                    </td>
                    <td className="cell-mono">
                      <code>{socks5hUrl(profile)}</code>
                    </td>
                    <td className="cell-num">
                      {profile.latency_ms !== null ? `${profile.latency_ms} ms` : "No sample"}
                    </td>
                    <td className="col-actions" onClick={(e) => e.stopPropagation()}>
                      <div className="row-actions">
                        {isRunning ? (
                          <button
                            type="button"
                            className="btn-secondary"
                            disabled={isBusy}
                            onClick={() => void handleDisconnect(profile)}
                          >
                            {isBusy ? "Stopping..." : "Disconnect tunnel"}
                          </button>
                        ) : (
                          <button
                            type="button"
                            className="btn-primary"
                            disabled={isBusy}
                            onClick={() => void handleConnect(profile)}
                          >
                            {isBusy ? "Connecting..." : "Connect tunnel"}
                          </button>
                        )}
                        <button
                          type="button"
                          className="btn-ghost"
                          disabled={isBusy}
                          onClick={() => void handleRestart(profile)}
                        >
                          Restart tunnel
                        </button>
                        <button
                          type="button"
                          className="btn-ghost"
                          onClick={() => void handleCopyProxy(profile)}
                        >
                          Copy proxy command
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </section>

      {selectedProfile && (
        <section className="detail" aria-label={`Details for ${selectedProfile.id}`}>
          <div className="detail-grid">
            <div className="panel">
              <div className="panel-head">
                <h2>Use {selectedProfile.id} from your terminal</h2>
                <button
                  type="button"
                  className="btn-secondary"
                  onClick={() => void handleCopyProxy(selectedProfile)}
                >
                  Copy export lines
                </button>
              </div>
              <p className="panel-note">
                Bound to localhost only. All commands use <code>socks5h://</code> so DNS stays
                inside the tunnel.
              </p>
              <pre className="code-block">
                <code>{proxyExportSnippet(selectedProfile)}</code>
              </pre>
              <p className="panel-note">
                One-shot wrapper:{" "}
                <code>tunway run {selectedProfile.id} -- curl https://internal.corp</code>
              </p>
            </div>

            <div className="panel">
              <div className="panel-head">
                <h2>Redacted logs ({selectedProfile.id})</h2>
                <button
                  type="button"
                  className="btn-secondary"
                  onClick={() => void loadLogs(selectedProfile.id)}
                >
                  Reload logs
                </button>
              </div>
              <p className="panel-note">
                Passwords, OTP codes, cookies, and private keys are scrubbed before storage.
              </p>
              {logs.length === 0 ? (
                <p className="empty-logs">
                  No log lines recorded yet for {selectedProfile.id}.
                </p>
              ) : (
                <ul className="log-list">
                  {logs.map((entry, idx) => (
                    <li key={`${entry.timestamp}-${idx}`} className="log-item">
                      <span className="log-time">{formatClock(entry.timestamp)}</span>
                      <span className="log-stream">{entry.stream}</span>
                      <span className="log-msg">{entry.message}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        </section>
      )}

      {routes && (
        <section className="routes-section" aria-label="Routes and proxy auto-config">
          <div className="detail-grid">
            <div className="panel">
              <div className="panel-head">
                <h2>Test a route</h2>
                <span className="panel-limit">PAC: <code>{routes.pac_url}</code></span>
              </div>
              <p className="panel-note">
                Check which profile handles a domain, URL, or IP address before connecting.
              </p>
              <form className="inline-form" onSubmit={(e) => void handleTestRoute(e)}>
                <input
                  type="text"
                  className="text-input"
                  value={routeTarget}
                  onChange={(e) => setRouteTarget(e.target.value)}
                  placeholder="db.corp.internal or 10.10.0.5"
                  aria-label="Target domain or IP address"
                />
                <button type="submit" className="btn-primary">
                  Test route
                </button>
              </form>
              {routeResult && (
                <div className="route-result">
                  <strong>
                    {routeResult.normalized_target} → {routeResult.target_profile}
                  </strong>
                  <span>{routeResult.reason}</span>
                  {routeResult.proxy_url && <code>{routeResult.proxy_url}</code>}
                </div>
              )}

              <div className="panel-subhead">
                <h3>Static routes</h3>
                <span className="panel-limit">Default: {routes.default_outbound}</span>
              </div>
              {routes.static_routes.length === 0 ? (
                <p className="empty-logs">No static routes configured in config.toml.</p>
              ) : (
                <ul className="route-list">
                  {routes.static_routes.map((route, idx) => (
                    <li key={`${route.priority}-${idx}`} className="route-item">
                      <span className="route-prio">p{route.priority}</span>
                      <code className="route-match">
                        {[...route.match_domains, ...route.match_cidrs].join(", ")}
                      </code>
                      <span className="route-target">{route.target_profile}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>

            <div className="panel">
              <div className="panel-head">
                <h2>Temporary route overrides</h2>
                <span className="panel-limit">Max 60 min</span>
              </div>
              <p className="panel-note">
                Override routing for a domain or CIDR without editing config.toml. Expires
                automatically.
              </p>
              <form className="rule-form" onSubmit={(e) => void handleAddTempRule(e)}>
                <input
                  type="text"
                  className="text-input"
                  value={newRulePattern}
                  onChange={(e) => setNewRulePattern(e.target.value)}
                  placeholder="*.staging.internal or 10.20.0.0/16"
                  aria-label="Domain or CIDR pattern"
                />
                <select
                  className="select-input"
                  value={newRuleProfile}
                  onChange={(e) => setNewRuleProfile(e.target.value)}
                  aria-label="Target profile"
                >
                  {profiles.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.id}
                    </option>
                  ))}
                </select>
                <input
                  type="number"
                  className="num-input"
                  min={1}
                  max={60}
                  value={newRuleTtl}
                  onChange={(e) => setNewRuleTtl(Number(e.target.value))}
                  aria-label="Expiry in minutes (1 to 60)"
                />
                <button type="submit" className="btn-secondary">
                  Add temporary route
                </button>
              </form>

              {routes.ephemeral_rules.length === 0 ? (
                <p className="empty-logs">No active temporary routes.</p>
              ) : (
                <ul className="route-list">
                  {routes.ephemeral_rules.map((rule) => (
                    <li key={rule.rule_id} className="route-item route-item-temp">
                      <code className="route-match">{rule.match_expr}</code>
                      <span className="route-target">{rule.target_profile}</span>
                      <span className="route-expiry">until {formatClock(rule.expires_at)}</span>
                      <button
                        type="button"
                        className="btn-ghost"
                        onClick={() => void handleRemoveTempRule(rule.rule_id)}
                      >
                        Remove rule
                      </button>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        </section>
      )}
    </main>
  );
}
