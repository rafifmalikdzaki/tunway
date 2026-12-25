import { useCallback, useEffect, useMemo, useState } from "react";
import {
  connectTunnel,
  disconnectTunnel,
  fetchDashboardState,
  fetchProfileLogs,
  restartTunnel,
} from "./api";
import {
  type DashboardState,
  type LogEntry,
  type ProfileSnapshot,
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
            <>Daemon is not running. Start it with <code>vpnproxy daemon</code>.</>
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
                ? "No profiles are configured yet. Create a starter config with vpnproxy init."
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
                <code>vpnproxy run {selectedProfile.id} -- curl https://internal.corp</code>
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
    </main>
  );
}
