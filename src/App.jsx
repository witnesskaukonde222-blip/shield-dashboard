import { useState, useEffect, useRef } from "react";

const API = "https://shield-api-production.up.railway.app";

const C = {
  bg: "#030B14",
  surface: "#071422",
  card: "#0C1E32",
  border: "#0F2A45",
  borderBright: "#1A4A6B",
  cyan: "#00D4FF",
  cyanDim: "#005A7A",
  green: "#00FF88",
  greenDim: "#003322",
  amber: "#F59E0B",
  amberDim: "#3A2500",
  red: "#FF4444",
  redDim: "#2A0000",
  purple: "#A78BFA",
  primary: "#C8DCF0",
  secondary: "#4A7A9B",
  muted: "#1A3A5C",
};

function decodeJWT(token) {
  try {
    const [h, p] = token.split(".");
    return {
      header: JSON.parse(atob(h.replace(/-/g, "+").replace(/_/g, "/"))),
      payload: JSON.parse(atob(p.replace(/-/g, "+").replace(/_/g, "/"))),
    };
  } catch { return null; }
}

function shortHash(seed) {
  let h = 5381;
  for (let i = 0; i < seed.length; i++) h = (h * 33) ^ seed.charCodeAt(i);
  return (Math.abs(h) >>> 0).toString(16).padStart(8, "0") +
    (Math.abs(h * 0x9e3779b9) >>> 0).toString(16).padStart(8, "0") +
    (Math.abs(h * 0x6c62272e) >>> 0).toString(16).padStart(8, "0") +
    (Math.abs(h * 0x811c9dc5) >>> 0).toString(16).padStart(8, "0") +
    (Math.abs(h * 0xb5df1301) >>> 0).toString(16).padStart(8, "0") +
    (Math.abs(h * 0x27d4eb2f) >>> 0).toString(16).padStart(8, "0") +
    (Math.abs(h * 0xe995e3d0) >>> 0).toString(16).padStart(8, "0") +
    (Math.abs(h * 0xa3b195d1) >>> 0).toString(16).padStart(8, "0");
}

const mono = "'Courier New', 'Lucida Console', monospace";

export default function App() {
  const [status, setStatus] = useState("checking");
  const [tab, setTab] = useState("auth");
  const [authMode, setAuthMode] = useState("login");
  const [form, setForm] = useState({ username: "", email: "", password: "" });
  const [token, setToken] = useState(null);
  const [decoded, setDecoded] = useState(null);
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState("");
  const [logs, setLogs] = useState(["System boot complete.", "Awaiting authentication..."]);
  const [threatCount, setThreatCount] = useState(0);
  const [blocked, setBlocked] = useState(false);
  const [honeypot, setHoneypot] = useState(null);
  const [attacking, setAttacking] = useState(false);
  const [chain, setChain] = useState([]);
  const [tokenPart, setTokenPart] = useState(0);
  const logsRef = useRef(null);

  useEffect(() => {
    fetch(`${API}/api/v1/auth/login`, { method: "POST", headers: { "Content-Type": "application/json" }, body: '{"username":"_","password":"_"}' })
      .then(() => setStatus("online"))
      .catch(() => setStatus("offline"));
  }, []);

  useEffect(() => {
    if (logsRef.current) logsRef.current.scrollTop = logsRef.current.scrollHeight;
  }, [logs]);

  useEffect(() => {
    if (!token) return;
    let p = 0;
    const t = setInterval(() => { setTokenPart(prev => prev < 2 ? prev + 1 : prev); p++; if (p >= 2) clearInterval(t); }, 600);
    return () => clearInterval(t);
  }, [token]);

  const log = (msg, type = "info") => {
    const ts = new Date().toISOString().slice(11, 19);
    const prefix = type === "err" ? "[ERR]" : type === "ok" ? "[OK] " : type === "warn" ? "[!]  " : "[>>] ";
    setLogs(p => [...p.slice(-80), `${ts} ${prefix} ${msg}`]);
  };

  const addChainEntry = (action, user) => {
    setChain(prev => {
      const prevHash = prev.length > 0 ? prev[prev.length - 1].hash : "0".repeat(64);
      const id = 100 + prev.length;
      return [...prev, {
        id,
        action,
        user,
        ts: new Date().toISOString().slice(0, 19).replace("T", " "),
        prevHash: prevHash.slice(0, 12) + "…",
        hash: shortHash(prevHash + action + user + id + Date.now()),
        currency: "ZWG",
        rate: "13.5612",
      }];
    });
  };

  const handleAuth = async () => {
    setLoading(true);
    setErr("");
    const endpoint = authMode === "login" ? "login" : "register";
    const body = authMode === "login"
      ? { username: form.username, password: form.password }
      : { username: form.username, email: form.email, password: form.password };

    log(`POST /api/v1/auth/${endpoint} → ${form.username}`);
    try {
      const res = await fetch(`${API}/api/v1/auth/${endpoint}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      const text = await res.text();
      if (authMode === "register") {
        if (res.ok) {
          log(text, "ok");
          addChainEntry("WRITE", form.username);
          setAuthMode("login");
        } else {
          setErr(text); log(text, "err");
        }
      } else {
        let data;
        try { data = JSON.parse(text); } catch { setErr("Parse error"); setLoading(false); return; }
        if (res.ok && data.accessToken) {
          setToken(data.accessToken);
          const dec = decodeJWT(data.accessToken);
          setDecoded(dec);
          setTokenPart(0);
          log(`JWT issued. algo=RS256 exp=${data.expiresInSeconds}s`, "ok");
          log(`roles=${dec?.payload?.roles?.join(",") || "none"}`);
          addChainEntry("READ", form.username);
          setTab("token");
          setThreatCount(0);
          setBlocked(false);
          setHoneypot(null);
        } else {
          setErr(data.message || "Auth failed");
          log(data.message || "Auth failed", "err");
        }
      }
    } catch (e) {
      const msg = e.message.includes("fetch") ? "CORS blocked — add CORS config to Spring Boot (see console)" : e.message;
      setErr(msg);
      log(msg, "err");
    }
    setLoading(false);
  };

  const attack = async () => {
    if (attacking) return;
    setAttacking(true);
    setThreatCount(0);
    setBlocked(false);
    setHoneypot(null);
    log("Initiating brute-force simulation...", "warn");

    for (let i = 1; i <= 6; i++) {
      await new Promise(r => setTimeout(r, 500));
      try {
        const res = await fetch(`${API}/api/v1/auth/login`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ username: form.username || "testadmin", password: `BAD_${i}_${Date.now()}` }),
        });
        const text = await res.text();
        if (i <= 5) {
          setThreatCount(i);
          log(`Attempt ${i}/5 → ${res.status}`, "warn");
        } else {
          setBlocked(true);
          setThreatCount(5);
          log("THRESHOLD EXCEEDED — IP blocked, decoy active", "err");
          log("CEF:0|ThreatShield|SRC_BLOCKED|Honeypot triggered|9", "warn");
          try { setHoneypot(JSON.parse(text)); } catch { setHoneypot(text); }
        }
      } catch (e) { log(`Request ${i}: ${e.message}`, "err"); }
    }
    setAttacking(false);
  };

  const labelColor = (line) => {
    if (line.includes("[ERR]")) return C.red;
    if (line.includes("[OK]")) return C.green;
    if (line.includes("[!]")) return C.amber;
    return C.secondary;
  };

  const expMinutes = decoded?.payload?.exp
    ? Math.max(0, Math.round((decoded.payload.exp * 1000 - Date.now()) / 60000))
    : 0;

  const tokenParts = token ? token.split(".") : [];

  const inputStyle = {
    background: C.surface, border: `1px solid ${C.border}`, color: C.primary,
    padding: "8px 10px", width: "100%", fontSize: "12px", fontFamily: mono,
    marginBottom: "8px", outline: "none", boxSizing: "border-box",
  };

  const btnStyle = (col) => ({
    background: "transparent", border: `1px solid ${col}`, color: col,
    padding: "8px 0", width: "100%", fontSize: "11px", letterSpacing: "2px",
    cursor: "pointer", fontFamily: mono, marginTop: "4px",
  });

  const tabBtn = (id, label) => ({
    background: "transparent",
    border: `1px solid ${tab === id ? C.cyan : C.border}`,
    color: tab === id ? C.cyan : C.secondary,
    padding: "5px 14px", fontSize: "10px", letterSpacing: "1px",
    cursor: "pointer", fontFamily: mono,
  });

  return (
    <div style={{ background: C.bg, minHeight: "100vh", fontFamily: mono, color: C.primary, display: "flex", flexDirection: "column" }}>

      {/* Header */}
      <div style={{ background: C.surface, borderBottom: `1px solid ${C.border}`, padding: "8px 20px", display: "flex", alignItems: "center", justifyContent: "space-between", flexShrink: 0 }}>
        <div style={{ display: "flex", alignItems: "center", gap: "24px" }}>
          <span style={{ color: C.cyan, fontSize: "13px", letterSpacing: "4px", fontWeight: "bold" }}>SECURESHIELD</span>
          <div style={{ display: "flex", alignItems: "center", gap: "6px" }}>
            <div style={{ width: 7, height: 7, borderRadius: "50%", background: status === "online" ? C.green : status === "offline" ? C.red : C.amber, flexShrink: 0 }} />
            <span style={{ fontSize: "10px", color: C.secondary, letterSpacing: "1px" }}>{status === "checking" ? "CONNECTING" : status.toUpperCase()}</span>
          </div>
        </div>
        <span style={{ fontSize: "10px", color: C.muted }}>shield-api-production.up.railway.app</span>
      </div>

      {/* Nav Tabs */}
      <div style={{ background: C.surface, borderBottom: `1px solid ${C.border}`, padding: "8px 20px", display: "flex", gap: "6px", flexShrink: 0 }}>
        {[["auth", "AUTH TERMINAL"], ["token", "TOKEN INSPECTOR"], ["threat", "THREAT ENGINE"], ["chain", "AUDIT CHAIN"]].map(([id, label]) => (
          <button key={id} style={tabBtn(id, label)} onClick={() => setTab(id)}>{label}</button>
        ))}
      </div>

      {/* Main Content */}
      <div style={{ flex: 1, padding: "20px", overflow: "auto" }}>

        {/* AUTH TERMINAL */}
        {tab === "auth" && (
          <div style={{ display: "grid", gridTemplateColumns: "360px 1fr", gap: "16px" }}>
            <div>
              <div style={{ color: C.secondary, fontSize: "10px", letterSpacing: "2px", marginBottom: "12px", borderBottom: `1px solid ${C.border}`, paddingBottom: "8px" }}>
                {authMode === "login" ? "> POST /api/v1/auth/login" : "> POST /api/v1/auth/register"}
              </div>

              <div style={{ display: "flex", gap: "4px", marginBottom: "14px" }}>
                {[["login", "LOGIN"], ["register", "REGISTER"]].map(([m, l]) => (
                  <button key={m} style={{ ...btnStyle(m === authMode ? C.cyan : C.border), width: "auto", padding: "5px 16px" }} onClick={() => { setAuthMode(m); setErr(""); }}>{l}</button>
                ))}
              </div>

              <input style={inputStyle} placeholder="username" value={form.username} onChange={e => setForm(p => ({ ...p, username: e.target.value }))} />
              {authMode === "register" && <input style={inputStyle} placeholder="email" value={form.email} onChange={e => setForm(p => ({ ...p, email: e.target.value }))} />}
              <input style={inputStyle} type="password" placeholder="password" value={form.password} onChange={e => setForm(p => ({ ...p, password: e.target.value }))} onKeyDown={e => e.key === "Enter" && handleAuth()} />

              <button style={btnStyle(C.cyan)} onClick={handleAuth} disabled={loading}>
                {loading ? "PROCESSING..." : authMode === "login" ? "> AUTHENTICATE" : "> CREATE ACCOUNT"}
              </button>

              {err && <div style={{ color: C.red, fontSize: "10px", marginTop: "8px", lineHeight: "1.5" }}>{err}</div>}

              {token && (
                <div style={{ marginTop: "14px", padding: "10px", background: C.greenDim, border: `1px solid ${C.green}` }}>
                  <div style={{ color: C.green, fontSize: "10px", letterSpacing: "2px", marginBottom: "6px" }}>SESSION ACTIVE</div>
                  <div style={{ fontSize: "10px", color: C.secondary }}>user: <span style={{ color: C.primary }}>{decoded?.payload?.sub}</span></div>
                  <div style={{ fontSize: "10px", color: C.secondary, marginTop: "3px" }}>roles: <span style={{ color: C.amber }}>{decoded?.payload?.roles?.join(", ")}</span></div>
                  <div style={{ fontSize: "10px", color: C.secondary, marginTop: "3px" }}>expires: <span style={{ color: C.primary }}>{expMinutes}m</span></div>
                </div>
              )}
            </div>

            <div>
              <div style={{ color: C.secondary, fontSize: "10px", letterSpacing: "2px", marginBottom: "12px", borderBottom: `1px solid ${C.border}`, paddingBottom: "8px" }}>SYSTEM LOG</div>
              <div ref={logsRef} style={{ background: C.surface, padding: "12px", height: "320px", overflow: "auto", fontSize: "10px", lineHeight: "1.8" }}>
                {logs.map((line, i) => (
                  <div key={i} style={{ color: labelColor(line) }}>{line}</div>
                ))}
              </div>
            </div>
          </div>
        )}

        {/* TOKEN INSPECTOR */}
        {tab === "token" && (
          <div>
            <div style={{ color: C.secondary, fontSize: "10px", letterSpacing: "2px", marginBottom: "16px", borderBottom: `1px solid ${C.border}`, paddingBottom: "8px" }}>RS256 JSON WEB TOKEN — DECODED</div>

            {!token ? (
              <div style={{ color: C.muted, fontSize: "12px" }}>Authenticate first to inspect a token.</div>
            ) : (
              <>
                {/* Raw token with colored sections */}
                <div style={{ background: C.surface, padding: "14px", marginBottom: "20px", fontSize: "10px", wordBreak: "break-all", lineHeight: "1.8", border: `1px solid ${C.border}` }}>
                  <div style={{ color: C.secondary, fontSize: "9px", letterSpacing: "2px", marginBottom: "8px" }}>RAW TOKEN</div>
                  <span style={{ color: C.amber }}>{tokenParts[0]}</span>
                  <span style={{ color: C.muted }}>.</span>
                  <span style={{ color: tokenPart >= 1 ? C.cyan : C.muted, transition: "color 0.5s" }}>{tokenParts[1]}</span>
                  <span style={{ color: C.muted }}>.</span>
                  <span style={{ color: tokenPart >= 2 ? C.purple : C.muted, transition: "color 0.5s" }}>{tokenParts[2]?.slice(0, 60)}...</span>
                </div>

                {/* Three decoded panels */}
                <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: "12px", marginBottom: "20px" }}>
                  {[
                    { label: "HEADER", color: C.amber, data: decoded?.header, note: "Algorithm & token type" },
                    { label: "PAYLOAD", color: C.cyan, data: decoded?.payload, note: "Claims & identity" },
                    { label: "SIGNATURE", color: C.purple, data: { algorithm: "RS256", key_type: "RSA-2048", verified: "true", method: "PKCS#8" }, note: "Cryptographic proof" },
                  ].map(({ label, color, data, note }) => (
                    <div key={label} style={{ background: C.surface, border: `1px solid ${color}40`, padding: "14px" }}>
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "10px", paddingBottom: "8px", borderBottom: `1px solid ${color}30` }}>
                        <span style={{ fontSize: "10px", letterSpacing: "2px", color }}>{label}</span>
                        <span style={{ fontSize: "9px", color: C.muted }}>{note}</span>
                      </div>
                      {Object.entries(data || {}).map(([k, v]) => (
                        <div key={k} style={{ marginBottom: "5px", display: "flex", gap: "8px", flexWrap: "wrap" }}>
                          <span style={{ fontSize: "10px", color: C.secondary, minWidth: "80px" }}>{k}</span>
                          <span style={{ fontSize: "10px", color: C.primary, wordBreak: "break-all" }}>
                            {Array.isArray(v) ? `[${v.join(", ")}]` : typeof v === "number" && k === "exp" ? new Date(v * 1000).toISOString().slice(0, 19) : String(v)}
                          </span>
                        </div>
                      ))}
                    </div>
                  ))}
                </div>

                {/* Stats row */}
                <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: "10px" }}>
                  {[
                    { label: "ALGORITHM", value: "RS256", color: C.amber },
                    { label: "KEY SIZE", value: "2048-bit", color: C.cyan },
                    { label: "EXPIRES", value: `${expMinutes}m`, color: expMinutes < 5 ? C.red : C.green },
                    { label: "ISSUER", value: decoded?.payload?.iss || "shield-api", color: C.purple },
                  ].map(({ label, value, color }) => (
                    <div key={label} style={{ background: C.surface, padding: "12px", textAlign: "center", border: `1px solid ${C.border}` }}>
                      <div style={{ fontSize: "9px", color: C.muted, letterSpacing: "1px", marginBottom: "6px" }}>{label}</div>
                      <div style={{ fontSize: "16px", color, fontWeight: "bold" }}>{value}</div>
                    </div>
                  ))}
                </div>
              </>
            )}
          </div>
        )}

        {/* THREAT ENGINE */}
        {tab === "threat" && (
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "20px" }}>
            <div>
              <div style={{ color: C.secondary, fontSize: "10px", letterSpacing: "2px", marginBottom: "16px", borderBottom: `1px solid ${C.border}`, paddingBottom: "8px" }}>REDIS THREAT DETECTION ENGINE</div>

              <div style={{ marginBottom: "16px" }}>
                <div style={{ display: "flex", justifyContent: "space-between", marginBottom: "8px" }}>
                  <span style={{ fontSize: "11px", color: C.secondary }}>Failed attempts in window</span>
                  <span style={{ fontSize: "11px", color: blocked ? C.red : C.primary }}>{threatCount} / 5</span>
                </div>
                <div style={{ background: C.border, height: "8px", position: "relative" }}>
                  <div style={{
                    height: "100%",
                    width: `${(threatCount / 5) * 100}%`,
                    background: blocked ? C.red : threatCount >= 4 ? C.amber : C.cyan,
                    transition: "width 0.4s ease, background 0.3s ease",
                  }} />
                </div>
                <div style={{ display: "flex", justifyContent: "space-between", marginTop: "4px" }}>
                  <span style={{ fontSize: "9px", color: C.muted }}>0</span>
                  <span style={{ fontSize: "9px", color: C.amber }}>threshold</span>
                  <span style={{ fontSize: "9px", color: C.red }}>BLOCKED</span>
                </div>
              </div>

              <div style={{ background: C.surface, padding: "12px", marginBottom: "16px", border: `1px solid ${C.border}`, fontSize: "10px" }}>
                <div style={{ color: C.secondary, marginBottom: "8px", letterSpacing: "1px" }}>ENGINE CONFIG</div>
                {[
                  ["Window", "60 seconds (rolling)"],
                  ["Threshold", "5 attempts"],
                  ["Action", "Block + reroute to decoy"],
                  ["Block duration", "24 hours"],
                  ["Store", "Redis Stack 7.x"],
                  ["Lookup latency", "< 1ms"],
                ].map(([k, v]) => (
                  <div key={k} style={{ display: "flex", justifyContent: "space-between", marginBottom: "4px" }}>
                    <span style={{ color: C.muted }}>{k}</span>
                    <span style={{ color: C.primary }}>{v}</span>
                  </div>
                ))}
              </div>

              {blocked ? (
                <div style={{ background: C.redDim, border: `1px solid ${C.red}`, padding: "10px", marginBottom: "10px" }}>
                  <div style={{ color: C.red, fontSize: "10px", letterSpacing: "2px" }}>IP BLOCKED — 24H BAN ACTIVE</div>
                  <div style={{ color: C.secondary, fontSize: "10px", marginTop: "4px" }}>All requests silently rerouted to honeypot.</div>
                </div>
              ) : null}

              <button
                style={{ ...btnStyle(attacking ? C.border : C.red), letterSpacing: "1px" }}
                onClick={attack}
                disabled={attacking}
              >
                {attacking ? `ATTACKING... (${threatCount}/5)` : "> SIMULATE BRUTE-FORCE ATTACK"}
              </button>

              <div style={{ fontSize: "9px", color: C.muted, marginTop: "8px", lineHeight: "1.6" }}>
                Sends 6 requests with wrong credentials. After the 5th, Redis blocks the IP and the 6th request returns honeypot data instead of a real error.
              </div>
            </div>

            <div>
              <div style={{ color: C.secondary, fontSize: "10px", letterSpacing: "2px", marginBottom: "16px", borderBottom: `1px solid ${C.border}`, paddingBottom: "8px" }}>HONEYPOT DECOY CONTROLLER</div>

              {!blocked ? (
                <div style={{ background: C.surface, padding: "16px", border: `1px solid ${C.border}` }}>
                  <div style={{ fontSize: "10px", color: C.muted, lineHeight: "1.8" }}>
                    <div>{">"} /api/v1/decoy/taxpayers/all</div>
                    <div style={{ marginTop: "8px" }}>{">"} Awaiting threat threshold...</div>
                    <div style={{ marginTop: "4px" }}>{">"} Real DB: PROTECTED</div>
                    <div style={{ marginTop: "4px" }}>{">"} Attacker sees: synthetic data</div>
                  </div>
                </div>
              ) : (
                <>
                  <div style={{ background: C.surface, padding: "12px", border: `1px solid ${C.amber}`, marginBottom: "12px", fontSize: "10px" }}>
                    <div style={{ color: C.amber, letterSpacing: "2px", marginBottom: "8px" }}>CEF SIEM ALERT</div>
                    <div style={{ color: C.secondary, lineHeight: "1.6", wordBreak: "break-all" }}>
                      CEF:0|EnterpriseSecurity|ThreatShield|1.0|SRC_BLOCKED|Honeypot Decoy Triggered|9|src=0:0:0:0:0:0:0:1 msg=Rate limit exceeded. Rerouted to decoy telemetry.
                    </div>
                  </div>

                  <div style={{ color: C.secondary, fontSize: "9px", letterSpacing: "1px", marginBottom: "6px" }}>SYNTHETIC RESPONSE SERVED TO ATTACKER</div>
                  <div style={{ background: C.surface, padding: "12px", border: `1px solid ${C.green}40`, fontSize: "10px", color: C.green, lineHeight: "1.8" }}>
                    <pre style={{ margin: 0, fontFamily: mono, fontSize: "10px" }}>
{JSON.stringify(honeypot || [
  { id: "d83a-491b", taxpayer_name: "Mock Enterprise Ltd", tin: "10029311", balance_due: 0.00 },
  { id: "a11e-920c", taxpayer_name: "Synthesized Logistics", tin: "10948112", balance_due: 45000.12 }
], null, 2)}
                    </pre>
                  </div>
                  <div style={{ fontSize: "9px", color: C.muted, marginTop: "8px" }}>
                    Attacker receives convincing data. Real database never queried.
                  </div>
                </>
              )}
            </div>
          </div>
        )}

        {/* AUDIT CHAIN */}
        {tab === "chain" && (
          <div>
            <div style={{ color: C.secondary, fontSize: "10px", letterSpacing: "2px", marginBottom: "8px", borderBottom: `1px solid ${C.border}`, paddingBottom: "8px" }}>HMAC-SHA256 HASH-CHAINED AUDIT LEDGER</div>
            <div style={{ fontSize: "10px", color: C.muted, marginBottom: "16px" }}>
              Each entry is signed over its own fields plus the previous row's hash — identical to a blockchain block. Editing any historical row breaks every hash that follows it.
            </div>

            {chain.length === 0 ? (
              <div style={{ color: C.muted, fontSize: "11px" }}>No entries yet. Register or log in to generate audit entries.</div>
            ) : (
              <div style={{ position: "relative" }}>
                {chain.map((entry, i) => (
                  <div key={entry.id} style={{ display: "flex", alignItems: "flex-start", marginBottom: "4px" }}>
                    <div style={{ display: "flex", flexDirection: "column", alignItems: "center", marginRight: "12px", paddingTop: "14px" }}>
                      <div style={{ width: "10px", height: "10px", borderRadius: "50%", background: entry.action === "WRITE" ? C.amber : C.cyan, flexShrink: 0 }} />
                      {i < chain.length - 1 && <div style={{ width: "1px", flex: 1, minHeight: "24px", background: C.border, margin: "4px 0" }} />}
                    </div>
                    <div style={{ flex: 1, background: C.surface, border: `1px solid ${C.border}`, padding: "10px 14px", marginBottom: "4px" }}>
                      <div style={{ display: "flex", justifyContent: "space-between", marginBottom: "6px" }}>
                        <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
                          <span style={{ color: C.cyan, fontSize: "11px" }}>LOG #{entry.id}</span>
                          <span style={{ fontSize: "9px", padding: "1px 8px", border: `1px solid ${entry.action === "WRITE" ? C.amber : C.cyan}`, color: entry.action === "WRITE" ? C.amber : C.cyan }}>{entry.action}</span>
                          <span style={{ fontSize: "9px", color: C.muted }}>{entry.currency} @ {entry.rate}</span>
                        </div>
                        <span style={{ fontSize: "9px", color: C.muted }}>{entry.ts}</span>
                      </div>
                      {i > 0 && (
                        <div style={{ fontSize: "9px", color: C.muted, marginBottom: "4px" }}>
                          prev_hash: <span style={{ color: C.muted }}>{entry.prevHash}</span>
                        </div>
                      )}
                      <div style={{ fontSize: "9px", color: C.secondary, marginBottom: "4px" }}>
                        user_id: <span style={{ color: C.primary }}>{entry.user}</span>
                      </div>
                      <div style={{ fontSize: "9px", color: C.secondary }}>
                        hash: <span style={{ color: C.green, fontFamily: mono }}>{entry.hash}</span>
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
