import React, { useEffect, useState } from "react";
import { api } from "./api";

const time = (t) => new Date(t * 1000).toLocaleTimeString();
const date = (t) => new Date(t * 1000).toLocaleString();

function useLoad(path, every) {
  const [data, setData] = useState(null);
  const load = () => api(path).then(setData).catch(() => {});
  useEffect(() => { load(); if (!every) return; const t = setInterval(load, every); return () => clearInterval(t); }, [path]);
  return [data, load];
}

const Card = ({ title, children, className = "" }) => (
  <section className={"card " + className}>{title && <h2>{title}</h2>}{children}</section>
);

const Table = ({ head, rows, empty }) => rows.length === 0 ? <p className="muted">{empty}</p> : (
  <div className="scroll"><table>
    <thead><tr>{head.map((h) => <th key={h}>{h}</th>)}</tr></thead>
    <tbody>{rows.map((r, i) => <tr key={i}>{r.map((c, j) => <td key={j}>{c}</td>)}</tr>)}</tbody>
  </table></div>
);

export function Dashboard({ status, act, go }) {
  const [path, setPath] = useState("");
  const [logins] = useLoad("logins");
  const t = status.incident;
  return (
    <>
      {t && <div className="alert"><b>Suspicious activity detected.</b> {Object.values(t.reasons)[0]}
        <button onClick={() => go("Investigation")}>Investigate</button></div>}
      <div className="grid four">
        <Card><div className="ring" style={{ "--v": status.health }}><b>{status.health}</b></div><p className="center">Security health</p></Card>
        <Card><b className="big">{status.files}</b><p>Files backed up</p></Card>
        <Card><b className="big">{status.learned}</b><p>Activity samples learned</p></Card>
        <Card><b className="big">{logins?.available ? logins.count : "–"}</b>
          <p>Failed sign-ins, 24 h{logins && !logins.available && " (needs Windows, run as administrator)"}</p></Card>
      </div>
      <div className="grid two">
        <Card title="Protect a folder">
          <p className="muted">{status.folder ?? "No folder protected yet."}</p>
          <form onSubmit={(e) => { e.preventDefault(); act("protect", { path }, `Back up and watch ${path}? A small decoy file will be added.`); }}>
            <input value={path} onChange={(e) => setPath(e.target.value)} placeholder="C:\Users\you\Documents\Project" required />
            <button className="primary">Protect</button>
          </form>
          <div className="row">
            <button onClick={() => act("demo")}>Use practice folder</button>
            <button onClick={() => act("simulate")}>Run safe attack simulation</button>
          </div>
        </Card>
        <Card title="Self-check">
          <ul className="checks">{status.checks.map((c) => <li key={c.name} className={c.ok ? "ok" : "no"}>{c.name}</li>)}</ul>
        </Card>
      </div>
    </>
  );
}

export function Monitor({ status, act }) {
  const [procs, reload] = useLoad("processes", 5000);
  const [net] = useLoad("network", 5000);
  return (
    <>
      <Card title="File activity">
        <Table head={["Time", "Action", "File"]} empty="No file activity yet." rows={status.events.map((e) => [time(e.ts), e.kind, e.text])} />
      </Card>
      <Card title="Network connections">
        <Table head={["Program", "Remote address", "Port", "Where"]} empty="No open connections visible."
          rows={(net ?? []).map((c) => [c.process, c.ip, c.port, c.public ? "Internet" : "Local"])} />
      </Card>
      <Card title="Running processes">
        <Table head={["Program", "PID", "Memory (MB)", "Note", ""]} empty="Loading…"
          rows={(procs ?? []).map((p) => [p.name, p.pid, p.memory, p.flag ? <em>Runs from a temp or Downloads folder</em> : "",
            <button onClick={async () => { await act("processes/stop", { pid: p.pid, created: p.created }, `Stop ${p.name}? Unsaved work in it will be lost.`); reload(); }}>Stop</button>])} />
      </Card>
    </>
  );
}

export function Incident({ status, act }) {
  const i = status.incident;
  const [picked, setPicked] = useState([]);
  if (!i) return <Card><p className="muted">No open incident. Run the safe simulation from the Dashboard to see one.</p></Card>;
  const download = async () => {
    const url = URL.createObjectURL(new Blob([await api("report")], { type: "text/html" }));
    Object.assign(document.createElement("a"), { href: url, download: `incident_${i.id}.html` }).click();
    URL.revokeObjectURL(url);
  };
  return (
    <>
      <div className="grid two">
        <Card title="Why it was flagged">
          <ul>{Object.entries(i.reasons).map(([k, r]) => <li key={k}>{r}</li>)}</ul>
          <p className="muted">Risk {i.score}/100. This is a prediction, not proof of an attack.</p>
        </Card>
        <Card title="Respond and recover">
          <p>{i.affected.length} affected files, {i.new.length} new files.</p>
          <div className="row">
            <button onClick={() => act("quarantine", {}, `Move ${i.new.length} new files to encrypted quarantine?`)}>1. Quarantine new files</button>
            <button className="primary" onClick={() => act("recover", { paths: picked.length ? picked : null },
              `Restore ${picked.length || "all affected"} file(s) from backup?`)}>2. Recover {picked.length ? "selected" : "all"}</button>
            <button onClick={() => act("resolve", {}, "Close this incident? The current files become the new baseline.")}>3. Mark resolved</button>
            <button onClick={download}>Download report</button>
          </div>
        </Card>
      </div>
      <Card title="Affected files">
        <div className="files">{i.affected.map((f) => (
          <label key={f}><input type="checkbox" checked={picked.includes(f)}
            onChange={() => setPicked(picked.includes(f) ? picked.filter((x) => x !== f) : [...picked, f])} /> {f}</label>
        ))}</div>
      </Card>
      <Card title="Timeline">
        <p className="muted">Processes and connections marked "context" happened around the same time. They are not proven causes.</p>
        <ol className="timeline">{i.timeline.map((e, n) => <li key={n}><time>{time(e.ts)}</time><b>{e.kind}</b> {e.text}</li>)}</ol>
      </Card>
    </>
  );
}

export function Quarantine({ act }) {
  const [items, reload] = useLoad("quarantine", 3000);
  return (
    <Card title="Encrypted quarantine">
      <Table head={["File", "Reason", "When", ""]} empty="Nothing is quarantined." rows={(items ?? []).map((q) =>
        [q.path, q.why, date(q.ts), <button onClick={async () => { await act(`quarantine/${q.id}/release`, {}, `Put ${q.path} back?`); reload(); }}>Release</button>])} />
    </Card>
  );
}

export function Trust({ act }) {
  const [procs] = useLoad("processes");
  const [result, setResult] = useState(null);
  return (
    <>
      {result && <Card title={`${result.name}: trust ${result.score}/100`}>
        <ul>{result.reasons.map((r) => <li key={r}>{r}</li>)}</ul><p className="muted">An indicator, not a guarantee of safety.</p></Card>}
      <Card title="Check a running program">
        <Table head={["Program", "Location", ""]} empty="Loading…" rows={(procs ?? []).filter((p) => p.exe).map((p) =>
          [p.name, p.exe, <button onClick={async () => { const r = await act("trust", { pid: p.pid, created: p.created }); if (r) setResult({ ...r, name: p.name }); }}>Check</button>])} />
      </Card>
    </>
  );
}

export function Privacy() {
  const [data] = useLoad("privacy", 5000);
  return (
    <Card title="Camera, microphone and location">
      {data && !data.available ? <p className="muted">This view uses Windows privacy records and works on Windows only.</p> :
        <Table head={["Access", "Application", "Last used", "Now"]} empty="No recorded access."
          rows={(data?.items ?? []).map((x) => [x.capability, x.app, date(x.last), x.active ? <em>In use</em> : ""])} />}
    </Card>
  );
}

export function Links({ act }) {
  const [url, setUrl] = useState("");
  const [r, setR] = useState(null);
  return (
    <Card title="Check a suspicious link">
      <form onSubmit={async (e) => { e.preventDefault(); setR(await act("url", { url })); }}>
        <input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="Paste a web address" required /><button className="primary">Check</button>
      </form>
      {r && <><h3>{r.host}: warning score {r.risk}/100</h3>
        <ul>{r.signs.length ? r.signs.map((s) => <li key={s}>{s}</li>) : <li>No common warning signs found. That does not prove it is safe.</li>}</ul></>}
      <p className="muted">The link is checked on this computer and never opened.</p>
    </Card>
  );
}

const QUIZ = [
  ["An email says your account closes in 1 hour unless you sign in. What do you do?", ["Click and sign in quickly", "Open the official site yourself and check", "Reply with your password"], 1],
  ["Many of your files suddenly get a strange extension. What is the best first step?", ["Disconnect from the network and investigate", "Restart again and again", "Pay whoever asks"], 0],
  ["Which password is strongest?", ["Summer2026!", "A long random passphrase used only once", "Your phone number"], 1],
  ["What does two-factor authentication add?", ["A faster login", "A second proof besides the password", "A longer username"], 1],
  ["A free tool from an unknown site asks you to turn off your antivirus. You should…", ["Turn it off", "Not install it", "Install it on a friend's PC"], 1],
];

export function Learn() {
  const [answers, setAnswers] = useState({});
  const score = QUIZ.filter((q, i) => answers[i] === q[2]).length;
  return (
    <>
      {QUIZ.map(([q, options, right], i) => (
        <Card key={q} title={q}>
          <div className="row">{options.map((o, n) => (
            <button key={o} disabled={i in answers} onClick={() => setAnswers({ ...answers, [i]: n })}
              className={i in answers ? (n === right ? "correct" : answers[i] === n ? "wrong" : "") : ""}>{o}</button>
          ))}</div>
        </Card>
      ))}
      <Card><b>Score: {score}/{QUIZ.length}</b> <button onClick={() => setAnswers({})}>Try again</button></Card>
    </>
  );
}

export function Reports() {
  const [data] = useLoad("history", 4000);
  return (
    <>
      <Card title="Resolved incidents">
        <Table head={["Started", "Score", "Files affected", "Folder"]} empty="None yet."
          rows={(data?.incidents ?? []).map((i) => [date(i.started), i.score, i.affected.length, i.folder])} />
      </Card>
      <Card title="Activity log">
        <Table head={["When", "Action", "Detail"]} empty="Empty." rows={(data?.audit ?? []).map((a) => [date(a.ts), a.action, a.detail])} />
      </Card>
    </>
  );
}
