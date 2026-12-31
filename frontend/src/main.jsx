import React, { useCallback, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { api } from "./api";
import { Dashboard, Monitor, Incident, Quarantine, Trust, Privacy, Links, Learn, Reports } from "./pages";
import "./styles.css";

const PAGES = { Dashboard, "Live monitor": Monitor, "Investigation": Incident, "Quarantine": Quarantine,
  "App trust": Trust, "Privacy watch": Privacy, "Link checker": Links, "Learning centre": Learn, Reports };

function App() {
  const [page, setPage] = useState("Dashboard");
  const [status, setStatus] = useState(null);
  const [note, setNote] = useState("");

  const refresh = useCallback(() => api("status").then(setStatus).catch((e) => setNote(e.message)), []);
  useEffect(() => { refresh(); const t = setInterval(refresh, 1500); return () => clearInterval(t); }, [refresh]);

  const act = async (path, body, confirmText) => {
    if (confirmText && !window.confirm(confirmText)) return null;
    try { const r = await api(path, body ?? {}); setNote(""); refresh(); return r; }
    catch (e) { setNote(e.message); return null; }
  };

  const Page = PAGES[page];
  const threat = status?.incident;
  return (
    <div className="shell">
      <nav>
        <div className="brand"><span>🛡</span> AI CyberShield</div>
        {Object.keys(PAGES).map((p) => (
          <button key={p} className={p === page ? "on" : ""} onClick={() => setPage(p)}>
            {p}{p === "Investigation" && threat && <i />}
          </button>
        ))}
      </nav>
      <main>
        <header>
          <h1>{page}</h1>
          <span className={"pill " + (threat ? "bad" : status?.folder ? "good" : "")}>
            {threat ? `Threat suspected · ${threat.score}/100` : status?.folder ? "Protected" : "Not protecting"}
          </span>
        </header>
        {note && <div className="note" role="alert">{note}</div>}
        {status && <Page status={status} act={act} go={setPage} />}
      </main>
    </div>
  );
}

createRoot(document.getElementById("root")).render(<App />);
