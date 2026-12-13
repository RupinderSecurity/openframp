import { useMemo, useState } from "react";
import { Loader } from "./components/Loader";
import { ControlsView } from "./components/ControlsView";
import { ControlDetail } from "./components/ControlDetail";
import { DocumentsView, KsiView, PoamView } from "./components/OtherViews";
import { Summary } from "./components/Summary";
import { loadDocument, MODEL_LABEL, type LoadedDoc } from "./oscal/model";
import { buildTrace } from "./oscal/trace";
import { fetchSample, SAMPLE_SETS } from "./samples";

type Tab = "controls" | "ksi" | "poam" | "documents";

export default function App() {
  const [docs, setDocs] = useState<LoadedDoc[]>([]);
  const [errors, setErrors] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [tab, setTab] = useState<Tab>("controls");
  const [openId, setOpenId] = useState<string | null>(null);

  const trace = useMemo(() => buildTrace(docs), [docs]);
  const open = openId ? trace.controls.find((c) => c.id === openId) : undefined;

  async function ingest(items: { name: string; read: () => Promise<string> }[], replace = false) {
    setBusy(true);
    const loaded: LoadedDoc[] = [];
    const errs: string[] = [];
    for (const item of items) {
      try {
        loaded.push(loadDocument(item.name, await item.read()));
      } catch (e) {
        errs.push((e as Error).message);
      }
    }
    setDocs((prev) => {
      const keep = replace ? [] : prev.filter((p) => !loaded.some((l) => l.fileName === p.fileName));
      return [...keep, ...loaded];
    });
    setErrors(errs);
    setBusy(false);
    setOpenId(null);
  }

  const onFiles = (files: File[]) => ingest(files.map((f) => ({ name: f.name, read: () => f.text() })));
  const onSample = (setId: string) => {
    const set = SAMPLE_SETS.find((s) => s.id === setId);
    if (set) ingest(set.files.map((f) => ({ name: f, read: () => fetchSample(f) })), true);
  };

  const invalid = docs.filter((d) => !d.schema.valid).length;
  const tabs: { id: Tab; label: string; show: boolean }[] = [
    { id: "controls", label: "Controls", show: true },
    { id: "ksi", label: "FedRAMP 20x KSIs", show: trace.has.ar },
    { id: "poam", label: "POA&M", show: trace.has.poam },
    { id: "documents", label: invalid ? `Files and validation (${invalid} with errors)` : "Files and validation", show: true },
  ];

  return (
    <div className="app">
      <header className="top">
        <div>
          <h1>OpenFRAMP OSCAL Viewer</h1>
          <div className="muted small">Requirement, SSP claim, assessment evidence and POA&amp;M for each control, side by side</div>
        </div>
        <div className="privacy" title="The page's security policy blocks requests to any other site.">
          Runs in your browser. Nothing is uploaded.
        </div>
      </header>

      {docs.length === 0 ? (
        <main className="empty">
          <Loader onFiles={onFiles} onSample={onSample} />
        </main>
      ) : (
        <main>
          <div className="loaded">
            {docs.map((d) => (
              <span key={d.id} className={`doc-chip${d.schema.valid ? "" : " invalid"}`} title={d.title}>
                {MODEL_LABEL[d.kind]}: {d.fileName}
              </span>
            ))}
            <Loader compact onFiles={onFiles} onSample={onSample} />
            <button type="button" className="link" onClick={() => setDocs([])}>
              Clear all
            </button>
          </div>
          <Summary trace={trace} />
          <nav className="tabs">
            {tabs
              .filter((t) => t.show)
              .map((t) => (
                <button key={t.id} type="button" className={tab === t.id ? "on" : ""} onClick={() => setTab(t.id)}>
                  {t.label}
                </button>
              ))}
          </nav>
          <div className={`body${open ? " with-detail" : ""}`}>
            <div className="main-pane">
              {tab === "controls" && <ControlsView trace={trace} onOpen={setOpenId} />}
              {tab === "ksi" && <KsiView trace={trace} onOpen={setOpenId} />}
              {tab === "poam" && <PoamView trace={trace} onOpen={setOpenId} />}
              {tab === "documents" && <DocumentsView docs={docs} trace={trace} onRemove={(id) => setDocs((p) => p.filter((d) => d.id !== id))} />}
            </div>
            {open && <ControlDetail c={open} docs={docs} onClose={() => setOpenId(null)} />}
          </div>
        </main>
      )}

      {busy && <div className="status">Reading files...</div>}
      {errors.length > 0 && (
        <div className="errors" role="alert">
          {errors.map((e, i) => (
            <div key={i}>{e}</div>
          ))}
          <button type="button" className="link" onClick={() => setErrors([])}>
            Dismiss
          </button>
        </div>
      )}
    </div>
  );
}
