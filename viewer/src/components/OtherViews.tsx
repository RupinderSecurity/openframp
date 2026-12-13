import { displayControlId } from "../oscal/ids";
import { MODEL_LABEL, type LoadedDoc } from "../oscal/model";
import { ksiRollup, type TraceIndex } from "../oscal/trace";

export function KsiView({ trace, onOpen }: { trace: TraceIndex; onOpen: (id: string) => void }) {
  const rows = ksiRollup(trace);
  if (!rows.length) {
    return <p className="muted">No FedRAMP 20x KSI references in the loaded assessment results. OpenFRAMP output carries them as fedramp-20x-ksi properties.</p>;
  }
  return (
    <section>
      <p className="muted">
        {rows.length} Key Security Indicators are referenced by the loaded results. A KSI counts as failing here if any finding mapped to it is not satisfied.
      </p>
      <table className="grid">
        <thead>
          <tr>
            <th>KSI</th>
            <th>Status</th>
            <th>Findings</th>
            <th>Checks</th>
            <th>Controls</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.ksi}>
              <td className="mono">{r.ksi}</td>
              <td>{r.fail > 0 ? <span className="pill bad">failing</span> : <span className="pill good">passing</span>}</td>
              <td>
                {r.fail} failing, {r.pass} passing
              </td>
              <td>{r.checks}</td>
              <td>
                {r.controls.map((id) => (
                  <button key={id} type="button" className="link mono" onClick={() => onOpen(id)}>
                    {displayControlId(id)}
                  </button>
                ))}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}

export function PoamView({ trace, onOpen }: { trace: TraceIndex; onOpen: (id: string) => void }) {
  const linked = trace.controls.flatMap((c) => c.poam.map((p) => ({ ...p, control: c.id })));
  return (
    <section>
      <h3>Tied to a control ({linked.length})</h3>
      {linked.length === 0 && <p className="muted">None.</p>}
      {linked.map((p, i) => (
        <div key={i} className="card">
          <div className="meta">
            <button type="button" className="link mono" onClick={() => onOpen(p.control)}>
              {displayControlId(p.control)}
            </button>
            <span className="muted small">tied by {p.via}</span>
          </div>
          <div className="ftitle">{p.title}</div>
          {p.description && <p className="prose small">{p.description}</p>}
        </div>
      ))}
      <h3>Not tied to any control ({trace.unlinkedPoam.length})</h3>
      <p className="muted small">
        These items cite no finding, risk or observation that the loaded assessment results tie to a control. Loading the matching assessment results usually links them.
      </p>
      {trace.unlinkedPoam.map((p, i) => (
        <div key={i} className="card">
          <div className="ftitle">{p.title}</div>
          {p.description && <p className="prose small">{p.description}</p>}
        </div>
      ))}
    </section>
  );
}

export function DocumentsView({ docs, trace, onRemove }: { docs: LoadedDoc[]; trace: TraceIndex; onRemove: (id: string) => void }) {
  return (
    <section>
      <p className="muted">
        Each file is checked against the NIST OSCAL JSON schema ({docs[0]?.schema.schemaId.split("/").slice(-2, -1)[0] ?? "1.1.x"}), compiled into this page. The checks below the
        schema list cross-file problems the schema cannot see.
      </p>
      {docs.map((d) => {
        const integrity = trace.integrity.filter((i) => i.docId === d.id);
        return (
          <div key={d.id} className="card doc">
            <div className="meta">
              <span className="pill">{MODEL_LABEL[d.kind]}</span>
              <span className={`pill ${d.schema.valid ? "good" : "bad"}`}>{d.schema.valid ? "schema valid" : `${d.schema.errorCount} schema errors`}</span>
              <span className="muted small">OSCAL {d.oscalVersion}</span>
              <button type="button" className="link right" onClick={() => onRemove(d.id)}>
                Remove
              </button>
            </div>
            <div className="ftitle">{d.title}</div>
            <div className="muted small mono">{d.fileName}</div>
            {!d.schema.valid && (
              <table className="grid compact">
                <thead>
                  <tr>
                    <th>Count</th>
                    <th>Problem</th>
                    <th>Where (first example)</th>
                  </tr>
                </thead>
                <tbody>
                  {d.schema.groups.slice(0, 25).map((g, i) => (
                    <tr key={i}>
                      <td>{g.count}</td>
                      <td>{g.message}</td>
                      <td className="mono small">{g.firstPath}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
            {d.schema.groups.length > 25 && <p className="muted small">{d.schema.groups.length - 25} more kinds of error not shown.</p>}
            {integrity.length > 0 && (
              <ul className="integrity">
                {integrity.map((i, k) => (
                  <li key={k}>{i.message}</li>
                ))}
              </ul>
            )}
          </div>
        );
      })}
    </section>
  );
}
