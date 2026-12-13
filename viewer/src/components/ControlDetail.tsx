import { fillParams, type CatalogPart } from "../oscal/catalog";
import { displayControlId } from "../oscal/ids";
import type { LoadedDoc } from "../oscal/model";
import { FLAG_TEXT, type ControlTrace } from "../oscal/trace";

function Part({ p, params, sspParams }: { p: CatalogPart; params: Record<string, string>; sspParams: Record<string, string> }) {
  return (
    <li>
      {p.label && <strong>{p.label} </strong>}
      {p.prose && <span className="prose">{fillParams(p.prose, params, sspParams)}</span>}
      {p.parts.length > 0 && (
        <ul>
          {p.parts.map((c, i) => (
            <Part key={c.id ?? i} p={c} params={params} sspParams={sspParams} />
          ))}
        </ul>
      )}
    </li>
  );
}

export function ControlDetail({ c, docs, onClose }: { c: ControlTrace; docs: LoadedDoc[]; onClose: () => void }) {
  const docName = (id: string) => docs.find((d) => d.id === id)?.fileName ?? id;
  const sspParams = Object.assign({}, ...c.claims.map((cl) => cl.setParams)) as Record<string, string>;
  const failing = c.findings.filter((f) => f.state === "not-satisfied");
  const passing = c.findings.filter((f) => f.state !== "not-satisfied");
  return (
    <aside className="detail" aria-label={`Control ${displayControlId(c.id)}`}>
      <header>
        <div>
          <div className="mono big">{displayControlId(c.id)}</div>
          <h2>{c.title || "Untitled control"}</h2>
          {c.catalog && <div className="muted">{c.catalog.family}</div>}
        </div>
        <button type="button" onClick={onClose} aria-label="Close">
          Close
        </button>
      </header>

      {c.flags.length > 0 && (
        <div className="callout">
          {c.flags.map((f) => (
            <div key={f}>{FLAG_TEXT[f]}</div>
          ))}
        </div>
      )}

      <h3>1. Requirement</h3>
      {c.catalog ? (
        <ul className="statement">
          {c.catalog.statement.map((p, i) => (
            <Part key={p.id ?? i} p={p} params={c.catalog!.params} sspParams={sspParams} />
          ))}
        </ul>
      ) : (
        <p className="muted">No catalog loaded for this control.</p>
      )}

      <h3>2. What the SSP claims</h3>
      {c.claims.length === 0 && <p className="muted">No SSP statement for this control in the loaded files.</p>}
      {c.claims.map((cl, i) => (
        <div key={i} className="card">
          <div className="meta">
            <span className={`pill ${cl.status === "implemented" ? "good" : ""}`}>{cl.status ?? "no status given"}</span>
            {cl.roles.length > 0 && <span className="muted">Responsible: {cl.roles.join(", ")}</span>}
            <span className="muted">from {docName(cl.docId)}</span>
          </div>
          {cl.statements.map((s, j) => (
            <div key={j} className="stmt">
              <div className="mono small">{s.statementId}</div>
              {s.text && <p className="prose">{s.text}</p>}
              {s.byComponents.map((bc, k) =>
                bc.text && bc.text !== s.text ? (
                  <p key={k} className="prose">
                    <strong>{bc.component}: </strong>
                    {bc.text}
                  </p>
                ) : null,
              )}
            </div>
          ))}
        </div>
      ))}

      <h3>3. What the assessment found</h3>
      {c.findings.length === 0 && <p className="muted">No assessment findings for this control in the loaded files.</p>}
      {[...failing, ...passing].map((f, i) => (
        <div key={f.uuid ?? i} className={`card finding ${f.state}`}>
          <div className="meta">
            <span className={`pill ${f.state === "satisfied" ? "good" : f.state === "not-satisfied" ? "bad" : ""}`}>{f.state}</span>
            {f.severity && <span className="pill">{f.severity}</span>}
            {f.provider && <span className="pill">{f.provider}</span>}
            {f.ksis.map((k) => (
              <span key={k} className="pill ksi">
                {k}
              </span>
            ))}
          </div>
          <div className="ftitle">{f.title}</div>
          {f.description && f.description !== f.title && <p className="prose small">{f.description}</p>}
          <div className="muted small">
            {f.checkId ? `Check ${f.checkId} in ` : ""}
            {docName(f.docId)}
          </div>
        </div>
      ))}

      <h3>4. POA&amp;M</h3>
      {c.poam.length === 0 && <p className="muted">No POA&amp;M items tied to this control in the loaded files.</p>}
      {c.poam.map((p, i) => (
        <div key={p.uuid ?? i} className="card">
          <div className="ftitle">{p.title}</div>
          {p.description && <p className="prose small">{p.description}</p>}
          <div className="muted small">
            Tied by {p.via}, from {docName(p.docId)}
          </div>
        </div>
      ))}
    </aside>
  );
}
