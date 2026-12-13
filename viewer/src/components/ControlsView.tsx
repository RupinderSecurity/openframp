import { useMemo, useState } from "react";
import { displayControlId } from "../oscal/ids";
import { FLAG_TEXT, type ControlTrace, type Flag, type TraceIndex } from "../oscal/trace";

type Filter = "all" | Flag | "failing";

const FILTERS: { id: Filter; label: string; needs?: keyof TraceIndex["has"] }[] = [
  { id: "all", label: "All" },
  { id: "claim-contradicted", label: "Claim vs evidence", needs: "ssp" },
  { id: "failing", label: "Failing evidence", needs: "ar" },
  { id: "failing-without-poam", label: "Failing, no POA&M", needs: "poam" },
  { id: "no-ssp-claim", label: "No SSP statement", needs: "ssp" },
  { id: "no-evidence", label: "No evidence", needs: "ar" },
  { id: "outside-baseline", label: "Outside baseline", needs: "profile" },
];

function matches(c: ControlTrace, f: Filter): boolean {
  if (f === "all") return true;
  if (f === "failing") return c.fail > 0;
  return c.flags.includes(f);
}

function Evidence({ c }: { c: ControlTrace }) {
  if (!c.findings.length) return <span className="muted">none</span>;
  return (
    <span>
      {c.fail > 0 && <span className="pill bad">{c.fail} failing</span>}
      {c.pass > 0 && <span className="pill good">{c.pass} passing</span>}
      {c.fail + c.pass < c.findings.length && <span className="pill">{c.findings.length - c.fail - c.pass} other</span>}
    </span>
  );
}

export function ControlsView({ trace, onOpen }: { trace: TraceIndex; onOpen: (id: string) => void }) {
  const [filter, setFilter] = useState<Filter>("all");
  const [family, setFamily] = useState("");
  const [q, setQ] = useState("");
  const families = useMemo(() => [...new Set(trace.controls.map((c) => c.family))], [trace]);
  const counts = useMemo(() => Object.fromEntries(FILTERS.map((f) => [f.id, trace.controls.filter((c) => matches(c, f.id)).length])), [trace]);
  const rows = trace.controls.filter(
    (c) =>
      matches(c, filter) &&
      (!family || c.family === family) &&
      (!q || `${c.id} ${displayControlId(c.id)} ${c.title}`.toLowerCase().includes(q.toLowerCase())),
  );

  return (
    <section>
      <div className="chips" role="group" aria-label="Filter controls">
        {FILTERS.filter((f) => !f.needs || trace.has[f.needs]).map((f) => (
          <button key={f.id} type="button" className={`chip${filter === f.id ? " on" : ""}`} onClick={() => setFilter(f.id)}>
            {f.label} <span className="count">{counts[f.id]}</span>
          </button>
        ))}
      </div>
      <div className="toolbar">
        <input type="search" placeholder="Search id or title" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search controls" />
        <select value={family} onChange={(e) => setFamily(e.target.value)} aria-label="Control family">
          <option value="">All families</option>
          {families.map((f) => (
            <option key={f} value={f}>
              {f}
            </option>
          ))}
        </select>
        <span className="muted">{rows.length} shown</span>
      </div>
      <table className="grid">
        <thead>
          <tr>
            <th>Control</th>
            <th>Title</th>
            {trace.has.ssp && <th>SSP status</th>}
            {trace.has.ar && <th>Evidence</th>}
            {trace.has.poam && <th>POA&amp;M</th>}
            <th>Attention</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((c) => (
            <tr key={c.id} onClick={() => onOpen(c.id)} tabIndex={0} onKeyDown={(e) => e.key === "Enter" && onOpen(c.id)}>
              <td className="mono">{displayControlId(c.id)}</td>
              <td>{c.title || <span className="muted">load a catalog for titles</span>}</td>
              {trace.has.ssp && <td>{c.claims.length ? c.claims.map((cl) => cl.status ?? "no status").join(", ") : <span className="muted">none</span>}</td>}
              {trace.has.ar && (
                <td>
                  <Evidence c={c} />
                </td>
              )}
              {trace.has.poam && <td>{c.poam.length || <span className="muted">0</span>}</td>}
              <td>
                {c.flags.map((f) => (
                  <span key={f} className={`flag ${f}`} title={FLAG_TEXT[f]}>
                    {FILTERS.find((x) => x.id === f)?.label ?? f}
                  </span>
                ))}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {!rows.length && <p className="muted">No controls match.</p>}
    </section>
  );
}
