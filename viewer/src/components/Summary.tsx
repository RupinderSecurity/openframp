import type { TraceIndex } from "../oscal/trace";

export function Summary({ trace }: { trace: TraceIndex }) {
  const n = (f: (c: TraceIndex["controls"][number]) => boolean) => trace.controls.filter(f).length;
  const tiles: { label: string; value: number; tone?: string; show: boolean }[] = [
    { label: "Controls in view", value: trace.controls.length, show: true },
    { label: "Claimed implemented", value: n((c) => c.claims.some((cl) => cl.status === "implemented")), show: trace.has.ssp },
    { label: "With failing evidence", value: n((c) => c.fail > 0), tone: "bad", show: trace.has.ar },
    { label: "Claim contradicted by evidence", value: n((c) => c.flags.includes("claim-contradicted")), tone: "bad", show: trace.has.ssp && trace.has.ar },
    { label: "Failing with no POA&M", value: n((c) => c.flags.includes("failing-without-poam")), tone: "warn", show: trace.has.poam && trace.has.ar },
  ];
  return (
    <div className="tiles">
      {tiles
        .filter((t) => t.show)
        .map((t) => (
          <div key={t.label} className={`tile ${t.tone ?? ""}`}>
            <div className="value">{t.value}</div>
            <div className="label">{t.label}</div>
          </div>
        ))}
    </div>
  );
}
