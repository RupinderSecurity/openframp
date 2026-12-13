// Joins every loaded document on control id, so one control can be followed from the
// catalog requirement, to the SSP claim, to assessment evidence, to the POA&M.
import { readCatalog, readProfileSelection, type CatalogControl } from "./catalog";
import { asList, compareControlIds, familyOf, normalizeControlId, prop, propsNamed } from "./ids";
import type { LoadedDoc } from "./model";

export type FindingState = "satisfied" | "not-satisfied" | "other";

export interface SspStatement {
  statementId: string;
  text?: string;
  byComponents: { component: string; text?: string }[];
}

export interface SspClaim {
  docId: string;
  status?: string;
  roles: string[];
  statements: SspStatement[];
  setParams: Record<string, string>;
  /** Statement and implementation uuids, used to match AR findings that point back to the SSP. */
  uuids: Set<string>;
}

export interface Finding {
  docId: string;
  uuid?: string;
  resultTitle: string;
  title: string;
  description?: string;
  state: FindingState;
  severity?: string;
  checkId?: string;
  ksis: string[];
  provider?: string;
  implementationStatementUuid?: string;
}

export interface PoamItem {
  docId: string;
  uuid?: string;
  title: string;
  description?: string;
  /** How the item was tied to the control. */
  via: string;
}

export type Flag =
  | "claim-contradicted"
  | "failing-without-poam"
  | "no-ssp-claim"
  | "no-evidence"
  | "outside-baseline";

export const FLAG_TEXT: Record<Flag, string> = {
  "claim-contradicted": "SSP says implemented, but assessment evidence is failing",
  "failing-without-poam": "Failing evidence with no POA&M item",
  "no-ssp-claim": "Assessed, but the loaded SSP has no statement for it",
  "no-evidence": "SSP claim with no assessment evidence loaded",
  "outside-baseline": "Not in the loaded profile's baseline",
};

export interface ControlTrace {
  id: string;
  family: string;
  title: string;
  catalog?: CatalogControl;
  inBaseline: boolean | null;
  claims: SspClaim[];
  findings: Finding[];
  poam: PoamItem[];
  pass: number;
  fail: number;
  flags: Flag[];
}

export interface TraceIndex {
  controls: ControlTrace[];
  unlinkedPoam: PoamItem[];
  unlinkedFindings: Finding[];
  /** Cross-document reference problems the schema cannot see. */
  integrity: { docId: string; message: string }[];
  has: { catalog: boolean; profile: boolean; ssp: boolean; ar: boolean; poam: boolean };
}

function state(s: unknown): FindingState {
  return s === "satisfied" || s === "not-satisfied" ? s : "other";
}

function readSsp(doc: LoadedDoc, add: (id: string) => ControlTrace) {
  const components = new Map<string, string>();
  for (const c of asList<any>(doc.body?.["system-implementation"]?.components)) {
    if (c?.uuid) components.set(c.uuid, c.title ?? c.uuid);
  }
  const reqs = asList<any>(doc.body?.["control-implementation"]?.["implemented-requirements"]);
  for (const r of reqs) {
    const id = normalizeControlId(r?.["control-id"]);
    if (!id) continue;
    const setParams: Record<string, string> = {};
    for (const sp of asList<any>(r?.["set-parameters"], "param-id")) {
      if (sp?.["param-id"]) setParams[sp["param-id"]] = asList<string>(sp.values).join(", ");
    }
    const uuids = new Set<string>(r?.uuid ? [r.uuid] : []);
    const statements: SspStatement[] = asList<any>(r?.statements, "statement-id").map((s) => {
      if (s?.uuid) uuids.add(s.uuid);
      const byComponents = asList<any>(s?.["by-components"], "component-uuid").map((bc) => {
        if (bc?.uuid) uuids.add(bc.uuid);
        for (const sp of asList<any>(bc?.["set-parameters"], "param-id")) {
          if (sp?.["param-id"] && !setParams[sp["param-id"]]) setParams[sp["param-id"]] = asList<string>(sp.values).join(", ");
        }
        return { component: components.get(bc?.["component-uuid"]) ?? "Component", text: bc?.description };
      });
      return { statementId: s?.["statement-id"] ?? "", text: s?.description, byComponents };
    });
    // Some generators put a narrative straight on the requirement (not valid OSCAL; the schema check flags it).
    if (typeof r?.description === "string" && !statements.length) {
      statements.push({ statementId: "(requirement)", text: r.description, byComponents: [] });
    }
    const byComponentsAtTop = asList<any>(r?.["by-components"], "component-uuid");
    if (byComponentsAtTop.length) {
      statements.unshift({
        statementId: "(whole control)",
        byComponents: byComponentsAtTop.map((bc) => ({ component: components.get(bc?.["component-uuid"]) ?? "Component", text: bc?.description })),
      });
    }
    const status =
      prop(r?.props, "implementation-status") ??
      asList<any>(byComponentsAtTop)
        .map((bc) => bc?.["implementation-status"]?.state)
        .find(Boolean) ??
      asList<any>(r?.statements, "statement-id")
        .flatMap((s) => asList<any>(s?.["by-components"], "component-uuid"))
        .map((bc) => bc?.["implementation-status"]?.state)
        .find(Boolean);
    add(id).claims.push({
      docId: doc.id,
      status,
      roles: asList<any>(r?.["responsible-roles"]).map((x) => x?.["role-id"]).filter(Boolean).concat(propsNamed(r?.props, "responsible-role")),
      statements,
      setParams,
      uuids,
    });
  }
}

function readResults(doc: LoadedDoc, add: (id: string) => ControlTrace, unlinked: Finding[], byUuid: Map<string, string>) {
  const provider = prop(doc.body?.metadata?.props, "provider");
  for (const res of asList<any>(doc.body?.results)) {
    const resultControl = normalizeControlId(prop(res?.props, "control-id"));
    const base = {
      docId: doc.id,
      resultTitle: res?.title ?? "Result",
      severity: prop(res?.props, "severity"),
      checkId: prop(res?.props, "check-id"),
      ksis: propsNamed(res?.props, "fedramp-20x-ksi"),
      provider,
    };
    for (const f of asList<any>(res?.findings)) {
      const finding: Finding = {
        ...base,
        uuid: f?.uuid,
        title: f?.title ?? "Finding",
        description: f?.description,
        state: state(f?.target?.status?.state),
        implementationStatementUuid: f?.["implementation-statement-uuid"],
        severity: base.severity ?? prop(f?.props, "severity"),
      };
      const id = normalizeControlId(f?.target?.["target-id"]) ?? resultControl;
      if (id) {
        add(id).findings.push(finding);
        if (f?.uuid) byUuid.set(f.uuid, id);
        // POA&M items usually cite the risk or observation, not the finding.
        for (const r of asList<any>(f?.["related-risks"])) if (r?.["risk-uuid"]) byUuid.set(r["risk-uuid"], id);
        for (const o of asList<any>(f?.["related-observations"])) if (o?.["observation-uuid"]) byUuid.set(o["observation-uuid"], id);
      } else unlinked.push(finding);
    }
  }
}

function readPoam(doc: LoadedDoc, add: (id: string) => ControlTrace, unlinked: PoamItem[], arFindingControl: Map<string, string>) {
  // arFindingControl maps AR finding, risk and observation uuids to control ids.
  const local = new Map<string, string>();
  for (const f of asList<any>(doc.body?.findings)) {
    const id = normalizeControlId(f?.target?.["target-id"]);
    if (f?.uuid && id) local.set(f.uuid, id);
  }
  for (const item of asList<any>(doc.body?.["poam-items"])) {
    const base: Omit<PoamItem, "via"> = { docId: doc.id, uuid: item?.uuid, title: item?.title ?? "POA&M item", description: item?.description };
    const ids = new Map<string, string>();
    for (const rf of asList<any>(item?.["related-findings"])) {
      const u = rf?.["finding-uuid"];
      const id = local.get(u) ?? arFindingControl.get(u);
      if (id) ids.set(id, "linked finding");
    }
    for (const rr of asList<any>(item?.["related-risks"])) {
      const id = arFindingControl.get(rr?.["risk-uuid"]);
      if (id && !ids.has(id)) ids.set(id, "same risk as an assessment finding");
    }
    for (const ro of asList<any>(item?.["related-observations"])) {
      const id = arFindingControl.get(ro?.["observation-uuid"]);
      if (id && !ids.has(id)) ids.set(id, "same observation as an assessment finding");
    }
    for (const raw of propsNamed(item?.props, "control-id")) {
      const id = normalizeControlId(raw);
      if (id && !ids.has(id)) ids.set(id, "control-id property");
    }
    if (!ids.size) unlinked.push({ ...base, via: "no control link" });
    for (const [id, via] of ids) add(id).poam.push({ ...base, via });
  }
}

export function buildTrace(docs: LoadedDoc[]): TraceIndex {
  const map = new Map<string, ControlTrace>();
  const add = (id: string): ControlTrace => {
    let c = map.get(id);
    if (!c) {
      c = { id, family: familyOf(id), title: "", inBaseline: null, claims: [], findings: [], poam: [], pass: 0, fail: 0, flags: [] };
      map.set(id, c);
    }
    return c;
  };
  const integrity: TraceIndex["integrity"] = [];
  const unlinkedFindings: Finding[] = [];
  const unlinkedPoam: PoamItem[] = [];
  const findingControl = new Map<string, string>();

  const catalogById = new Map<string, CatalogControl>();
  for (const d of docs.filter((d) => d.kind === "catalog")) {
    for (const c of readCatalog(d.body, d.id)) if (!catalogById.has(c.id)) catalogById.set(c.id, c);
  }

  let baseline: Set<string> | null = null;
  for (const d of docs.filter((d) => d.kind === "profile")) {
    const sel = readProfileSelection(d.body);
    if (sel === null) {
      integrity.push({ docId: d.id, message: "This profile selects controls by pattern or include-all; baseline membership is not shown until profile resolution is added." });
      continue;
    }
    baseline = baseline ? new Set([...baseline, ...sel]) : sel;
  }

  for (const d of docs) {
    if (d.kind === "system-security-plan") readSsp(d, add);
    if (d.kind === "assessment-results") readResults(d, add, unlinkedFindings, findingControl);
  }
  for (const d of docs) if (d.kind === "plan-of-action-and-milestones") readPoam(d, add, unlinkedPoam, findingControl);

  // When a profile is loaded, show its whole baseline even for controls nothing else mentions.
  if (baseline) for (const id of baseline) add(id);

  const hasSsp = docs.some((d) => d.kind === "system-security-plan");
  const hasAr = docs.some((d) => d.kind === "assessment-results");
  const hasPoam = docs.some((d) => d.kind === "plan-of-action-and-milestones");
  const allSspUuids = new Set<string>();
  for (const c of map.values()) for (const cl of c.claims) for (const u of cl.uuids) allSspUuids.add(u);

  for (const c of map.values()) {
    c.catalog = catalogById.get(c.id);
    c.title = c.catalog?.title ?? "";
    c.inBaseline = baseline ? baseline.has(c.id) : null;
    c.pass = c.findings.filter((f) => f.state === "satisfied").length;
    c.fail = c.findings.filter((f) => f.state === "not-satisfied").length;
    const claimed = c.claims.some((cl) => cl.status === "implemented");
    if (claimed && c.fail > 0) c.flags.push("claim-contradicted");
    if (c.fail > 0 && hasPoam && c.poam.length === 0) c.flags.push("failing-without-poam");
    if (hasSsp && c.findings.length > 0 && c.claims.length === 0) c.flags.push("no-ssp-claim");
    if (hasAr && c.claims.length > 0 && c.findings.length === 0) c.flags.push("no-evidence");
    if (c.inBaseline === false) c.flags.push("outside-baseline");
    if (hasSsp) {
      for (const f of c.findings) {
        if (f.implementationStatementUuid && !allSspUuids.has(f.implementationStatementUuid)) {
          integrity.push({ docId: f.docId, message: `Finding "${f.title}" points to SSP statement ${f.implementationStatementUuid}, which is not in the loaded SSP.` });
        }
      }
    }
  }

  for (const d of docs) {
    const href = d.body?.["import-ap"]?.href ?? d.body?.["import-ssp"]?.href ?? d.body?.["import-profile"]?.href;
    if (typeof href === "string" && href.startsWith("#")) {
      const target = href.slice(1);
      const found = asList<any>(d.body?.["back-matter"]?.resources).some((r) => r?.uuid === target);
      if (!found) integrity.push({ docId: d.id, message: `Import points to "${href}", but the document's back-matter has no resource with that uuid.` });
    }
  }

  return {
    controls: [...map.values()].sort((a, b) => compareControlIds(a.id, b.id)),
    unlinkedPoam,
    unlinkedFindings,
    integrity,
    has: {
      catalog: catalogById.size > 0,
      profile: docs.some((d) => d.kind === "profile"),
      ssp: hasSsp,
      ar: hasAr,
      poam: hasPoam,
    },
  };
}

export interface KsiRow {
  ksi: string;
  controls: string[];
  pass: number;
  fail: number;
  checks: number;
}

/** FedRAMP 20x Key Security Indicator rollup, from OpenFRAMP's fedramp-20x-ksi result properties. */
export function ksiRollup(trace: TraceIndex): KsiRow[] {
  const rows = new Map<string, KsiRow & { checkSet: Set<string> }>();
  for (const c of trace.controls) {
    for (const f of c.findings) {
      for (const k of f.ksis) {
        let r = rows.get(k);
        if (!r) {
          r = { ksi: k, controls: [], pass: 0, fail: 0, checks: 0, checkSet: new Set() };
          rows.set(k, r);
        }
        if (!r.controls.includes(c.id)) r.controls.push(c.id);
        if (f.state === "satisfied") r.pass += 1;
        if (f.state === "not-satisfied") r.fail += 1;
        if (f.checkId) r.checkSet.add(`${f.provider ?? ""}:${f.checkId}`);
      }
    }
  }
  return [...rows.values()]
    .map(({ checkSet, ...r }) => ({ ...r, checks: checkSet.size, controls: r.controls.sort(compareControlIds) }))
    .sort((a, b) => a.ksi.localeCompare(b.ksi, undefined, { numeric: true }));
}
