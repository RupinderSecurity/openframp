import { asList, normalizeControlId } from "./ids";

export interface CatalogPart {
  id?: string;
  name: string;
  label?: string;
  prose?: string;
  parts: CatalogPart[];
}

export interface CatalogControl {
  id: string;
  title: string;
  family: string;
  statement: CatalogPart[];
  guidance?: string;
  params: Record<string, string>;
  withdrawn: boolean;
  docId: string;
}

function toPart(p: any): CatalogPart {
  return {
    id: p?.id,
    name: p?.name ?? "",
    label: asList<any>(p?.props).find((x) => x?.name === "label")?.value,
    prose: typeof p?.prose === "string" ? p.prose : undefined,
    parts: asList(p?.parts).map(toPart),
  };
}

function paramText(p: any): string {
  const values = asList<string>(p?.values);
  if (values.length) return values.join(", ");
  if (p?.select) {
    const choices = asList<string>(p.select["choice"]);
    const how = p.select["how-many"] === "one-or-more" ? "one or more of" : "one of";
    return `Selection (${how}): ${choices.join("; ")}`;
  }
  return p?.label ? `Assignment: ${p.label}` : (p?.id ?? "parameter");
}

/** Flattens a catalog (or a resolved profile catalog) into one entry per control. */
export function readCatalog(body: any, docId: string): CatalogControl[] {
  const out: CatalogControl[] = [];
  const visit = (controls: any[], family: string) => {
    for (const c of controls) {
      const id = normalizeControlId(c?.id);
      if (id) {
        const parts = asList<any>(c.parts);
        const params: Record<string, string> = {};
        for (const p of asList<any>(c.params)) if (p?.id) params[p.id] = paramText(p);
        out.push({
          id,
          title: c.title ?? "",
          family,
          statement: parts.filter((p) => p?.name === "statement").map(toPart),
          guidance: parts.find((p) => p?.name === "guidance")?.prose,
          params,
          withdrawn: asList<any>(c.props).some((p) => p?.name === "status" && p.value === "withdrawn"),
          docId,
        });
      }
      visit(asList(c?.controls), family);
    }
  };
  const groups = (gs: any[]) => {
    for (const g of gs) {
      visit(asList(g?.controls), g?.title ?? "");
      groups(asList(g?.groups));
    }
  };
  groups(asList(body?.groups));
  visit(asList(body?.controls), "");
  return out;
}

/**
 * Control ids a profile selects by "with-ids". Profiles that select by "matching"
 * patterns or "include-all" need profile resolution, which this viewer does not do yet;
 * those return null so the caller does not treat the baseline as empty.
 */
export function readProfileSelection(body: any): Set<string> | null {
  const ids = new Set<string>();
  for (const imp of asList<any>(body?.imports)) {
    if (imp?.["include-all"]) return null;
    for (const inc of asList<any>(imp?.["include-controls"])) {
      if (inc?.matching) return null;
      for (const raw of asList<string>(inc?.["with-ids"])) {
        const id = normalizeControlId(raw);
        if (id) ids.add(id);
      }
    }
    for (const exc of asList<any>(imp?.["exclude-controls"])) {
      for (const raw of asList<string>(exc?.["with-ids"])) {
        const id = normalizeControlId(raw);
        if (id) ids.delete(id);
      }
    }
  }
  return ids;
}

const INSERT = /\{\{\s*insert:\s*param,\s*([^\s}]+)\s*\}\}/g;

/** Replaces OSCAL parameter insertions with the SSP value if there is one, else the catalog text. */
export function fillParams(text: string, catalogParams: Record<string, string>, sspValues: Record<string, string>): string {
  return text.replace(INSERT, (_m, pid: string) => {
    if (sspValues[pid]) return `[${sspValues[pid]}]`;
    if (catalogParams[pid]) return `[${catalogParams[pid]}]`;
    return `[${pid}]`;
  });
}
