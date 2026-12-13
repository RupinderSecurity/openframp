// Control identifier handling shared by every OSCAL model.

/**
 * Normalizes a control or objective reference to the OSCAL catalog form, so that
 * documents from different tools can be joined on one key.
 *   "AC-2"        -> "ac-2"
 *   "ac-2(1)"     -> "ac-2.1"   (common in tools that copy the 800-53 print style)
 *   "AC-2 (1)"    -> "ac-2.1"
 *   "ac-6.1_obj"  -> "ac-6.1"   (assessment objective)
 *   "ac-2_smt.a"  -> "ac-2"     (statement)
 */
export function normalizeControlId(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  let id = raw.trim().toLowerCase();
  if (!id) return null;
  id = id.replace(/_(obj|smt|gdn|prm|fr)\b.*$/, "");
  id = id.replace(/\s*\(\s*(\d+)\s*\)/g, ".$1");
  id = id.replace(/\s+/g, "");
  return /^[a-z]{1,4}-\d+(\.\d+)*$/.test(id) ? id : null;
}

/** Natural sort key: family letters, then control number, then enhancement number. */
export function compareControlIds(a: string, b: string): number {
  const pa = a.match(/^([a-z]+)-(\d+)(?:\.(\d+))?/);
  const pb = b.match(/^([a-z]+)-(\d+)(?:\.(\d+))?/);
  if (!pa || !pb) return a.localeCompare(b);
  if (pa[1] !== pb[1]) return pa[1].localeCompare(pb[1]);
  const n = Number(pa[2]) - Number(pb[2]);
  if (n !== 0) return n;
  return Number(pa[3] ?? -1) - Number(pb[3] ?? -1);
}

export function familyOf(id: string): string {
  return id.split("-")[0].toUpperCase();
}

/** Display form: "ac-2.1" -> "AC-2(1)". */
export function displayControlId(id: string): string {
  const [base, ...enh] = id.split(".");
  return base.toUpperCase() + enh.map((e) => `(${e})`).join("");
}

/**
 * OSCAL JSON arrays are sometimes written as objects keyed by id (for example
 * "statements": {"ac-1_smt.a": {...}}). That is not valid OSCAL, but we still read it so
 * the user can see the content, and the schema check reports the problem separately.
 */
export function asList<T = any>(value: unknown, keyName?: string): T[] {
  if (Array.isArray(value)) return value as T[];
  if (value && typeof value === "object") {
    return Object.entries(value as Record<string, any>).map(([k, v]) =>
      keyName && v && typeof v === "object" && !(keyName in v) ? { ...v, [keyName]: k } : v,
    );
  }
  return [];
}

export function prop(props: unknown, name: string): string | undefined {
  return asList<any>(props).find((p) => p?.name === name)?.value;
}

export function propsNamed(props: unknown, name: string): string[] {
  return asList<any>(props)
    .filter((p) => p?.name === name && typeof p.value === "string")
    .map((p) => p.value);
}
