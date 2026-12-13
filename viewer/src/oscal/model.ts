import { validateModel, type SchemaReport } from "./validate";

export const MODEL_KINDS = [
  "catalog",
  "profile",
  "component-definition",
  "system-security-plan",
  "assessment-plan",
  "assessment-results",
  "plan-of-action-and-milestones",
] as const;
export type ModelKind = (typeof MODEL_KINDS)[number];

export const MODEL_LABEL: Record<ModelKind, string> = {
  catalog: "Catalog",
  profile: "Profile",
  "component-definition": "Component definition",
  "system-security-plan": "SSP",
  "assessment-plan": "Assessment plan",
  "assessment-results": "Assessment results",
  "plan-of-action-and-milestones": "POA&M",
};

export interface LoadedDoc {
  id: string;
  fileName: string;
  kind: ModelKind;
  /** The model object itself, for example json["system-security-plan"]. */
  body: any;
  title: string;
  oscalVersion: string;
  lastModified?: string;
  schema: SchemaReport;
}

export function detectModel(json: unknown): ModelKind | null {
  if (!json || typeof json !== "object" || Array.isArray(json)) return null;
  const keys = Object.keys(json).filter((k) => k !== "$schema");
  if (keys.length !== 1) return null;
  return (MODEL_KINDS as readonly string[]).includes(keys[0]) ? (keys[0] as ModelKind) : null;
}

let counter = 0;

/** Parses one file's text. Throws an Error with a readable message if it is not OSCAL JSON. */
export function loadDocument(fileName: string, text: string): LoadedDoc {
  let json: any;
  try {
    json = JSON.parse(text);
  } catch (e) {
    throw new Error(`${fileName} is not valid JSON (${(e as Error).message}). This viewer reads OSCAL JSON only, not XML or YAML.`);
  }
  const kind = detectModel(json);
  if (!kind) {
    throw new Error(`${fileName} is JSON but not an OSCAL document: its top level should be one of ${MODEL_KINDS.join(", ")}.`);
  }
  const body = json[kind] ?? {};
  const md = body.metadata ?? {};
  counter += 1;
  return {
    id: `doc-${counter}`,
    fileName,
    kind,
    body,
    title: typeof md.title === "string" ? md.title : fileName,
    oscalVersion: typeof md["oscal-version"] === "string" ? md["oscal-version"] : "unknown",
    lastModified: md["last-modified"],
    schema: validateModel(kind, json),
  };
}
