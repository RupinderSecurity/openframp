import * as validators from "../generated/oscal-validators.js";
import type { AjvError, ValidateFn } from "../generated/oscal-validators.js";
import type { ModelKind } from "./model";

export interface ErrorGroup {
  /** Path with array positions collapsed, for example /results/{n}/reviewed-controls. */
  pattern: string;
  message: string;
  count: number;
  firstPath: string;
}

export interface SchemaReport {
  schemaId: string;
  valid: boolean;
  errorCount: number;
  groups: ErrorGroup[];
}

const BY_KIND: Record<ModelKind, ValidateFn> = {
  catalog: validators.catalog,
  profile: validators.profile,
  "component-definition": validators.componentDefinition,
  "system-security-plan": validators.systemSecurityPlan,
  "assessment-plan": validators.assessmentPlan,
  "assessment-results": validators.assessmentResults,
  "plan-of-action-and-milestones": validators.planOfActionAndMilestones,
};

function describe(e: AjvError): string {
  const p = e.params ?? {};
  switch (e.keyword) {
    case "required":
      return `missing required "${String(p.missingProperty)}"`;
    case "additionalProperties":
      return `"${String(p.additionalProperty)}" is not allowed here`;
    case "type":
      return `must be ${String(p.type)}`;
    case "pattern":
      return "value has the wrong format for this field";
    default:
      return e.message ?? e.keyword;
  }
}

/** Validates a whole OSCAL document (with its top-level wrapper) against the NIST schema. */
export function validateModel(kind: ModelKind, json: unknown): SchemaReport {
  const fn = BY_KIND[kind];
  const valid = fn(json);
  const errors = (fn.errors ?? []).filter(
    // anyOf/oneOf wrappers repeat what their branches already said.
    (e) => e.keyword !== "anyOf" && e.keyword !== "oneOf" && e.keyword !== "if",
  );
  const map = new Map<string, ErrorGroup>();
  for (const e of errors) {
    const pattern = e.instancePath.replace(/\/\d+(?=\/|$)/g, "/{n}") || "/";
    const message = describe(e);
    const key = `${pattern}\u0000${message}`;
    const g = map.get(key);
    if (g) g.count += 1;
    else map.set(key, { pattern, message, count: 1, firstPath: e.instancePath || "/" });
  }
  return {
    schemaId: validators.OSCAL_SCHEMA_ID,
    valid,
    errorCount: errors.length,
    groups: [...map.values()].sort((a, b) => b.count - a.count),
  };
}
