import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { compareControlIds, displayControlId, normalizeControlId } from "../src/oscal/ids";
import { detectModel, loadDocument, type LoadedDoc } from "../src/oscal/model";
import { buildTrace, ksiRollup } from "../src/oscal/trace";
import { fillParams } from "../src/oscal/catalog";

const samples = join(import.meta.dirname, "..", "public", "samples");
const load = (name: string): LoadedDoc => loadDocument(name, readFileSync(join(samples, name), "utf8"));

describe("control ids", () => {
  it("normalizes print style, objectives and statements to catalog ids", () => {
    expect(normalizeControlId("AC-2")).toBe("ac-2");
    expect(normalizeControlId("ac-2(1)")).toBe("ac-2.1");
    expect(normalizeControlId("AC-2 (12)")).toBe("ac-2.12");
    expect(normalizeControlId("ac-6.1_obj")).toBe("ac-6.1");
    expect(normalizeControlId("ac-1_smt.a")).toBe("ac-1");
    expect(normalizeControlId("not a control")).toBeNull();
    expect(normalizeControlId(42)).toBeNull();
  });
  it("sorts naturally and displays in 800-53 style", () => {
    expect(["ac-10", "ac-2.1", "ac-2", "au-1"].sort(compareControlIds)).toEqual(["ac-2", "ac-2.1", "ac-10", "au-1"]);
    expect(displayControlId("ac-2.1")).toBe("AC-2(1)");
  });
  it("fills parameters from the SSP first, then the catalog", () => {
    expect(fillParams("every {{ insert: param, p1 }} by {{ insert: param, p2 }}", { p1: "Assignment: x", p2: "Assignment: y" }, { p1: "30 days" })).toBe(
      "every [30 days] by [Assignment: y]",
    );
  });
});

describe("loading and schema validation", () => {
  it("detects each OSCAL model", () => {
    expect(detectModel({ catalog: {} })).toBe("catalog");
    expect(detectModel({ "$schema": "x", "assessment-results": {} })).toBe("assessment-results");
    expect(detectModel({ foo: {} })).toBeNull();
    expect(() => loadDocument("x.json", "{not json")).toThrow(/not valid JSON/);
  });
  it("passes the NIST examples", () => {
    for (const f of ["nist-ssp-example.json", "nist-ar-example.json", "nist-poam-example.json", "nist-800-53r5-moderate-profile.json", "nist-800-53r5-catalog-subset.json"]) {
      expect(load(f).schema.valid, f).toBe(true);
    }
  });
  it("passes OpenFRAMP's own SSP and assessment results", () => {
    for (const f of ["openframp-ssp-mock.json", "openframp-ar-aws-synthetic.json", "openframp-ar-azure-synthetic.json"]) {
      const r = load(f).schema;
      expect(r.valid, `${f}: ${r.groups.map((g) => g.message).join("; ")}`).toBe(true);
    }
  });
  it("still groups schema errors when a file breaks the schema", () => {
    const broken = JSON.parse(readFileSync(join(samples, "openframp-ssp-mock.json"), "utf8"));
    for (const req of broken["system-security-plan"]["control-implementation"]["implemented-requirements"]) {
      req.description = "not allowed here";
    }
    const r = loadDocument("broken.json", JSON.stringify(broken)).schema;
    expect(r.valid).toBe(false);
    expect(r.groups.length).toBe(1);
    expect(r.groups[0].message).toBe('"description" is not allowed here');
    expect(r.groups[0].count).toBe(20);
  });
});

describe("traceability", () => {
  it("joins OpenFRAMP SSP claims to OpenFRAMP evidence and flags contradictions", () => {
    const docs = ["nist-800-53r5-catalog-subset.json", "openframp-ssp-mock.json", "openframp-ar-aws-synthetic.json"].map(load);
    const t = buildTrace(docs);
    const ac2 = t.controls.find((c) => c.id === "ac-2")!;
    expect(ac2.title).toBe("Account Management");
    expect(ac2.claims.length).toBe(1);
    expect(ac2.claims[0].statements.length).toBeGreaterThan(0);
    expect(ac2.findings.length).toBeGreaterThan(0);
    const contradicted = t.controls.filter((c) => c.flags.includes("claim-contradicted"));
    expect(contradicted.length).toBeGreaterThan(0);
    for (const c of contradicted) {
      expect(c.fail).toBeGreaterThan(0);
      expect(c.claims.some((cl) => cl.status === "implemented")).toBe(true);
    }
    // The import-ap reference resolves to the AR's own back-matter.
    expect(t.integrity.filter((i) => i.message.startsWith("Import points to"))).toEqual([]);
  });
  it("links the NIST POA&M item to AC-6(1) through the risk it shares with the AR finding", () => {
    const t = buildTrace(["nist-ar-example.json", "nist-poam-example.json"].map(load));
    const ac61 = t.controls.find((c) => c.id === "ac-6.1")!;
    expect(ac61.fail).toBeGreaterThan(0);
    expect(ac61.poam.length).toBeGreaterThan(0);
    expect(ac61.poam[0].via).toMatch(/risk|observation/);
    expect(ac61.flags).not.toContain("failing-without-poam");
  });
  it("marks baseline membership from a with-ids profile", () => {
    const t = buildTrace(["nist-800-53r5-moderate-profile.json", "openframp-ar-aws-synthetic.json"].map(load));
    expect(t.controls.find((c) => c.id === "ac-2")!.inBaseline).toBe(true);
    expect(t.controls.length).toBeGreaterThan(250);
  });
  it("rolls findings up by FedRAMP 20x KSI", () => {
    const rows = ksiRollup(buildTrace([load("openframp-ar-aws-synthetic.json")]));
    expect(rows.length).toBeGreaterThan(5);
    expect(rows.every((r) => r.ksi.startsWith("KSI-"))).toBe(true);
  });
});
