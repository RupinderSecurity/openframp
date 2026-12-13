// Server-renders each view against the bundled samples, so a broken view fails CI
// even without a browser.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { renderToString } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { ControlDetail } from "../src/components/ControlDetail";
import { ControlsView } from "../src/components/ControlsView";
import { DocumentsView, KsiView, PoamView } from "../src/components/OtherViews";
import { Summary } from "../src/components/Summary";
import { loadDocument } from "../src/oscal/model";
import { buildTrace } from "../src/oscal/trace";
import { SAMPLE_SETS } from "../src/samples";
import App from "../src/App";

const dir = join(import.meta.dirname, "..", "public", "samples");
const noop = () => {};

describe.each(SAMPLE_SETS)("views render with the $label set", (set) => {
  const docs = set.files.map((f) => loadDocument(f, readFileSync(join(dir, f), "utf8")));
  const trace = buildTrace(docs);

  it("renders the summary, controls, KSI, POA&M and files views", () => {
    expect(renderToString(<Summary trace={trace} />)).toContain("Controls in view");
    const table = renderToString(<ControlsView trace={trace} onOpen={noop} />);
    expect(table).toContain("<table");
    expect(table).toMatch(/AC-\d/);
    renderToString(<KsiView trace={trace} onOpen={noop} />);
    renderToString(<PoamView trace={trace} onOpen={noop} />);
    expect(renderToString(<DocumentsView docs={docs} trace={trace} onRemove={noop} />)).toContain("schema");
  });

  it("renders the detail panel for every control", () => {
    for (const c of trace.controls) {
      const html = renderToString(<ControlDetail c={c} docs={docs} onClose={noop} />);
      expect(html).toContain("What the SSP claims");
    }
  });
});

it("renders the empty start screen", () => {
  expect(renderToString(<App />)).toContain("Open OSCAL JSON files");
});
