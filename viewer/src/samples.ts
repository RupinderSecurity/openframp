// Sample sets served from public/samples. Fetched from this page's own origin only.
export interface SampleSet {
  id: string;
  label: string;
  note: string;
  files: string[];
}

export const SAMPLE_SETS: SampleSet[] = [
  {
    id: "openframp",
    label: "OpenFRAMP sample",
    note: "Mock NovaCrest SSP, synthetic AWS and Azure scan results, and an 800-53 catalog subset",
    files: [
      "nist-800-53r5-catalog-subset.json",
      "openframp-ssp-mock.json",
      "openframp-ar-aws-synthetic.json",
      "openframp-ar-azure-synthetic.json",
    ],
  },
  {
    id: "nist",
    label: "NIST examples",
    note: "NIST's own SSP, assessment results and POA&M examples, plus the Moderate baseline",
    files: [
      "nist-800-53r5-catalog-subset.json",
      "nist-800-53r5-moderate-profile.json",
      "nist-ssp-example.json",
      "nist-ar-example.json",
      "nist-poam-example.json",
    ],
  },
];

export async function fetchSample(file: string): Promise<string> {
  const res = await fetch(`${import.meta.env.BASE_URL}samples/${file}`);
  if (!res.ok) throw new Error(`Could not open sample ${file} (${res.status}).`);
  return res.text();
}
