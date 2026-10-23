// The demo app's planted defects (see ../../../demo-app/DEFECTS.md) and how to recognise each in the findings.
import type { Finding } from "../../src/shared/types.ts";

export type Defect = { id: number; name: string; match: (f: Finding) => boolean };

const path = (f: Finding) => {
  try {
    return new URL(f.url).pathname;
  } catch {
    return f.url;
  }
};
const text = (f: Finding) => `${f.title} ${f.detail}`;

export const DEFECTS: Defect[] = [
  { id: 1, name: "Button that throws a JS exception (Dashboard > Refresh stats)", match: (f) => f.kind === "js-exception" && /statsCache|reading 'total'|total/.test(text(f)) },
  { id: 2, name: "Link to a 404 page (/pricing.html)", match: (f) => f.kind === "dead-link" && /pricing/.test(f.url + f.title) },
  { id: 3, name: "API returns 500 on a particular input (/api/search with a quote)", match: (f) => /server-error|api-server-error/.test(f.kind) && /\/api\/search/.test(text(f) + f.url) },
  { id: 4, name: "Form accepts an invalid email (Newsletter)", match: (f) => f.kind === "form-accepts-invalid" && /email/i.test(f.title) },
  { id: 5, name: "Form crashes on very long input (Profile > Display name)", match: (f) => (f.kind === "form-crash" && /long input/i.test(f.title)) || ((/server-error|api-server-error/.test(f.kind)) && /\/api\/profile/.test(text(f) + f.url)) },
  { id: 6, name: "Page wider than a phone screen (Gallery promo banner)", match: (f) => f.kind === "horizontal-overflow" && /gallery/.test(path(f) + f.title) },
  { id: 7, name: "Image without alt text (Gallery teapot)", match: (f) => f.kind === "img-no-alt" && /gallery/.test(path(f) + f.title) },
  { id: 8, name: "Unlabelled input (Newsletter > Company)", match: (f) => f.kind === "unlabelled-field" && /newsletter/.test(path(f) + f.title) },
  { id: 9, name: "Button that does nothing (Dashboard > Export CSV)", match: (f) => f.kind === "dead-control" && /export csv/i.test(f.title) },
  { id: 10, name: "Slow page > 3 s (/reports.html)", match: (f) => f.kind === "slow-page" && /reports/.test(f.url + f.title) },
];

export function score(findings: Finding[]): { found: { defect: Defect; by: Finding }[]; missed: Defect[] } {
  const found: { defect: Defect; by: Finding }[] = [];
  const missed: Defect[] = [];
  for (const d of DEFECTS) {
    const by = findings.find(d.match);
    if (by) found.push({ defect: d, by });
    else missed.push(d);
  }
  return { found, missed };
}
