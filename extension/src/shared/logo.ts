// The SpiderNetra logo as SVG text: a red cartoon spider at the centre of a black ring, over a network of red and
// black nodes standing for the web it crawls. Used for the panel header and the operations portal (written to
// icons/logo.svg by scripts/make-icons.mjs). The toolbar icons and the report cover use the line-art spider below.
// `small` drops the node network and thickens the ring and legs so 16-32 px icons stay legible — at that size the
// fine web turns to mush, so only the spider and the ring survive.

type Pt = [number, number];

// Left legs (the right side mirrors them): where the leg leaves the body, its knee, and the tip. A red dot sits on
// each knee.
const LEGS: { base: Pt; knee: Pt; tip: Pt }[] = [
  { base: [182, 262], knee: [96, 214], tip: [52, 248] },
  { base: [172, 296], knee: [74, 282], tip: [34, 332] },
  { base: [174, 330], knee: [80, 350], tip: [54, 408] },
  { base: [188, 358], knee: [112, 404], tip: [100, 460] },
];

const mirror = ([x, y]: Pt): Pt => [512 - x, y];
const r1 = (n: number) => Math.round(n * 10) / 10;
const at = (r: number, deg: number): Pt => [r1(256 + r * Math.cos((deg * Math.PI) / 180)), r1(256 + r * Math.sin((deg * Math.PI) / 180))];

const RED = "#cc1122";
const INK = "#111111";

/**
 * The node network inside the ring: eight nodes on the ring joined to eight smaller ones on an inner circle, which
 * are joined to each other. Colours alternate red/black, as in the brand mark.
 */
function network(): string {
  const spokes = 8;
  let lines = "";
  let dots = "";
  for (let i = 0; i < spokes; i++) {
    const a = -90 + (360 / spokes) * i;
    const outer = at(214, a);
    const inner = at(126, a + 22);
    const nextInner = at(126, a + 22 + 360 / spokes);
    const colour = i % 2 ? RED : INK;
    lines += `<path d="M${outer[0]} ${outer[1]}L${inner[0]} ${inner[1]}" stroke="${colour}"/>`;
    lines += `<path d="M${inner[0]} ${inner[1]}L${nextInner[0]} ${nextInner[1]}" stroke="${i % 2 ? INK : RED}"/>`;
    dots += `<circle cx="${outer[0]}" cy="${outer[1]}" r="21" fill="${colour}"/>`;
    dots += `<circle cx="${inner[0]}" cy="${inner[1]}" r="13" fill="${i % 2 ? INK : RED}"/>`;
  }
  return `<g fill="none" stroke-width="9" stroke-linecap="round">${lines}</g><g>${dots}</g>`;
}

export function spiderNetraLogo(opts: { small?: boolean; idPrefix?: string } = {}): string {
  const small = !!opts.small;
  const p = opts.idPrefix ?? "sn";
  const legW = small ? 32 : 24;
  const legs = [...LEGS, ...LEGS.map((l) => ({ base: mirror(l.base), knee: mirror(l.knee), tip: mirror(l.tip) }))];
  const legPath = (l: (typeof legs)[number]) => `M${l.base[0]} ${l.base[1]}L${l.knee[0]} ${l.knee[1]}L${l.tip[0]} ${l.tip[1]}`;

  // The body sits low so the eyes land on the optical centre of the ring.
  const body = `M256 226L324 256Q342 264 342 302L342 338Q342 374 310 390L256 412L202 390Q170 374 170 338L170 302Q170 264 188 256Z`;

  const eye = (cx: number) => `<ellipse cx="${cx}" cy="${small ? 302 : 300}" rx="${small ? 42 : 38}" ry="${small ? 47 : 43}" fill="#ffffff" stroke="${INK}" stroke-width="10"/>
<circle cx="${cx}" cy="${small ? 304 : 302}" r="${small ? 31 : 28}" fill="#141414"/>
<circle cx="${cx - 10}" cy="${small ? 292 : 290}" r="${small ? 10 : 9}" fill="#ffffff"/>
<circle cx="${cx + 11}" cy="${small ? 314 : 312}" r="${small ? 5 : 4}" fill="#ffffff" fill-opacity=".8"/>`;

  // Pedipalps under the body; dropped on the small variant, where they read as smudges.
  const fangs = small
    ? ""
    : `<g fill="#1a1a1a"><path d="M228 388q-10 30 6 50q14-22 10-48z"/><path d="M284 388q10 30-6 50q-14-22-10-48z"/></g>`;

  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" role="img" aria-label="SpiderNetra logo">
<defs>
<linearGradient id="${p}-leg" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#3a3a3a"/><stop offset="1" stop-color="#0d0d0d"/></linearGradient>
<radialGradient id="${p}-body" cx="42%" cy="34%" r="72%"><stop offset="0" stop-color="#e4344a"/><stop offset=".6" stop-color="#cc1122"/><stop offset="1" stop-color="#8d0a18"/></radialGradient>
</defs>
<circle cx="256" cy="256" r="${small ? 256 : 248}" fill="#ffffff"/>
${small ? "" : network()}
${small ? "" : `<circle cx="256" cy="256" r="238" fill="none" stroke="${INK}" stroke-width="20"/>`}
<g transform="${small ? "translate(256 256) scale(1.12) translate(-256 -337)" : "translate(0 0)"}">
<g fill="none" stroke-linecap="round" stroke-linejoin="round">
<g stroke="${INK}" stroke-width="${legW + 10}">${legs.map((l) => `<path d="${legPath(l)}"/>`).join("")}</g>
<g stroke="url(#${p}-leg)" stroke-width="${legW}">${legs.map((l) => `<path d="${legPath(l)}"/>`).join("")}</g>
</g>
${small ? "" : `<g fill="${RED}">${legs.map((l) => `<circle cx="${l.knee[0]}" cy="${l.knee[1]}" r="11" stroke="${INK}" stroke-width="3"/>`).join("")}</g>`}
${fangs}
<path d="${body}" fill="url(#${p}-body)" stroke="${INK}" stroke-width="12" stroke-linejoin="round"/>
${small ? "" : `<g fill="#1a1a1a"><circle cx="224" cy="250" r="9"/><circle cx="288" cy="250" r="9"/></g>`}
${eye(212)}
${eye(300)}
${small ? "" : `<path d="M240 356q16 14 32 0" fill="none" stroke="#1a1a1a" stroke-width="7" stroke-linecap="round"/>`}
</g>
</svg>`;
}

// ---------- the line-art spider ----------
// The spider of the toolbar icon (icons/toolbar-source.webp) redrawn as vector lines, so it stays sharp at any size
// (the report cover prints it 14 cm wide). Coordinates are those of the original 1932px artwork; the drawing is
// symmetric about x = 966, so only the left legs are listed. Lines use currentColor: the page sets the colour.

type LegPath = (p: (pt: Pt) => string) => string;
const LINE_MID = 966;
const LINE_LEGS: LegPath[] = [
  (p) => `M${p([840, 862])} Q${p([752, 785])} ${p([706, 662])} L${p([768, 446])}`,
  (p) => `M${p([856, 944])} Q${p([735, 912])} ${p([632, 850])} L${p([547, 646])}`,
  (p) => `M${p([862, 966])} Q${p([735, 988])} ${p([614, 1052])} L${p([526, 1268])}`,
  (p) => `M${p([843, 1028])} Q${p([745, 1100])} ${p([684, 1208])} Q${p([700, 1350])} ${p([746, 1482])}`,
];

export function spiderLineLogo(label = "Netras spider"): string {
  const left = (pt: Pt) => `${pt[0]} ${pt[1]}`;
  const right = (pt: Pt) => `${2 * LINE_MID - pt[0]} ${pt[1]}`;
  const legs = LINE_LEGS.map((d) => `<path d="${d(left)}"/><path d="${d(right)}"/>`).join("");
  return (
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="390 392 1151 1151" role="img" aria-label="${label}">` +
    `<g fill="none" stroke="currentColor" stroke-width="28" stroke-linecap="round" stroke-linejoin="round">${legs}` +
    `<path d="M886 772 Q862 722 905 684"/><path d="M1046 772 Q1070 722 1027 684"/>` +
    `<ellipse cx="966" cy="866" rx="115" ry="118"/><ellipse cx="966" cy="1136" rx="146" ry="171"/>` +
    `<path d="M1055 1086 Q1078 1172 1030 1222" stroke-width="16"/><path d="M993 1251 L1005 1244" stroke-width="16"/></g></svg>`
  );
}
