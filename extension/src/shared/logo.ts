// The SpiderNetra logo as SVG text: a silver mechanical spider with a red "netra" (eye) lens at its heart, on a dark
// red disc of web and circuit lines. One source for the toolbar icons (scripts/make-icons.mjs), the panel header and
// the HTML report. `small` drops the fine web and circuit detail and thickens the legs so 16-32 px icons stay legible.

type Pt = [number, number];

// Left legs (the right side mirrors them): body joint, knee, claw tip, and the claw's curve control point.
const LEGS: { base: Pt; knee: Pt; ctrl: Pt; tip: Pt }[] = [
  { base: [236, 214], knee: [150, 128], ctrl: [150, 70], tip: [212, 52] },
  { base: [224, 238], knee: [108, 200], ctrl: [70, 140], tip: [98, 92] },
  { base: [224, 282], knee: [108, 318], ctrl: [70, 378], tip: [100, 426] },
  { base: [236, 304], knee: [152, 388], ctrl: [150, 446], tip: [212, 462] },
];

const mirror = ([x, y]: Pt): Pt => [512 - x, y];
const r1 = (n: number) => Math.round(n * 10) / 10;
const at = (r: number, deg: number): Pt => [r1(256 + r * Math.cos((deg * Math.PI) / 180)), r1(256 + r * Math.sin((deg * Math.PI) / 180))];

/** A spider-web ring: straight threads that sag slightly toward the centre between spokes. */
function webRing(r: number, spokes: number): string {
  let d = "";
  for (let i = 0; i < spokes; i++) {
    const a = (360 / spokes) * i;
    const [x, y] = at(r, a);
    const [cx, cy] = at(r * 0.9, a + 180 / spokes);
    const [nx, ny] = at(r, a + 360 / spokes);
    d += `${i ? "" : `M${x} ${y}`}Q${cx} ${cy} ${nx} ${ny}`;
  }
  return `<path d="${d}Z"/>`;
}

/** A circuit trace from radius r0 outwards, with one bend and a pad at the end. */
function trace(deg: number, r0: number, r1_: number, bend: number): string {
  const [x0, y0] = at(r0, deg);
  const [x1, y1] = at(r1_ - 26, deg);
  const [x2, y2] = at(r1_, deg + bend);
  return `<path d="M${x0} ${y0}L${x1} ${y1}L${x2} ${y2}" fill="none"/><circle cx="${x2}" cy="${y2}" r="5"/>`;
}

export function spiderNetraLogo(opts: { small?: boolean; idPrefix?: string } = {}): string {
  const small = !!opts.small;
  const p = opts.idPrefix ?? "sn";
  const legW = small ? 34 : 20;
  const legs = [...LEGS, ...LEGS.map((l) => ({ base: mirror(l.base), knee: mirror(l.knee), ctrl: mirror(l.ctrl), tip: mirror(l.tip) }))];
  const legPath = (l: (typeof legs)[number]) => `M${l.base[0]} ${l.base[1]}L${l.knee[0]} ${l.knee[1]}Q${l.ctrl[0]} ${l.ctrl[1]} ${l.tip[0]} ${l.tip[1]}`;

  const web = small
    ? ""
    : `<g fill="none" stroke="#d42a45" stroke-opacity=".5" stroke-width="2.5" stroke-linejoin="round">${[0, 30, 60, 90, 120, 150].map((a) => {
        const [x0, y0] = at(214, a);
        const [x1, y1] = at(214, a + 180);
        return `<path d="M${x0} ${y0}L${x1} ${y1}"/>`;
      }).join("")}${[92, 140, 184].map((r) => webRing(r, 12)).join("")}</g>
<g fill="#e0485e" stroke="#e0485e" stroke-opacity=".6" fill-opacity=".8" stroke-width="2.5" fill-rule="nonzero">${[
        trace(12, 104, 206, 10),
        trace(-14, 150, 210, -8),
        trace(168, 104, 206, -10),
        trace(194, 150, 210, 8),
        trace(78, 196, 222, 6),
        trace(102, 196, 222, -6),
      ].join("")}</g>`;

  const joints = small
    ? ""
    : legs.map((l) => `<circle cx="${l.knee[0]}" cy="${l.knee[1]}" r="12" fill="url(#${p}-silver)" stroke="#2a0509" stroke-width="3"/><circle cx="${l.knee[0]}" cy="${l.knee[1]}" r="5" fill="#d5193a"/>`).join("");

  const accents = small
    ? ""
    : `<g fill="none" stroke="#c4122f" stroke-width="5" stroke-linecap="round">${legs.map((l) => `<path d="M${r1(l.base[0] + (l.knee[0] - l.base[0]) * 0.18)} ${r1(l.base[1] + (l.knee[1] - l.base[1]) * 0.18)}L${r1(l.base[0] + (l.knee[0] - l.base[0]) * 0.78)} ${r1(l.base[1] + (l.knee[1] - l.base[1]) * 0.78)}"/>`).join("")}</g>`;

  const abdomenMarks = small
    ? `<path d="M256 352l-18 18 18 26 18-26z" fill="#d5193a"/>`
    : `<g fill="none" stroke="#c4122f" stroke-width="7" stroke-linecap="round" stroke-linejoin="round"><path d="M232 338l24 16 24-16"/><path d="M238 362l18 13 18-13"/></g><path d="M256 384l-12 10 12 18 12-18z" fill="#d5193a"/>`;

  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" role="img" aria-label="SpiderNetra logo">
<defs>
<radialGradient id="${p}-bg" cx="50%" cy="44%" r="60%"><stop offset="0" stop-color="#701221"/><stop offset=".62" stop-color="#3d0710"/><stop offset="1" stop-color="#1c0306"/></radialGradient>
<linearGradient id="${p}-silver" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#ffffff"/><stop offset=".5" stop-color="#dfe3e8"/><stop offset="1" stop-color="#9da4ae"/></linearGradient>
<radialGradient id="${p}-lens" cx="40%" cy="36%" r="70%"><stop offset="0" stop-color="#ff7084"/><stop offset=".42" stop-color="#e3143a"/><stop offset="1" stop-color="#6d0011"/></radialGradient>
<radialGradient id="${p}-glow" cx="50%" cy="50%" r="50%"><stop offset="0" stop-color="#ff2d50" stop-opacity=".55"/><stop offset="1" stop-color="#ff2d50" stop-opacity="0"/></radialGradient>
</defs>
<circle cx="256" cy="256" r="244" fill="url(#${p}-bg)"/>
${web}
<circle cx="256" cy="256" r="236" fill="none" stroke="url(#${p}-silver)" stroke-width="${small ? 18 : 9}"/>
${small ? "" : `<circle cx="256" cy="256" r="222" fill="none" stroke="#b3122e" stroke-opacity=".7" stroke-width="2.5"/>`}
<g fill="none" stroke-linecap="round" stroke-linejoin="round">
<g stroke="#22040a" stroke-width="${legW + 8}">${legs.map((l) => `<path d="${legPath(l)}"/>`).join("")}</g>
<g stroke="url(#${p}-silver)" stroke-width="${legW}">${legs.map((l) => `<path d="${legPath(l)}"/>`).join("")}</g>
</g>
${accents}
${joints}
<path d="M240 176q-10-22 4-38M272 176q10-22-4-38" fill="none" stroke="url(#${p}-silver)" stroke-width="${small ? 14 : 9}" stroke-linecap="round"/>
<ellipse cx="256" cy="196" rx="38" ry="32" fill="url(#${p}-silver)" stroke="#22040a" stroke-width="5"/>
${small ? "" : `<circle cx="256" cy="190" r="11" fill="url(#${p}-lens)" stroke="#22040a" stroke-width="3"/>`}
<path d="M210 322q0 54 46 104q46-50 46-104q-46-18-92 0z" fill="url(#${p}-silver)" stroke="#22040a" stroke-width="5"/>
${abdomenMarks}
<circle cx="256" cy="262" r="96" fill="url(#${p}-glow)"/>
<circle cx="256" cy="262" r="${small ? 72 : 62}" fill="url(#${p}-silver)" stroke="#22040a" stroke-width="5"/>
<circle cx="256" cy="262" r="${small ? 56 : 49}" fill="#1b0307"/>
${small ? "" : `<circle cx="256" cy="262" r="41" fill="none" stroke="#9da4ae" stroke-width="3"/>`}
<circle cx="256" cy="262" r="${small ? 44 : 33}" fill="url(#${p}-lens)"/>
<circle cx="256" cy="262" r="${small ? 16 : 12}" fill="#2a0008"/>
<ellipse cx="${small ? 240 : 244}" cy="${small ? 246 : 249}" rx="${small ? 13 : 9}" ry="${small ? 9 : 6}" fill="#fff" fill-opacity=".85" transform="rotate(-30 ${small ? 240 : 244} ${small ? 246 : 249})"/>
</svg>`;
}
