// Writes the extension's images to icons/, rendered by headless Chrome's canvas:
//   - logo.svg and logo-512.png: the SpiderNetra logo (src/shared/logo.ts), used by the panel, report and portal;
//   - icon-16/32/48/128.png: the toolbar and extension-page icon, from the spider artwork in toolbar-source.webp
//     (a 512px square already cropped tight round the spider, so it fills the icon). The artwork's light background
//     is made transparent, so the icon sits on the toolbar like the browser's own, and the lines are drawn in the
//     brand red, which reads on light and dark toolbars alike (the original navy vanishes on a dark one). The lines
//     are thin, so for the small sizes they are thickened first (a dark dilation) or they would fade at 16 px.
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { spiderNetraLogo } from "../src/shared/logo.ts";
import { Browser } from "../test/e2e/chrome.ts";

const out = join(dirname(fileURLToPath(import.meta.url)), "..", "icons");
mkdirSync(out, { recursive: true });

const full = spiderNetraLogo();
writeFileSync(join(out, "logo.svg"), full);

const toolbar = readFileSync(join(out, "toolbar-source.webp")).toString("base64");
/** Toolbar sizes and how far (in master pixels) to thicken the lines before scaling down. */
/** The icon's line colour: SpiderNetra red, legible on light (#f1f3f4) and dark (#35363a) toolbars. */
const LINE = [228, 52, 74];
const TOOLBAR = [
  { size: 16, thicken: 11 },
  { size: 32, thicken: 6 },
  { size: 48, thicken: 3 },
  { size: 128, thicken: 0 },
];

const save = (name, dataUrl) => {
  const file = join(out, name);
  writeFileSync(file, Buffer.from(dataUrl.split(",")[1], "base64"));
  console.log(`wrote ${file}`);
};

const browser = await Browser.launch();
try {
  const page = await browser.newPage("about:blank");
  save(
    "logo-512.png",
    await page.eval(`(async () => {
      const img = new Image();
      img.src = "data:image/svg+xml;base64," + ${JSON.stringify(Buffer.from(full).toString("base64"))};
      await img.decode();
      const c = document.createElement("canvas");
      c.width = c.height = 512;
      const g = c.getContext("2d");
      g.imageSmoothingQuality = "high";
      g.drawImage(img, 0, 0, 512, 512);
      return c.toDataURL("image/png");
    })()`),
  );
  const icons = await page.eval(`(async () => {
    const img = new Image();
    img.src = "data:image/webp;base64,${toolbar}";
    await img.decode();
    const M = img.naturalWidth;
    const canvas = (s) => { const c = document.createElement("canvas"); c.width = c.height = s; return c; };
    const master = canvas(M);
    master.getContext("2d").drawImage(img, 0, 0);
    // Thicken the dark lines: draw the image over itself shifted round a disc, keeping the darker pixel each time.
    const thicken = (r) => {
      if (!r) return master;
      const c = canvas(M), g = c.getContext("2d");
      g.drawImage(master, 0, 0);
      g.globalCompositeOperation = "darken";
      for (let dx = -r; dx <= r; dx++) for (let dy = -r; dy <= r; dy++) if (dx * dx + dy * dy <= r * r) g.drawImage(master, dx, dy);
      return c;
    };
    // Darkness becomes opacity: the light background goes fully transparent, the lines fully opaque, and the soft
    // edges between stay smooth.
    const cutOut = (from) => {
      const c = canvas(M), g = c.getContext("2d");
      g.drawImage(from, 0, 0);
      const d = g.getImageData(0, 0, M, M), px = d.data;
      for (let i = 0; i < px.length; i += 4) {
        const lum = 0.2126 * px[i] + 0.7152 * px[i + 1] + 0.0722 * px[i + 2];
        const a = Math.max(0, Math.min(1, (215 - lum) / (215 - 60)));
        px[i] = ${LINE[0]}; px[i + 1] = ${LINE[1]}; px[i + 2] = ${LINE[2]}; px[i + 3] = Math.round(a * 255);
      }
      g.putImageData(d, 0, 0);
      return c;
    };
    const render = (from, size) => {
      // Halve step by step: one big jump would drop the thin lines.
      let cur = from, s = M;
      while (s / 2 >= size * 2) { const n = canvas(s / 2), ng = n.getContext("2d"); ng.imageSmoothingQuality = "high"; ng.drawImage(cur, 0, 0, s / 2, s / 2); cur = n; s /= 2; }
      const c = canvas(size), g = c.getContext("2d");
      g.imageSmoothingQuality = "high";
      g.drawImage(cur, 0, 0, size, size);
      return c.toDataURL("image/png");
    };
    const out = {};
    for (const t of ${JSON.stringify(TOOLBAR)}) out[t.size] = render(cutOut(thicken(t.thicken)), t.size);
    return out;
  })()`);
  for (const { size } of TOOLBAR) save(`icon-${size}.png`, icons[size]);
} finally {
  await browser.close();
}
