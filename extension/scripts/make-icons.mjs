// Writes the SpiderNetra logo (src/shared/logo.ts) to icons/: logo.svg for the panel, and PNG icons rendered by
// headless Chrome's canvas at 16/32 px (the bold "small" variant) and 48/128/512 px (the full logo).
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { spiderNetraLogo } from "../src/shared/logo.ts";
import { Browser } from "../test/e2e/chrome.ts";

const out = join(dirname(fileURLToPath(import.meta.url)), "..", "icons");
mkdirSync(out, { recursive: true });

const full = spiderNetraLogo();
const small = spiderNetraLogo({ small: true });
writeFileSync(join(out, "logo.svg"), full);

const SIZES = [
  { size: 16, svg: small },
  { size: 32, svg: small },
  { size: 48, svg: full },
  { size: 128, svg: full },
  { size: 512, svg: full },
];

const browser = await Browser.launch();
try {
  const page = await browser.newPage("about:blank");
  for (const { size, svg } of SIZES) {
    const dataUrl = await page.eval(`(async () => {
      const img = new Image();
      img.src = "data:image/svg+xml;base64," + ${JSON.stringify(Buffer.from(svg).toString("base64"))};
      await img.decode();
      const c = document.createElement("canvas");
      c.width = c.height = ${size};
      const g = c.getContext("2d");
      g.imageSmoothingQuality = "high";
      g.drawImage(img, 0, 0, ${size}, ${size});
      return c.toDataURL("image/png");
    })()`);
    const file = join(out, size === 512 ? "logo-512.png" : `icon-${size}.png`);
    writeFileSync(file, Buffer.from(dataUrl.split(",")[1], "base64"));
    console.log(`wrote ${file}`);
  }
} finally {
  await browser.close();
}
