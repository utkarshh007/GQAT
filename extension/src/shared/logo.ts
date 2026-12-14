// The GQAT logo: the goat in the hexagon (icons/gqat-source.webp). scripts/make-icons.mjs renders it to the toolbar
// icons, icons/logo.svg (panel header, portal) and logo-data.ts, which this module wraps for pages that must carry
// their own images, such as the self-contained HTML report.
import { GQAT_LOGO_PNG } from "./logo-data.ts";

/** The logo as inline SVG text, scaling to its container. */
export function gqatLogo(label = "GQAT"): string {
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256" role="img" aria-label="${label}"><image width="256" height="256" href="${GQAT_LOGO_PNG}"/></svg>`;
}
