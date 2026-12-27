/**
 * Accessible shields-compatible SVG badge generator (/badges/<slug>.svg).
 * Enforces invariant E7: renders strictly from hardcoded catalog display_name +
 * fixed status enum label + WCAG-verified colors; never accepts incident prose.
 */

import { STATUS_COLORS, STATUS_LABELS } from "../catalog.ts";
import { escapeXml } from "../sanitize.ts";
import type { CanonicalStatus, ServiceConfig } from "../types.ts";

const LABEL_BG = "#1e293b";
const LABEL_FG = "#f8fafc";
const HEIGHT = 20;
const XML10_DISALLOWED_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\uFFFE\uFFFF]/g;

function escapeXml10(text: string): string {
  return escapeXml(text.replace(XML10_DISALLOWED_RE, ""));
}

function estimateTextWidth(text: string): number {
  let width = 0;
  for (const ch of text) {
    if (ch === "i" || ch === "l" || ch === "I" || ch === " " || ch === "." || ch === "-") {
      width += 3.8;
    } else if (ch === "m" || ch === "w" || ch === "M" || ch === "W") {
      width += 8.6;
    } else if (ch >= "A" && ch <= "Z") {
      width += 7.0;
    } else {
      width += 6.1;
    }
  }
  return Math.ceil(width) + 14;
}

/**
 * Renders a static accessible SVG badge strictly from hardcoded catalog metadata
 * and the fixed CanonicalStatus enum.
 */
export function buildBadgeSvg(service: ServiceConfig, status: CanonicalStatus): string {
  const safeStatus: CanonicalStatus =
    service.adapter === "official_link_only"
      ? "link_only"
      : Object.prototype.hasOwnProperty.call(STATUS_LABELS, status)
        ? status
        : "unknown";
  const leftText = service.display_name.replace(XML10_DISALLOWED_RE, "");
  const rightText = STATUS_LABELS[safeStatus];
  const rightColors = STATUS_COLORS[safeStatus];

  const leftWidth = Math.max(48, estimateTextWidth(leftText));
  const rightWidth = Math.max(58, estimateTextWidth(rightText));
  const totalWidth = leftWidth + rightWidth;

  const leftCenterX = (leftWidth / 2).toFixed(1);
  const rightCenterX = (leftWidth + rightWidth / 2).toFixed(1);
  const accessibleText = `${leftText}: ${rightText}`;

  const escapedLeft = escapeXml10(leftText);
  const escapedRight = escapeXml10(rightText);
  const escapedAria = escapeXml10(accessibleText);

  return [
    `<svg xmlns="http://www.w3.org/2000/svg" width="${totalWidth}" height="${HEIGHT}" role="img" aria-label="${escapedAria}" viewBox="0 0 ${totalWidth} ${HEIGHT}">`,
    `  <title>${escapedAria}</title>`,
    `  <rect width="${leftWidth}" height="${HEIGHT}" rx="3" fill="${LABEL_BG}"/>`,
    `  <rect x="${leftWidth}" width="${rightWidth}" height="${HEIGHT}" rx="3" fill="${rightColors.bg}"/>`,
    `  <rect x="${Math.max(0, leftWidth - 3)}" width="6" height="${HEIGHT}" fill="${LABEL_BG}"/>`,
    `  <rect x="${leftWidth}" width="3" height="${HEIGHT}" fill="${rightColors.bg}"/>`,
    `  <g text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">`,
    `    <text x="${leftCenterX}" y="14" fill="${LABEL_FG}">${escapedLeft}</text>`,
    `    <text x="${rightCenterX}" y="14" fill="${rightColors.fg}">${escapedRight}</text>`,
    "  </g>",
    "</svg>\n",
  ].join("\n");
}
