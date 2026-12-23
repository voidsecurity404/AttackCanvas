// Dark line icons drawn inside graph nodes (paths from Lucide, ISC licence),
// so the type is readable without relying on colour. Small, numerous kinds
// (ports, URLs…) get none: at 16 px it would only be noise.
const PATHS: Record<string, string> = {
  root: '<circle cx="12" cy="12" r="10"/><circle cx="12" cy="12" r="6"/><circle cx="12" cy="12" r="2"/>',
  domain: '<circle cx="12" cy="12" r="10"/><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"/><path d="M2 12h20"/>',
  ip: '<rect width="20" height="8" x="2" y="2" rx="2"/><rect width="20" height="8" x="2" y="14" rx="2"/><path d="M6 6h.01M6 18h.01"/>',
  external: '<path d="M15 3h6v6"/><path d="M10 14 21 3"/><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/>',
  service: '<path d="m7 11 2-2-2-2"/><path d="M11 13h4"/><rect width="18" height="18" x="3" y="3" rx="2"/>',
  cve: '<path d="M12 20v-9"/><path d="M14 7a4 4 0 0 1 4 4v3a6 6 0 0 1-12 0v-3a4 4 0 0 1 4-4z"/><path d="M6 13H2M22 13h-4M9 7.1V6a3 3 0 1 1 6 0v1.1"/>',
  finding: '<path d="M12 6v7"/><path d="M12 18h.01"/>',
};
PATHS.subdomain = PATHS.domain;

const cache = new Map<string, string>();

/** data: URI of the icon of a node kind, or "" when it has none. */
export function glyph(kind: string, root = false): string {
  const key = root ? "root" : kind;
  const p = PATHS[key];
  if (!p) return "";
  let uri = cache.get(key);
  if (!uri) {
    const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="#0b1120" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round">${p}</svg>`;
    uri = "data:image/svg+xml;utf8," + encodeURIComponent(svg);
    cache.set(key, uri);
  }
  return uri;
}
