// Minimal npm registry checks for MCP server packages. Only package names are sent.
const REGISTRY = (process.env.HOOKPROBE_REGISTRY || 'https://registry.npmjs.org').replace(/\/$/, '');
const DOWNLOADS = 'https://api.npmjs.org/downloads/point/last-week';
const UA = 'hookprobe (+https://www.npmjs.com/package/hookprobe)';
const memo = new Map();
const once = (k, fn) => (memo.has(k) ? memo.get(k) : (memo.set(k, fn()), memo.get(k)));
const enc = (n) => n.replace('/', '%2F');

async function getJson(url) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), 10000);
  try {
    const res = await fetch(url, { headers: { 'user-agent': UA, accept: 'application/json' }, signal: ctrl.signal });
    if (res.status === 404) return null;
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return await res.json();
  } finally {
    clearTimeout(t);
  }
}

/** { exists, deprecated, latest } — from the small "latest" manifest. */
export function npmLatest(name) {
  return once(`l:${name}`, async () => {
    const doc = await getJson(`${REGISTRY}/${enc(name)}/latest`);
    if (!doc) return { exists: false };
    return { exists: true, latest: doc.version, deprecated: typeof doc.deprecated === 'string' ? doc.deprecated : null };
  });
}

export function weeklyDownloads(name) {
  return once(`d:${name}`, async () => (await getJson(`${DOWNLOADS}/${enc(name)}`).catch(() => null))?.downloads ?? null);
}

/** One-keystroke variants ("expresss" → "express"). */
export function typoVariants(name) {
  const scope = name.startsWith('@') ? name.slice(0, name.indexOf('/') + 1) : '';
  const s = name.slice(scope.length);
  const out = new Set();
  for (let i = 0; i < s.length; i++) out.add(s.slice(0, i) + s.slice(i + 1));
  for (let i = 0; i < s.length - 1; i++) out.add(s.slice(0, i) + s[i + 1] + s[i] + s.slice(i + 2));
  out.add(s.replace(/[-_.]/g, ''));
  for (const sep of ['-', '_', '.']) out.add(s.replace(/[-_.]/g, sep));
  out.delete(s);
  return [...out].filter((v) => v.length >= 2 && /^[a-z0-9][a-z0-9._-]*$/.test(v)).map((v) => scope + v);
}

/** The most popular package one keystroke away, if it dwarfs `name`. */
export async function popularTwin(name, ownDownloads) {
  const variants = typoVariants(name).filter((v) => !v.startsWith('@'));
  let best = null;
  for (let i = 0; i < variants.length; i += 128) {
    const doc = await getJson(`${DOWNLOADS}/${variants.slice(i, i + 128).join(',')}`).catch(() => null);
    for (const [n, v] of Object.entries(doc || {})) {
      if (v?.downloads && (!best || v.downloads > best.downloads)) best = { name: n, downloads: v.downloads };
    }
  }
  return best && best.downloads >= 10000 && best.downloads >= 100 * (ownDownloads ?? 0) ? best : null;
}
