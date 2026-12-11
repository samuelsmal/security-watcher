// Watchlist matching: case-insensitive, term must start at a word boundary ("hack" matches "hackers",
// "Kafka" matches "Kafka's", "ai" would not match "retail").

const esc = (s) => s.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');

export function compileTerms(terms) {
  return terms.map((t) => ({ term: t, re: new RegExp(`(?<![\\p{L}\\p{N}])${esc(t)}`, 'iu') }));
}

export function makeMatcher(watchlist) {
  const areas = Object.entries(watchlist.areas).map(([name, a]) => ({ name, terms: compileTerms(a.terms ?? []) }));
  const incident = compileTerms(watchlist.incidentTerms ?? []);
  return {
    /** → { areas: [name], terms: [term], incident: bool } */
    match(text) {
      const hitAreas = [];
      const hitTerms = new Set();
      for (const a of areas) {
        const hits = a.terms.filter((t) => t.re.test(text)).map((t) => t.term);
        if (hits.length) {
          hitAreas.push(a.name);
          hits.forEach((h) => hitTerms.add(h));
        }
      }
      return { areas: hitAreas, terms: [...hitTerms], incident: incident.some((t) => t.re.test(text)) };
    },
  };
}

/** Area names whose package list (for this ecosystem) contains the package; "*" matches all. */
export function areasForPackage(watchlist, ecosystem, pkg) {
  return Object.entries(watchlist.areas)
    .filter(([, a]) => {
      const list = a.packages?.[ecosystem] ?? [];
      return list.includes('*') || list.some((p) => p.toLowerCase() === String(pkg).toLowerCase());
    })
    .map(([name]) => name);
}

export function areasForKev(watchlist, vendor, product) {
  const v = String(vendor).toLowerCase();
  const p = String(product).toLowerCase();
  return Object.entries(watchlist.areas)
    .filter(([, a]) => (a.kev ?? []).some((k) => v.includes(k.vendor.toLowerCase()) && (!k.product || p.includes(k.product.toLowerCase()))))
    .map(([name]) => name);
}
