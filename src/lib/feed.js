// Minimal RSS 2.0 / Atom item extractor (no dependency). Returns raw strings; callers clean them.

const tag = (xml, name) => {
  const m = xml.match(new RegExp(`<${name}(?:\\s[^>]*)?>([\\s\\S]*?)</${name}>`, 'i'));
  return m ? m[1] : '';
};

function atomLink(entry) {
  const links = [...entry.matchAll(/<link\b([^>]*?)\/?>/gi)].map((m) => m[1]);
  const pick = links.find((a) => /rel=["']alternate["']/i.test(a)) ?? links.find((a) => !/rel=/i.test(a)) ?? links[0];
  return pick?.match(/href=["']([^"']+)["']/i)?.[1] ?? '';
}

const unCdata = (s) => s.replace(/^\s*<!\[CDATA\[([\s\S]*?)\]\]>\s*$/, '$1').trim();

export function parseFeed(xml) {
  const items = [];
  for (const m of xml.matchAll(/<item\b[^>]*>([\s\S]*?)<\/item>/gi)) {
    const it = m[1];
    items.push({
      title: unCdata(tag(it, 'title')),
      link: unCdata(tag(it, 'link')) || unCdata(tag(it, 'guid')),
      summary: tag(it, 'description') || tag(it, 'content:encoded'),
      published: unCdata(tag(it, 'pubDate') || tag(it, 'dc:date')),
    });
  }
  for (const m of xml.matchAll(/<entry\b[^>]*>([\s\S]*?)<\/entry>/gi)) {
    const e = m[1];
    items.push({
      title: unCdata(tag(e, 'title')),
      link: atomLink(e),
      summary: tag(e, 'summary') || tag(e, 'content'),
      published: unCdata(tag(e, 'published') || tag(e, 'updated')),
    });
  }
  return items;
}

export function toIsoDate(s) {
  const d = new Date(s);
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}
