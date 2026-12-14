// Deterministic pull-request checks. They run on the diff only (no model) and cannot be talked out
// of anything, so the comment always shows them next to the model's opinion.

const SENSITIVE = [
  { re: /^\.github\//, label: 'Changes CI workflows or repository automation' },
  { re: /^sources\.json$/, label: 'Changes the news sources' },
  { re: /^watchlist\.json$/, label: 'Changes the watchlist' },
  { re: /^profile\.md$/, label: 'Changes the profile the scoring policy is compiled from' },
  { re: /^src\/judge\//, label: 'Changes the judge (prompts, schemas or scorer)' },
  { re: /^src\/review\//, label: 'Changes this review flow' },
  { re: /^src\/lib\/(http|text)\.js$/, label: 'Changes network access or text sanitising' },
  { re: /^package(-lock)?\.json$/, label: 'Changes package metadata or dependencies' },
  { re: /^(LICENSE|NOTICE)$/, label: 'Changes licensing' },
  { re: /^site\//, label: 'Changes the public page' },
];

/** Files touched by a unified diff, with added and removed line counts. */
export function parseDiff(diff) {
  const files = [];
  let cur = null;
  for (const line of diff.split('\n')) {
    const m = line.match(/^diff --git a\/(.+?) b\/(.+)$/);
    if (m) {
      cur = { path: m[2], added: 0, removed: 0, addedLines: [] };
      files.push(cur);
    } else if (cur && line.startsWith('+') && !line.startsWith('+++')) {
      cur.added++;
      cur.addedLines.push(line.slice(1));
    } else if (cur && line.startsWith('-') && !line.startsWith('---')) cur.removed++;
  }
  return files;
}

export function checks(files) {
  const out = [];
  for (const s of SENSITIVE) {
    const hit = files.filter((f) => s.re.test(f.path)).map((f) => f.path);
    if (hit.length) out.push({ level: 'attention', text: s.label, files: hit.slice(0, 10) });
  }
  const added = files.flatMap((f) => f.addedLines.map((l) => ({ path: f.path, l })));
  const hosts = new Set();
  for (const { l } of added) for (const m of l.matchAll(/https?:\/\/([a-z0-9.-]+)/gi)) hosts.add(m[1].toLowerCase());
  if (hosts.size) out.push({ level: 'info', text: `Adds references to ${hosts.size} host(s)`, files: [...hosts].slice(0, 15) });
  const deps = files.find((f) => f.path === 'package.json' && f.addedLines.some((l) => /"(dev)?[dD]ependencies"/.test(l)));
  if (deps) out.push({ level: 'attention', text: 'Adds npm dependencies (the project has none by policy)', files: ['package.json'] });
  const secretish = added.filter(({ l }) => /(secrets\.|ANTHROPIC|NVD_API_KEY|GITHUB_TOKEN|process\.env)/.test(l));
  if (secretish.length) out.push({ level: 'attention', text: 'Touches secrets or environment variables', files: [...new Set(secretish.map((x) => x.path))].slice(0, 10) });
  const execish = added.filter(({ l }) => /(child_process|\beval\(|new Function\(|curl |wget |\| *(ba)?sh\b)/.test(l));
  if (execish.length) out.push({ level: 'attention', text: 'Adds process execution, eval or download-and-run code', files: [...new Set(execish.map((x) => x.path))].slice(0, 10) });
  const big = files.reduce((n, f) => n + f.added + f.removed, 0);
  if (big > 1500) out.push({ level: 'info', text: `Large change: ${big} lines`, files: [] });
  return out;
}

/** Markdown for the job summary. Paths are diff-controlled, so they are shown as inert code. */
export function summary(files, out) {
  const safe = (s) => String(s).replace(/[`\r\n<>|]/g, ' ').slice(0, 160);
  const lines = ['### Pull request checks (deterministic, no model)', '', `${files.length} file(s) changed.`, ''];
  if (!out.length) lines.push('- Nothing sensitive touched.');
  for (const c of out) lines.push(`- ${c.level === 'attention' ? '⚠️' : 'ℹ️'} ${c.text}${c.files.length ? `: ${c.files.map((f) => `\`${safe(f)}\``).join(', ')}` : ''}`);
  lines.push('', 'These checks flag areas a maintainer reviews with extra care. They never fail the build.');
  return lines.join('\n');
}

async function main() {
  const { readFile, appendFile } = await import('node:fs/promises');
  const diff = await readFile(process.argv[2], 'utf8');
  const files = parseDiff(diff);
  const out = checks(files);
  const md = summary(files, out);
  if (process.env.GITHUB_STEP_SUMMARY) await appendFile(process.env.GITHUB_STEP_SUMMARY, `${md}\n`);
  for (const c of out.filter((x) => x.level === 'attention')) console.log(`::warning title=Needs careful review::${c.text.replace(/[\r\n:]/g, ' ')}`);
  console.log(JSON.stringify({ files: files.length, attention: out.filter((x) => x.level === 'attention').length }));
}

if (import.meta.url === `file://${process.argv[1]}`) await main();
