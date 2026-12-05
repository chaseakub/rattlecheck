// The browser check. It runs the same scanner files as the command line
// (copied to ./src at build time) on files that never leave this page.
import { scanStatic } from './src/core.js';
import { BudgetError, parseExposedSchemas } from './src/model.js';
import { parseConfig } from './src/config.js';
import { renderCard } from './src/report/card-svg.js';
import { pickPaths, nameIn, SKIP_DIRS } from './pick.js';
import example from './example.js';

const PAGE_URL = 'https://chaseakub.github.io/rattlecheck/check/';
// The scanner holds every statement in memory. The largest of 1,000 public projects
// measured was 17 MB of SQL and took half a second. Past this, use the command line.
const MAX_SQL_BYTES = 25_000_000;
const MAX_STATEMENTS = 400_000;
const MAX_FILES_WALKED = 20_000;
const WANTED = /(\.sql|rattlecheck\.config\.json|config\.toml)$/i;

const $ = (id) => document.getElementById(id);
const el = (tag, className, text) => {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
};
const plural = (n, one, many = `${one}s`) => `${n.toLocaleString('en-US')} ${n === 1 ? one : many}`;
const SEVERITY = { critical: 'CRITICAL', high: 'HIGH', warning: 'CHECK' };

let lastReport = null;

function setStatus(text, isError = false) {
  const status = $('status');
  status.textContent = text;
  status.classList.toggle('error', isError);
  // A failed check must not leave the last project's grade on screen.
  if (isError) $('report').hidden = true;
}

// ---- Collecting files ------------------------------------------------------

/** Walks a dropped folder, keeping only files the check could use. */
async function walk(entry, prefix, out, seen) {
  if (seen.count > MAX_FILES_WALKED) return;
  if (entry.isFile) {
    seen.count += 1;
    if (!WANTED.test(entry.name)) return;
    out.set(prefix + entry.name, await new Promise((resolve, reject) => entry.file(resolve, reject)));
  } else if (entry.isDirectory && !SKIP_DIRS.has(entry.name)) {
    const reader = entry.createReader();
    for (;;) {
      const batch = await new Promise((resolve, reject) => reader.readEntries(resolve, reject));
      if (batch.length === 0) break;
      for (const child of batch) await walk(child, `${prefix}${entry.name}/`, out, seen);
    }
  }
}

async function fromDrop(dataTransfer) {
  // Entries have to be taken before the first await, or the browser drops them.
  const entries = [...dataTransfer.items].filter((i) => i.kind === 'file').map((i) => i.webkitGetAsEntry?.()).filter(Boolean);
  const out = new Map();
  if (entries.length === 0) {
    for (const file of dataTransfer.files) out.set(file.name, file);
    return out;
  }
  const seen = { count: 0 };
  for (const entry of entries) await walk(entry, '', out, seen);
  return out;
}

function fromInput(input) {
  const out = new Map();
  for (const file of input.files) out.set(file.webkitRelativePath || file.name, file);
  return out;
}

// ---- Running the check -----------------------------------------------------

async function textOf(source) {
  return typeof source === 'string' ? source : source.text();
}

/** @param {Map<string, File|string>} files  path to file (or its text) */
async function check(files) {
  $('drop').classList.add('busy');
  setStatus('Checking…');
  try {
    const picked = pickPaths([...files.keys()]);
    if (!picked) {
      setStatus('No .sql files in what you dropped. Look for the supabase/migrations folder in your project.', true);
      return;
    }
    const size = picked.sql.reduce((sum, p) => sum + (typeof files.get(p) === 'string' ? files.get(p).length : files.get(p).size), 0);
    if (size > MAX_SQL_BYTES) {
      setStatus(`That is ${(size / 1e6).toFixed(1)} MB of SQL, more than this page handles. Run npx rattlecheck@latest from your project folder instead.`, true);
      return;
    }
    const migrations = [];
    for (const p of picked.sql) migrations.push({ file: nameIn(picked.dir, p), sql: await textOf(files.get(p)) });

    const notes = [];
    let config = {};
    if (picked.config) {
      try {
        config = parseConfig(await textOf(files.get(picked.config)));
      } catch (e) {
        notes.push(`Your rattlecheck.config.json was skipped: ${e.message}`);
      }
    }
    const exposedSchemas = picked.toml ? parseExposedSchemas(await textOf(files.get(picked.toml))) : undefined;
    if (picked.elsewhere) notes.push(`${plural(picked.elsewhere, '.sql file')} in other folders ${picked.elsewhere === 1 ? 'was' : 'were'} left out. Only ${picked.dir || 'the top folder'} was checked.`);

    // Let the "Checking…" line paint before the scanner takes the thread.
    await new Promise((resolve) => setTimeout(resolve, 30));
    const prefix = picked.dir ? `${picked.dir}/` : '';
    const report = scanStatic({ migrations, config, exposedSchemas, maxStatements: MAX_STATEMENTS, fileOf: (f) => prefix + f });
    show(report, notes);
    setStatus('');
  } catch (e) {
    if (e instanceof BudgetError) setStatus('These migrations are larger than this page handles. Run npx rattlecheck@latest from your project folder instead.', true);
    else setStatus(`RattleCheck could not read these files: ${e.message}`, true);
  } finally {
    $('drop').classList.remove('busy');
  }
}

// ---- Showing the report ----------------------------------------------------

function findingItem(f) {
  const li = el('li');
  li.append(el('span', `sev sev-${f.severity}`, SEVERITY[f.severity] ?? f.severity));
  li.append(el('p', 'plain', f.plain));
  const todo = el('p', 'todo');
  todo.append(el('b', '', 'What to do: '), f.todo);
  li.append(todo);
  if (f.ifIntended) {
    li.append(el('p', 'intended', f.ifIntended.note));
    li.append(el('pre', 'snippet', f.ifIntended.entry));
  }
  const details = el('details');
  details.append(el('summary', '', 'Where it is and the exact fix'));
  if (f.file) details.append(el('p', 'where', `${f.file}${f.line ? `:${f.line}` : ''}`));
  details.append(el('p', 'rule', `${f.rule} ${f.title}. ${f.message}`));
  if (f.fix) details.append(el('pre', 'snippet', f.fix));
  li.append(details);
  return li;
}

function fillNotes(node, lines) {
  node.replaceChildren(...lines.map((line) => el('p', '', line)));
  node.hidden = lines.length === 0;
}

function show(report, notes) {
  lastReport = report;
  const g = report.grade;
  const { checked, open } = report.doors;
  const key = g.letter === 'N/A' ? 'NA' : g.letter;

  $('grade-badge').className = `grade-badge grade-${key}${key === 'NA' ? ' na' : ''}`;
  $('grade-letter').textContent = g.letter;
  $('grade-kicker').textContent = checked === 0 ? 'Nothing to grade' : `Grade ${g.letter}`;
  $('report-title').textContent = `${g.label}.`;
  $('doors-line').textContent = checked === 0
    ? 'These files define no tables or functions, so there was nothing to check.'
    : `${plural(checked, 'door')} checked, ${open} open.`;

  $('clean-line').hidden = !(report.findings.length === 0 && checked > 0 && report.coverage.ok);
  $('findings').replaceChildren(...report.findings.map(findingItem));
  $('findings').hidden = report.findings.length === 0;

  fillNotes($('allowed'), report.allowed.length
    ? [`${plural(report.allowed.length, 'finding')} allowed by your rattlecheck.config.json:`, ...report.allowed.map((a) => `${a.rule} ${a.name}: ${a.reason}`)]
    : []);
  fillNotes($('warnings'), [...notes, ...report.configWarnings]);

  const c = report.coverage;
  $('coverage').textContent = `Checked ${plural(c.files, 'migration file')}, ${plural(c.statements, 'statement')}: ${plural(c.tables, 'table')}, ${plural(c.functions, 'function')}. Exposed schemas: ${c.exposedSchemas.join(', ')}.`;
  const skipped = c.doBlocks?.skipped ?? 0;
  $('skipped').hidden = skipped === 0;
  $('skipped').textContent = `${plural(skipped, 'statement')} inside DO blocks could not be followed (conditional, or built at run time) and ${skipped === 1 ? 'was' : 'were'} not counted.`;

  const card = $('card');
  card.src = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(renderCard(report))}`;
  card.alt = `RattleCheck grade ${g.letter}: ${plural(checked, 'door')} checked, ${open} open.`;
  $('share-status').textContent = '';

  $('report').hidden = false;
  $('report-title').focus({ preventScroll: true });
  $('report').scrollIntoView({ behavior: 'smooth', block: 'start' });
}

// ---- Sharing ---------------------------------------------------------------

function save(blob, name) {
  const url = URL.createObjectURL(blob);
  const link = el('a');
  link.href = url;
  link.download = name;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

async function downloadCard() {
  if (!lastReport) return;
  const svg = renderCard(lastReport);
  const name = `rattlecheck-grade-${lastReport.grade.letter.replace('/', '')}`;
  try {
    const image = new Image();
    image.src = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}`;
    await image.decode();
    const canvas = el('canvas');
    canvas.width = 1200;
    canvas.height = 630;
    canvas.getContext('2d').drawImage(image, 0, 0, 1200, 630);
    const png = await new Promise((resolve) => canvas.toBlob(resolve, 'image/png'));
    if (!png) throw new Error('no image');
    save(png, `${name}.png`);
  } catch {
    // Some browsers will not turn an SVG into a PNG. The SVG is the same card.
    save(new Blob([svg], { type: 'image/svg+xml' }), `${name}.svg`);
  }
  $('share-status').textContent = 'Card downloaded.';
}

function postText(report) {
  const { checked, open } = report.doors;
  const first = open === 0
    ? `RattleCheck graded my Supabase migrations ${report.grade.letter}: ${plural(checked, 'door')} checked, none open.`
    : `RattleCheck graded my Supabase migrations ${report.grade.letter}: ${plural(checked, 'door')} checked, ${open} open. Fixing ${open === 1 ? 'it' : 'them'} now.`;
  return `${first}\n\nCheck yours in the browser. Nothing gets uploaded:\n${PAGE_URL}`;
}

async function copyPost() {
  if (!lastReport) return;
  const text = postText(lastReport);
  try {
    await navigator.clipboard.writeText(text);
    $('share-status').textContent = 'Post copied.';
  } catch {
    $('share-status').textContent = text;
  }
}

// ---- Wiring ----------------------------------------------------------------

const drop = $('drop');
for (const type of ['dragenter', 'dragover']) {
  drop.addEventListener(type, (event) => {
    event.preventDefault();
    drop.classList.add('over');
  });
}
drop.addEventListener('dragleave', (event) => {
  if (!drop.contains(event.relatedTarget)) drop.classList.remove('over');
});
drop.addEventListener('drop', async (event) => {
  event.preventDefault();
  drop.classList.remove('over');
  await check(await fromDrop(event.dataTransfer));
});
// A file dropped beside the box should not navigate away from the page.
for (const type of ['dragover', 'drop']) window.addEventListener(type, (event) => event.preventDefault());

$('choose-folder').addEventListener('click', () => $('folder-input').click());
$('choose-files').addEventListener('click', () => $('files-input').click());
for (const id of ['folder-input', 'files-input']) {
  $(id).addEventListener('change', async (event) => {
    await check(fromInput(event.target));
    event.target.value = '';
  });
}
$('try-example').addEventListener('click', () => check(new Map(example.map((f) => [f.path, f.text]))));
$('paste-run').addEventListener('click', () => {
  const sql = $('paste-sql').value;
  if (sql.trim()) check(new Map([['pasted.sql', sql]]));
  else setStatus('Paste some SQL first.', true);
});
$('download-card').addEventListener('click', downloadCard);
$('copy-text').addEventListener('click', copyPost);
$('again').addEventListener('click', () => {
  $('report').hidden = true;
  $('check-title').scrollIntoView({ behavior: 'smooth', block: 'start' });
});

// Buttons start disabled in the HTML so nothing can be clicked before this file has loaded.
for (const id of ['choose-folder', 'choose-files', 'try-example', 'paste-run']) $(id).disabled = false;
