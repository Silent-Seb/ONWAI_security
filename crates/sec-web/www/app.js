// The page builds one form per command from the tool's own description (`describe()`), runs `run()` of the WebAssembly module, and shows
// the output. Nothing here knows about 3GPP: every rule is in the Rust code the command line also runs.
import init, { run, describe, version } from './pkg/sec_web.js';

const $ = (sel, root = document) => root.querySelector(sel);
const el = (tag, attrs = {}, ...children) => {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'class') e.className = v;
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (v !== false && v !== null && v !== undefined) e.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children.flat()) e.append(c);
  return e;
};

const TITLES = {
  kdf: 'KDF', milenage: 'Milenage', tuak: 'TUAK', aka: 'AKA', eps: '4G keys', '5g': '5G keys', eap: "EAP-AKA'", mobility: 'Mobility',
  n3gpp: 'Non-3GPP', akma: 'AKMA', nas: 'NAS', suci: 'SUCI', selftest: 'Self-test', chain: 'Key chain', cipher: 'Cipher', mac: 'MAC',
};

let spec, examples;
let current = { cmd: null, leaf: null };

const shellQuote = (s) => (/^[A-Za-z0-9_@%+=:,./-]+$/.test(s) ? s : `'${s.replace(/'/g, `'\\''`)}'`);

/** The argument list of the tool for the values in the form. Values always use the `--name=value` form, so a value may start with `-`. */
function buildArgs(leaf, form, opts) {
  const a = ['onwai-sec'];
  if (opts.json) a.push('--json');
  if (opts.explain) a.push('--explain');
  a.push(...leaf.path);
  for (const arg of leaf.args) {
    const input = form.elements[arg.id];
    if (!input) continue;
    if (arg.flag) {
      if (input.checked) a.push(`--${arg.long}`);
      continue;
    }
    const v = input.value.trim();
    if (v === '') continue;
    const values = arg.multiple ? v.split(/\s+/) : [v];
    for (const x of values) a.push(arg.long ? `--${arg.long}=${x}` : x);
  }
  return a;
}

function leaves(cmd) {
  return cmd.subcommands.length ? cmd.subcommands.flatMap(leaves) : [cmd];
}

function renderField(arg) {
  const id = `f-${arg.id}`;
  const label = el('label', { for: id }, arg.positional ? arg.id : `--${arg.long}`, arg.required ? el('span', { class: 'req', title: 'required' }, ' *') : '');
  let input;
  if (arg.flag) {
    input = el('input', { type: 'checkbox', id, name: arg.id });
    return el('div', { class: 'field flag' }, el('label', { for: id }, input, ` --${arg.long}`), arg.help ? el('div', { class: 'help' }, arg.help) : '');
  }
  if (arg.choices.length) {
    input = el('select', { id, name: arg.id }, el('option', { value: '' }, arg.default ? `(default ${arg.default})` : '(choose)'), arg.choices.map((c) => el('option', { value: c }, c)));
  } else {
    input = el('input', { type: 'text', id, name: arg.id, autocomplete: 'off', spellcheck: 'false', placeholder: arg.default ?? '' });
  }
  return el('div', { class: 'field' }, label, input, arg.help ? el('div', { class: 'help' }, arg.help.split('\n')[0]) : '');
}

function fillExample(leaf, form) {
  const text = examples[leaf.path.join('/')];
  if (text === undefined) return false;
  form.reset();
  const tokens = text.split(/\s+/).filter(Boolean);
  const seen = new Map();
  for (let i = 0; i < tokens.length; i++) {
    if (!tokens[i].startsWith('--')) continue;
    const long = tokens[i].slice(2);
    const arg = leaf.args.find((x) => x.long === long);
    if (!arg) continue;
    const input = form.elements[arg.id];
    if (arg.flag) { input.checked = true; continue; }
    const value = tokens[++i];
    seen.set(arg.id, (seen.get(arg.id) ?? []).concat(value));
    if (input.tagName === 'SELECT' && ![...input.options].some((o) => o.value === value)) input.append(el('option', { value }, value)); // an alias
    input.value = seen.get(arg.id).join(' ');
  }
  return true;
}

function showResult(result, args) {
  const out = $('#out');
  const ok = result.code === 0;
  $('#badge').className = `badge ${ok ? 'ok' : 'fail'}`;
  $('#badge').textContent = ok ? 'exit 0' : `exit ${result.code}`;
  $('#cmdline').textContent = args.slice(1).length ? `onwai-sec ${args.slice(1).map(shellQuote).join(' ')}` : 'onwai-sec';
  out.replaceChildren(result.stdout, result.stderr ? el('span', { class: 'err' }, result.stderr) : '');
  out.dataset.code = String(result.code);
}

function renderLeaf(cmd, leaf) {
  current = { cmd, leaf };
  const holder = $('#leaf');
  holder.replaceChildren();
  const form = el('form', { id: 'form', onsubmit: (e) => { e.preventDefault(); go(); } }, leaf.args.map(renderField));
  const opts = { explain: el('input', { type: 'checkbox', id: 'o-explain', checked: true }), json: el('input', { type: 'checkbox', id: 'o-json' }) };
  const go = () => {
    const args = buildArgs(leaf, form, { explain: opts.explain.checked, json: opts.json.checked });
    let result;
    try {
      result = JSON.parse(run(JSON.stringify(args)));
    } catch (e) {
      result = { code: 2, stdout: '', stderr: `the WebAssembly module failed: ${e}\n` };
    }
    showResult(result, args);
  };
  const hasExample = examples[leaf.path.join('/')] !== undefined;
  holder.append(
    leaf.about && leaf !== cmd ? el('p', { class: 'about' }, leaf.about) : '',
    form,
    el('div', { class: 'bar' },
      el('button', { type: 'button', class: 'primary', onclick: go }, 'Run'),
      hasExample ? el('button', { type: 'button', onclick: () => fillExample(leaf, form) }, 'Fill example') : '',
      el('button', { type: 'button', onclick: () => form.reset() }, 'Clear'),
      el('label', {}, opts.explain, ' --explain (intermediate values)'),
      el('label', {}, opts.json, ' --json'),
      el('button', { type: 'button', onclick: () => navigator.clipboard?.writeText($('#out').textContent) }, 'Copy output')),
    el('div', { class: 'cmdline', id: 'cmdline' }),
    el('div', { class: 'result-head' }, el('strong', {}, 'Result'), el('span', { id: 'badge', class: 'badge' }, '')),
    el('pre', { id: 'out', 'aria-label': 'output' }, ''),
  );
  if (leaf.args.length === 0) go(); // selftest and similar: nothing to fill in
  return { form, go };
}

function renderCommand(cmd, leafPath) {
  const panel = $('#panel');
  panel.replaceChildren(el('h2', {}, TITLES[cmd.name] ?? cmd.name), el('p', { class: 'about' }, cmd.about));
  const all = leaves(cmd);
  const pick = all.find((l) => l.path.join('/') === leafPath) ?? all[0];
  if (all.length > 1) {
    const subs = el('div', { class: 'subs', role: 'group', 'aria-label': 'Subcommands' }, all.map((l) =>
      el('button', { type: 'button', 'aria-pressed': String(l === pick), title: l.about, onclick: () => { location.hash = `#/${l.path.join('/')}`; } }, l.path.slice(1).join(' '))));
    panel.append(subs);
  }
  panel.append(el('div', { id: 'leaf' }));
  return renderLeaf(cmd, pick);
}

function route() {
  const path = decodeURIComponent(location.hash.replace(/^#\/?/, '')).split('?')[0];
  const top = path.split('/')[0] || spec.commands[0].name;
  const cmd = spec.commands.find((c) => c.name === top) ?? spec.commands[0];
  for (const b of document.querySelectorAll('#tabs button')) b.setAttribute('aria-selected', String(b.dataset.name === cmd.name));
  const ui = renderCommand(cmd, path);
  const q = new URLSearchParams(location.search);
  if (q.has('example') && ui) fillExample(current.leaf, ui.form);
  if (q.has('run') && ui) ui.go();
}

async function main() {
  await init();
  spec = JSON.parse(describe());
  examples = await (await fetch('examples.json')).json();
  $('#version').textContent = `v${version()}`;
  const tabs = $('#tabs');
  tabs.replaceChildren(...spec.commands.map((c) => el('button', { role: 'tab', 'data-name': c.name, title: c.about, onclick: () => { location.hash = `#/${c.name}`; } }, TITLES[c.name] ?? c.name)));
  window.addEventListener('hashchange', route);
  route();
  document.body.dataset.ready = 'true';
}

main().catch((e) => {
  $('#panel').replaceChildren(el('p', { class: 'err' }, `The page could not start: ${e}. Build the WebAssembly module first (crates/sec-web/build.sh) and serve this folder over HTTP.`));
  document.body.dataset.ready = 'error';
});
