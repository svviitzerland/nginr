// The web interface, to try on the home page. A small copy of the real one in nginr-plugins
// with made up data. Nothing here talks to a server.
(() => {
  const $ = (s, e = document) => e.querySelector(s);
  const $$ = (s, e = document) => [...e.querySelectorAll(s)];
  const show = $('[data-show]');
  if (!show) return;
  const calm = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const rest = ms => new Promise(r => setTimeout(r, ms));
  const ui = $('[data-ui]', show);
  const win = $('[data-win]', show);

  // text goes in as text, also what a visitor typed
  const h = (tag, at = {}, ...kids) => {
    const e = document.createElement(tag);
    Object.entries(at).forEach(([k, v]) => {
      if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
      else if (v === true) e.setAttribute(k, '');
      else if (v !== false && v != null) e.setAttribute(k, v);
    });
    e.append(...kids.flat().filter(k => k != null && k !== false));
    return e;
  };
  const ICONS = {
    overview: 'M4 13.500h4l2.500-7 4 11 2.300-4H20',
    sites: 'M12 3.500a8.500 8.500 0 1 0 0 17 8.500 8.500 0 0 0 0-17ZM3.500 12h17M12 3.500c2.500 2.400 3.500 5.300 3.500 8.500s-1 6.100-3.500 8.500c-2.500-2.400-3.500-5.300-3.500-8.500s1-6.100 3.500-8.500Z',
    ai: 'M11 4.500l1.700 4.800 4.800 1.700-4.800 1.700L11 17.500l-1.700-4.800L4.500 11l4.800-1.700L11 4.500ZM18 15.500l.8 2.200 2.200.8-2.200.8-.8 2.200-.8-2.200-2.200-.8 2.200-.8.8-2.200Z',
    safety: 'M12 3.500l7 2.700v5.300c0 4.300-2.900 7.500-7 9-4.100-1.500-7-4.700-7-9V6.200l7-2.700ZM9 12l2.200 2.200L15.300 10',
    users: 'M15.500 19.500v-1a3.500 3.500 0 0 0-3.500-3.500H7a3.500 3.500 0 0 0-3.500 3.500v1M9.500 11.500a3.500 3.500 0 1 0 0-7 3.500 3.500 0 0 0 0 7ZM20.500 19.500v-1a3.500 3.500 0 0 0-2.700-3.400M15 4.700a3.500 3.500 0 0 1 0 6.600',
    sun: 'M12 4V2.500M12 21.500V20M4 12H2.500M21.500 12H20M6.300 6.300 5.300 5.300M18.700 18.700l-1-1M6.300 17.700l-1 1M18.700 5.300l-1 1M16 12a4 4 0 1 1-8 0 4 4 0 0 1 8 0Z',
    moon: 'M20 14.200A8.300 8.300 0 0 1 9.800 4a8.300 8.300 0 1 0 10.200 10.200Z',
  };
  const icon = (name, size = 20) => {
    const t = document.createElement('template');
    t.innerHTML = `<svg viewBox="0 0 24 24" width="${size}" height="${size}" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${ICONS[name]}"/></svg>`;
    return t.content.firstChild;
  };
  const num = n => Math.round(n).toLocaleString('en');

  /* ---------- the made up server ---------- */
  const sites = [
    { address: 'shop.example.com', kind: 'proxy', to: 'localhost:3000', firewall: true, all: 48210, bad: 0, ms: 12 },
    { address: 'blog.example.com', kind: 'proxy', to: 'localhost:4000', all: 9120, bad: 3, ms: 21 },
    { address: 'ai.example.com', kind: 'ai', to: '', all: 1840, bad: 0, ms: 910 },
  ];
  const providers = [
    { name: 'anthropic', about: 'Key ends with x7Qa', works: 9 },
    { name: 'openrouter', about: 'Key ends with 2mVd', works: 312 },
    { name: 'ollama', about: 'http://localhost:11434', works: 3 },
  ];
  const keys = [
    { name: 'web', models: 'smart', used: 420, limit: '1M/day', max: 1000 },
    { name: 'editor', models: 'All models', used: 0, limit: '' },
  ];
  const names = [{ name: 'smart', targets: ['anthropic/claude-opus-5-6', 'openrouter/openai/gpt-4o', 'ollama/qwen3'] }];
  const bans = [{ who: '203.0.113.9', left: '48 minutes' }, { who: '198.51.100.23', left: '12 minutes' }];
  const users = [{ name: 'admin', look: false }, { name: 'bob', look: true }];
  let beat = 0;
  const flow = () => { beat++; return 170 + 46 * Math.sin(beat / 7) + 20 * Math.sin(beat / 2.6) + 26 * Math.random(); };
  const line = Array.from({ length: 60 }, flow);
  let total = 59170;
  let page = 'overview';
  let fresh = null;

  const same = (text, says) => {
    $('[data-same]', show).textContent = text;
    $('[data-same-says]', show).textContent = says || 'The same in a terminal.';
  };

  /* ---------- forms ---------- */
  let shut = null;
  // a window with a form: [kind, name, label, value, hint or choices]
  const form = (title, save, fields, done, remove) => {
    const val = {};
    const from = byHand ? document.activeElement : null;
    const close = () => { veil.remove(); roll.inert = false; shut = null; if (from?.isConnected) from.focus({ preventScroll: true }); };
    const box = h('form', { class: 'form3', role: 'dialog', 'aria-label': title, novalidate: true, onsubmit: e => {
      e.preventDefault();
      const empty = $$('input[required]', box).filter(i => { const no = !i.closest('[hidden]') && !i.value.trim(); i.setAttribute('aria-invalid', String(no)); return no; });
      if (empty.length) { empty[0].focus({ preventScroll: true }); return; }
      close();
      done(val);
    } }, h('h4', {}, title));
    const parts = {};
    const only = () => fields.forEach(f => { if (f.when) parts[f.name].hidden = !f.when(val); });
    fields.forEach(f => {
      val[f.name] = f.value ?? '';
      let e;
      if (f.pick) {
        e = h('div', { class: 'f' }, h('span', {}, f.label), h('div', { class: 'pick3' }, f.pick.map(([v, t]) => h('button', { type: 'button', 'aria-pressed': String(v === f.value), onclick: ev => { val[f.name] = v; $$('button', ev.target.parentElement).forEach(b => b.setAttribute('aria-pressed', String(b === ev.target))); only(); } }, t))));
      } else if (f.check) {
        e = h('label', { class: 'ck' }, h('input', { type: 'checkbox', checked: !!f.value, onchange: ev => { val[f.name] = ev.target.checked; } }), h('span', {}, h('b', {}, f.label), h('small', {}, f.hint)));
      } else {
        e = h('label', { class: 'f' }, h('span', {}, f.label), h('input', { name: f.name, value: f.value || '', placeholder: f.ghost || '', required: !f.free && !f.off, disabled: f.off, maxlength: 60, autocomplete: 'off', autocapitalize: 'off', spellcheck: 'false', oninput: ev => { val[f.name] = ev.target.value.trim(); } }), f.hint ? h('small', {}, f.hint) : null);
      }
      parts[f.name] = e;
      box.append(e);
    });
    only();
    let sure = false;
    box.append(h('div', { class: 'ends' },
      remove ? h('button', { class: 'b bare', type: 'button', onclick: e => { if (sure) { close(); remove(); } else { sure = true; e.target.textContent = 'Yes, remove it'; } } }, 'Remove') : null,
      h('button', { class: 'b p', type: 'button', onclick: () => close() }, 'Cancel'),
      h('button', { class: 'b', type: 'submit' }, save)));
    const veil = h('div', { class: 'veil', onkeydown: e => { if (e.key === 'Escape') close(); } }, box);
    roll.inert = true;
    ui.append(veil);
    shut = close;
    // the tour must not pull the page to itself
    if (byHand) $('input:not(:disabled), button', box)?.focus({ preventScroll: true });
  };

  const siteForm = s => form(s ? s.address : 'Add a site', s ? 'Save' : 'Add site', [
    ...(s ? [{ name: 'on', check: true, label: 'On', value: !s.off, hint: 'Off keeps everything here, but nobody gets an answer.' }]
      : [{ name: 'kind', label: 'What is it', value: 'proxy', pick: [['proxy', 'An app'], ['redirect', 'A redirect'], ['ai', 'AI models']] }]),
    { name: 'address', label: 'Address', value: s?.address, ghost: 'app.example.com', hint: 'The certificate comes by itself.' },
    { name: 'to', label: s?.kind === 'redirect' ? 'Send visitors to' : 'Where it is', value: s?.to, ghost: 'localhost:3000', when: v => (s ? s.kind : v.kind) !== 'ai' },
    { name: 'firewall', check: true, label: 'Firewall', value: s?.firewall, hint: 'Stops requests that look like an attack.' },
  ], v => {
    if (s) {
      Object.assign(s, { address: v.address, to: v.to, firewall: v.firewall, off: !v.on });
      same('nginr site list', 'Saved, and in use at once. This lists all sites in a terminal.');
    } else {
      const made = { address: v.address, kind: v.kind, to: v.to, firewall: v.firewall, waits: true, all: 0, bad: 0, ms: 0 };
      sites.push(made);
      fresh = made;
      setTimeout(() => { made.waits = false; if (page === 'sites') paint(); }, 2600);
      if (v.kind === 'ai') same(`${v.address} { ai }`, 'The same in the Nginrfile.');
      else same(`nginr site add ${v.address} ${v.to}${v.kind === 'redirect' ? ' --redirect' : ''}${v.firewall ? ' --waf' : ''}`);
    }
    paint();
  }, s && (() => { sites.splice(sites.indexOf(s), 1); same(`nginr site remove ${s.address}`); paint(); }));

  const providerForm = p => form(p ? p.name : 'Add a provider', p ? 'Save' : 'Add provider', [
    ...(p ? [] : [{ name: 'name', label: 'Who', value: 'openai', pick: [['anthropic', 'Anthropic'], ['openai', 'OpenAI'], ['openrouter', 'OpenRouter'], ['ollama', 'Ollama']] }]),
    { name: 'key', label: 'Key', off: true, ghost: 'Your key would go here', hint: 'Goes in once, is encrypted and can not be read again.', when: v => (p ? p.name : v.name) !== 'ollama' },
  ], v => {
    if (!p) {
      const old = providers.find(o => o.name === v.name);
      fresh = old || { name: v.name, about: v.name === 'ollama' ? 'http://localhost:11434' : 'Key ends with 9kTe', works: v.name === 'ollama' ? 3 : 41 };
      if (!old) providers.push(fresh);
      same(`nginr ai add ${v.name}`);
    }
    paint();
  }, p && (() => { providers.splice(providers.indexOf(p), 1); same(`nginr ai remove ${p.name}`); paint(); }));

  const keyForm = k => form(k ? k.name : 'Make a key', k ? 'Save' : 'Make key', [
    { name: 'name', label: 'Which app is it for', value: k?.name, ghost: 'web' },
    { name: 'limit', label: 'Limit', value: k?.limit, ghost: 'No limit', hint: 'Such as 1M/day or 60r/m', free: true },
  ], v => {
    const put = { name: v.name, limit: v.limit };
    if (k) Object.assign(k, put);
    else { fresh = { models: 'All models', used: 0, max: 1000, ...put }; keys.push(fresh); }
    same(`nginr ai key ${v.name}${v.limit ? ` --limit ${v.limit}` : ''}`);
    paint();
  }, k && (() => { keys.splice(keys.indexOf(k), 1); same(`nginr ai key ${k.name} --remove`); paint(); }));

  const nameForm = n => form(n ? n.name : 'Add a name', n ? 'Save' : 'Add name', [
    { name: 'name', label: 'Name', value: n?.name, ghost: 'fast' },
    { name: 'a', label: 'First', value: n?.targets[0], ghost: 'anthropic/claude-haiku-5-5' },
    { name: 'b', label: 'Then', value: n?.targets[1], ghost: 'ollama/qwen3', free: true },
    { name: 'c', label: 'Then', value: n?.targets[2], free: true },
  ], v => {
    const put = { name: v.name, targets: [v.a, v.b, v.c].filter(Boolean) };
    if (n) Object.assign(n, put); else { fresh = put; names.push(put); }
    same(`nginr ai model ${put.name} ${put.targets.join(' ')}`);
    paint();
  }, n && (() => { names.splice(names.indexOf(n), 1); same(`nginr ai model ${n.name} --remove`); paint(); }));

  const userForm = u => form(u ? u.name : 'Add a user', u ? 'Save' : 'Add user', [
    ...(u ? [] : [{ name: 'name', label: 'Name', ghost: 'alice' }]),
    { name: 'look', label: 'What may they do', value: u ? (u.look ? 'look' : 'all') : 'look', pick: [['look', 'Only look'], ['all', 'Change everything']] },
  ], v => {
    if (u) u.look = v.look === 'look'; else { fresh = { name: v.name, look: v.look === 'look' }; users.push(fresh); }
    same(`nginr ui password ${u ? u.name : v.name}${v.look === 'look' ? ' --look' : ''}`);
    paint();
  }, u && (() => { users.splice(users.indexOf(u), 1); same(`nginr ui remove ${u.name}`); paint(); }));

  /* ---------- pages ---------- */
  const head = (title, text, btn) => h('div', { class: 'hd' }, h('div', {}, h('h3', {}, title), text ? h('p', {}, text) : null), btn);
  const sub = (title, btn, text) => h('div', { class: 'hd sub' }, h('div', {}, h('h4', {}, title), text ? h('p', {}, text) : null), btn);
  const add = (id, text, fn, small) => h('button', { class: `b ${small ? 's p' : ''}`, type: 'button', 'data-id': id, onclick: () => fn() }, `+ ${text}`);
  const edit = (name, fn) => h('button', { class: 'b p s', type: 'button', 'aria-label': `Edit ${name}`, onclick: fn }, 'Edit');
  const row = (o, title, text, ...more) => h('li', { class: o === fresh ? 'fresh3' : '' }, h('div', { class: 'm' }, h('b', {}, title), h('p', {}, text)), ...more);
  const rows = list => h('ul', { class: 'box rows' }, list);
  const tags = (...t) => h('div', { class: 'tgs' }, t.filter(Boolean).map(([text, tone = '']) => h('span', { class: `tg ${tone}` }, text)));
  const stat = (k, v, id) => h('div', {}, h('dt', {}, k), h('dd', id ? { 'data-n': id } : {}, v));
  const table = (top, body) => h('div', { class: 'box wide3', tabindex: '0', role: 'region', 'aria-label': top[0] }, h('table', {}, h('thead', {}, h('tr', {}, top.map(t => h('th', {}, t)))), h('tbody', {}, body.map(r => h('tr', {}, r.map(c => h('td', {}, c)))))));

  const PAGES = {
    overview: ['Overview', 'nginr site list', () => {
      const t = document.createElement('template');
      t.innerHTML = '<svg viewBox="0 0 600 120" preserveAspectRatio="none" role="img" aria-label="Requests a second"><polygon/><polyline/></svg>';
      return [head('No problems'),
        h('div', { class: 'box live3' },
          h('div', {}, h('h4', {}, h('b', { 'data-n': 'now' }), ' ', h('span', {}, 'requests a second')), t.content.firstChild, h('p', { class: 'muted' }, 'The last 2 minutes')),
          h('dl', {}, stat('Open connections', '214', 'open'), stat('Requests since the start', num(total), 'total'), stat('Server errors', '3'), stat('Kept out', '1,206'), stat('Answered from the cache', '20,418'))),
        sub('Your sites'),
        table(['Site', 'Requests', 'Errors', 'Time on average'], sites.filter(s => !s.off).map(s => [s.address, num(s.all), num(s.bad), s.all ? `${s.ms} ms` : ''])),
        sub('AI since the start'),
        table(['Key', 'Answered by', 'Requests', 'Tokens in', 'Tokens out'], [['web', 'anthropic/claude-opus-5-6', '1,204', '310,400', '109,200'], ['web', 'ollama/qwen3', '36', '9,100', '4,300']])];
    }],
    sites: ['Sites', 'nginr site list', () => [
      head('Sites', 'Each address gets its certificate by itself.', add('add-site', 'Add a site', siteForm)),
      rows(sites.map(s => row(s, s.address, s.kind === 'ai' ? 'Your AI providers' : s.kind === 'redirect' ? `Sends visitors to ${s.to}` : s.to,
        tags(s.off ? ['Off'] : s.waits ? ['Waiting for the certificate', 'wait'] : ['Encrypted', 'good'], s.firewall && ['Firewall']), edit(s.address, () => siteForm(s))))),
    ]],
    ai: ['AI', 'nginr ai list', () => [
      head('AI', 'One address for all your models. The real keys stay here, and each app gets its own.'),
      sub('Providers', add('add-provider', 'Add a provider', providerForm, true)),
      rows(providers.map(p => row(p, p.name, p.about, tags([`Works, ${p.works} models`, 'good']), edit(p.name, () => providerForm(p))))),
      sub('Keys for your apps', add('add-key', 'Make a key', keyForm, true)),
      rows(keys.map(k => row(k, k.name, k.models, k.limit ? h('div', { class: 'use' }, h('span', {}, `${k.used ? `${k.used}k` : '0'} of ${k.limit}`), h('i', { style: `--w:${k.used / k.max * 100}%` })) : tags(['No limit']), edit(k.name, () => keyForm(k))))),
      sub('Names', add('add-name', 'Add a name', nameForm, true), 'One name for several models. If the first does not answer, the next one does.'),
      rows(names.map(n => row(n, n.name, n.targets.join(', then '), edit(n.name, () => nameForm(n))))),
    ]],
    safety: ['Safety', 'nginr plugins', () => [
      head('Safety', 'Who was kept out, and which names are encrypted.'),
      h('dl', { class: 'box sum' }, stat('Stopped by the firewall', '982'), stat('Asked for too much', '217'), stat('Visitors banned', '7'), stat('On the CrowdSec list', '0')),
      sub('Banned right now'),
      bans.length ? rows(bans.map(b => row(b, b.who, `For ${b.left} more`, h('button', { class: 'b p s', type: 'button', onclick: () => { bans.splice(bans.indexOf(b), 1); paint(); } }, 'Let in')))) : h('p', { class: 'muted' }, 'Nobody.'),
      sub('Certificates'),
      h('div', { class: 'box sum tgs' }, sites.filter(s => !s.waits).map(s => h('span', { class: 'tg good' }, s.address))),
      sub('Plugins', null, 'They are added and removed on the server only, so that a stolen login can not put new code there.'),
      rows([row({}, 'ui', 'This page. It can reach no other server.'), row({}, 'oidc', 'Login with Google and others. It can reach your login provider.')]),
    ]],
    users: ['Users', 'nginr ui list', () => [
      head('Users', 'Give everybody a login of their own. The log of nginr says who changed what.', add('add-user', 'Add a user', userForm)),
      rows(users.map((u, i) => row(u, u.name, u.look ? 'Only looks' : 'Changes everything', i ? edit(u.name, () => userForm(u)) : tags(['You'])))),
    ]],
  };

  const roll = h('div', { class: 'roll', tabindex: '0', role: 'region', 'aria-label': 'The web interface, with made up data' });
  const body = h('div', { class: 'in' });
  const nav = h('div', { class: 'pages', role: 'group', 'aria-label': 'Pages' }, Object.entries(PAGES).map(([id, [t]]) => h('button', { type: 'button', 'data-page': id, onclick: () => open(id) }, icon(id, 22), t)));
  const turn = h('button', { class: 'turn3', type: 'button', 'aria-label': 'Change the colours', onclick: () => look(ui.dataset.theme === 'dark' ? 'light' : 'dark') });
  const logo = h('span', { class: 'name' }, h('img', { src: './assets/logo.svg', alt: '', width: 20, height: 22 }), 'nginr');
  roll.append(h('div', { class: 'in' }, h('div', { class: 'top' }, logo, nav, turn)), body);
  ui.replaceChildren(roll);

  function paint() {
    body.replaceChildren(...PAGES[page][2]().filter(Boolean));
    $$('button', nav).forEach(b => b.toggleAttribute('aria-current', b.dataset.page === page));
    fresh = null;
    if (page === 'overview') chart();
  }
  function open(id) {
    page = id;
    same(PAGES[id][1]);
    paint();
    roll.scrollTop = 0;
  }
  function chart() {
    const now = $('[data-n="now"]', body);
    if (!now) return;
    const top = Math.max(...line);
    const pts = line.map((v, i) => `${(i / (line.length - 1) * 600).toFixed(1)},${(116 - v / top * 104).toFixed(1)}`).join(' ');
    $('polyline', body).setAttribute('points', pts);
    $('polygon', body).setAttribute('points', `0,120 ${pts} 600,120`);
    now.textContent = num(line[line.length - 1]);
    $('[data-n="total"]', body).textContent = num(total);
    $('[data-n="open"]', body).textContent = num(200 + line[line.length - 1] / 9);
  }
  const tick = () => {
    const v = flow();
    line.push(v);
    line.shift();
    total += v;
    if (page === 'overview') chart();
  };
  let ticking = 0;
  new IntersectionObserver(es => {
    clearInterval(ticking);
    if (es[es.length - 1].isIntersecting && !calm) ticking = setInterval(tick, 900);
  }).observe(win);

  /* ---------- light and dark, wide and narrow ---------- */
  function look(to) {
    const set = () => {
      ui.dataset.theme = to;
      turn.replaceChildren(icon(to === 'dark' ? 'moon' : 'sun'));
      $$('[data-look]', show).forEach(b => b.setAttribute('aria-pressed', String(b.dataset.look === to)));
    };
    if (calm || !document.startViewTransition || ui.dataset.theme === to) set(); else document.startViewTransition(set);
  }
  look('dark');
  $$('[data-look]', show).forEach(b => b.addEventListener('click', () => look(b.dataset.look)));
  const size = to => {
    win.classList.toggle('phone', to === 'phone');
    $$('[data-size]', show).forEach(b => b.setAttribute('aria-pressed', String(b.dataset.size === to)));
  };
  $$('[data-size]', show).forEach(b => b.addEventListener('click', () => size(b.dataset.size)));

  /* ---------- a guided tour, with a hand that clicks ---------- */
  const guide = $('[data-tour]', show);
  let byHand = true;
  let trip = 0;
  const hand = h('div', { class: 'hand', 'aria-hidden': 'true' });
  hand.innerHTML = '<svg viewBox="0 0 26 30" width="26" height="30"><path d="M3 2.500v20l5.300-4.600 3.600 8.300 3.800-1.700-3.600-8.100 7-.6Z"/></svg>';
  win.append(hand);
  const stop = () => {
    trip++;
    byHand = true;
    hand.className = 'hand';
    guide.textContent = 'Show me around';
  };
  const tour = async () => {
    stop();
    const mine = trip;
    const gone = () => mine !== trip;
    shut?.();
    byHand = false;
    guide.textContent = 'Stop';
    const at = async (q, click = true) => {
      const e = typeof q === 'string' ? $(q, ui) : q;
      if (gone() || !e) return null;
      const r = e.getBoundingClientRect();
      const w = win.getBoundingClientRect();
      hand.style.transform = `translate(${r.left - w.left + Math.min(r.width / 2, 120)}px, ${r.top - w.top + r.height / 2}px)`;
      hand.classList.add('on');
      await rest(calm ? 100 : 950);
      if (gone()) return null;
      if (click) { hand.classList.add('hit'); await rest(130); hand.classList.remove('hit'); if (gone()) return null; e.click(); }
      await rest(350);
      return e;
    };
    const type = async (name, text) => {
      const e = await at(`.form3 input[name="${name}"]`, false);
      if (!e) return;
      for (let i = 1; i <= text.length; i++) {
        if (gone()) return;
        e.value = text.slice(0, i);
        e.dispatchEvent(new Event('input'));
        await rest(calm ? 0 : 45);
      }
      await rest(250);
    };
    const free = (list, k, name) => { let n = name; for (let i = 2; list.some(o => o[k] === n); i++) n = name.replace(/^(\w+)/, `$1${i}`); return n; };
    open('overview');
    await rest(1600);
    await at('[data-page="sites"]');
    await at('[data-id="add-site"]');
    await type('address', free(sites, 'address', 'app.example.com'));
    await type('to', 'localhost:5000');
    await at('.form3 [type="submit"]');
    if (gone()) return;
    await rest(3400);
    await at('[data-page="ai"]');
    await rest(500);
    await at('[data-id="add-key"]');
    await type('name', free(keys, 'name', 'phone'));
    await type('limit', '200k/day');
    await at('.form3 [type="submit"]');
    if (gone()) return;
    await rest(2200);
    await at('[data-page="safety"]');
    if (gone()) return;
    await rest(1700);
    await at('.turn3');
    if (gone()) return;
    await rest(1600);
    await at('[data-page="overview"]');
    if (!gone()) stop();
  };
  guide.addEventListener('click', () => (byHand ? tour() : (stop(), shut?.())));
  // whoever takes over is alone with the page. Clicks of the hand itself do not count.
  ['pointerdown', 'keydown', 'wheel'].forEach(t => win.addEventListener(t, e => { if (e.isTrusted && !byHand) { stop(); } }, { passive: true }));

  /* ---------- plugged in or not ---------- */
  const plug = $('[data-plug]', show);
  const typed = $('[data-typed]', show);
  const socket = $('[data-socket]', show);
  {
    const s = window.Iso(socket, 26);
    s.block(0, 0, 0, 8, 6, 1.3, 'lit');
    s.face(null, 'slot', [[2.4, 1.6, 1.3], [5.6, 1.6, 1.3], [5.6, 4.4, 1.3], [2.4, 4.4, 1.3]]);
    s.sign(null, -0.02, 1.3, 0.1, 1.1, './assets/logo-sign.svg');
    const g = s.group('card3');
    s.block(2.5, 1.7, 0.9, 3, 2.6, 1.1, 'open', g);
    s.block(3.2, 2.3, 2, 1.6, 1.4, 0.3, 'warm', g);
    s.tag([4, 3, 3.6], 'web interface', 'middle', 0, g);
    s.tag([4, 6.4, 0], 'nginr', 'middle', 24);
    s.fit(8);
    // room for the card while it is out
    const [x, y, w, t] = socket.getAttribute('viewBox').split(' ').map(Number);
    socket.setAttribute('viewBox', `${x} ${y - 110} ${w} ${t + 110}`);
  }
  let moving = 0;
  const CMD = 'sudo nginr add ui';
  const unplug = () => {
    moving++;
    stop();
    shut?.();
    show.classList.add('bare');
    ui.inert = true;
    socket.classList.remove('in');
    typed.textContent = 'sudo nginr remove ui';
    plug.textContent = 'Plug it in';
    plug.classList.remove('plain');
  };
  const plugIn = async () => {
    const mine = ++moving;
    plug.textContent = 'Unplug it';
    plug.classList.add('plain');
    if (!calm) {
      for (let i = 0; i <= CMD.length; i++) { typed.textContent = CMD.slice(0, i) || ' '; await rest(38); if (mine !== moving) return; }
      socket.classList.add('in');
      await rest(750);
      if (mine !== moving) return;
    }
    typed.textContent = CMD;
    show.classList.remove('bare');
    ui.inert = false;
    await rest(1300);
  };
  plug.addEventListener('click', () => (show.classList.contains('bare') ? plugIn() : unplug()));
  open('overview');
  same('nginr site list', 'Try it. The data is made up. This is the same in a terminal.');
  // it plugs itself in for whoever comes by, and shows itself once
  if (!calm) {
    unplug();
    typed.textContent = CMD;
    const io = new IntersectionObserver(async es => {
      if (!es.some(e => e.isIntersecting)) return;
      io.disconnect();
      if (!show.classList.contains('bare')) return;
      await rest(500);
      if (!show.classList.contains('bare')) return;
      const mine = moving + 1;
      await plugIn();
      if (mine === moving && byHand && !shut && page === 'overview') tour();
    }, { threshold: 0.45 });
    io.observe(win.parentElement);
  }
})();
