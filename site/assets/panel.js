// The web interface, to try on the home page. A small copy of the real one in nginr-plugins
// with made up data. Nothing here talks to a server.
(() => {
  const $ = (s, e = document) => e.querySelector(s);
  const $$ = (s, e = document) => [...e.querySelectorAll(s)];
  const show = $('[data-show]');
  if (!show) return;
  const calm = matchMedia('(prefers-reduced-motion: reduce)').matches;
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
    // the story must not pull the page to itself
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
    cap.textContent = PAGES[id][0];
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
  function look(to, now) {
    const set = () => {
      ui.dataset.theme = to;
      turn.replaceChildren(icon(to === 'dark' ? 'moon' : 'sun'));
    };
    if (now || calm || !document.startViewTransition || ui.dataset.theme === to) set(); else document.startViewTransition(set);
  }
  look('dark');
  const size = to => {
    win.classList.toggle('phone', to === 'phone');
    $$('[data-size]', show).forEach(b => b.setAttribute('aria-pressed', String(b.dataset.size === to)));
  };
  $$('[data-size]', show).forEach(b => b.addEventListener('click', () => size(b.dataset.size)));

  /* ---------- the ride: the page stands still and scrolling plays the story ---------- */
  const ride = $('[data-ride]', show);
  const cap = $('[data-cap]', show);
  let byHand = true;
  open('overview');
  cap.textContent = 'Try it';
  same('nginr site list', 'Click around. The data is made up. This is the same in a terminal.');

  // the wheel moves the page, not what is in the window, until somebody clicks into it
  addEventListener('pointerdown', e => win.classList.toggle('held', win.contains(e.target)));
  win.addEventListener('focusin', () => { if (byHand) win.classList.add('held'); });
  // no room for it on a phone that lies on its side
  if (calm || innerHeight < 560) return;
  show.classList.add('rides');

  const socket = $('[data-socket]', show);
  const s = window.Iso(socket, 26);
  s.block(0, 0, 0, 8, 6, 1.3, 'lit');
  s.face(null, 'slot', [[2.4, 1.6, 1.3], [5.6, 1.6, 1.3], [5.6, 4.4, 1.3], [2.4, 4.4, 1.3]]);
  s.sign(null, -0.02, 1.3, 0.1, 1.1, './assets/logo-sign.svg');
  const card = s.group('card3');
  s.block(2.5, 1.7, 0.9, 3, 2.6, 1.1, 'open', card);
  s.block(3.2, 2.3, 2, 1.6, 1.4, 0.3, 'warm', card);
  s.tag([4, 3, 3.6], 'web interface', 'middle', 0, card);
  s.tag([4, 6.4, 0], 'nginr', 'middle', 24);
  s.fit(8);
  // room for the card while it is out
  const [x, y, w, t] = socket.getAttribute('viewBox').split(' ').map(Number);
  socket.setAttribute('viewBox', `${x} ${y - 110} ${w} ${t + 110}`);

  const hand = h('div', { class: 'hand', 'aria-hidden': 'true' });
  hand.innerHTML = '<svg viewBox="0 0 26 30" width="26" height="30"><path d="M3 2.500v20l5.300-4.600 3.600 8.300 3.800-1.700-3.600-8.100 7-.6Z"/></svg>';
  win.append(hand);

  // where each part begins, where its button leads, and its words
  const END = 5.9;
  const CMD = 'sudo nginr add ui';
  const PARTS = [
    [-9, 1, 'Plug it in', 'One command, and nginr has a page of its own.', CMD],
    [1.45, 2.2, 'Add a site', 'Say where your app runs. The certificate comes by itself.', 'nginr site add app.example.com localhost:5000'],
    [2.95, 3.5, 'Use your AI', 'Each app gets its own key, with a limit if you like.', 'nginr ai key phone --limit 200k/day'],
    [4.1, 4.4, 'Stay safe', 'See who was kept out, and let a friend back in.', ''],
    [4.85, END, 'Your turn', 'Light or dark, click around. The data is made up.', ''],
  ];
  // what is on the screen from a moment on. The hand goes to what is pressed next.
  const SITE = { page: 'sites', form: siteForm };
  const KEY = { page: 'ai', site: 2, form: keyForm };
  const KEYS = [
    [-9, { page: 'overview' }],
    [1.45, { page: 'overview', hand: '[data-page="sites"]' }],
    [1.7, { page: 'sites', hand: '[data-id="add-site"]' }],
    [1.9, { ...SITE, hand: '[name="address"]' }],
    [2.25, { ...SITE, hand: '[name="to"]' }],
    [2.5, { ...SITE, hand: '[type="submit"]' }],
    [2.62, { page: 'sites', site: 1 }],
    [2.82, { page: 'sites', site: 2, hand: '[data-page="ai"]' }],
    [3.05, { page: 'ai', site: 2, hand: '[data-id="add-key"]' }],
    [3.25, { ...KEY, hand: '[name="name"]' }],
    [3.45, { ...KEY, hand: '[name="limit"]' }],
    [3.68, { ...KEY, hand: '[type="submit"]' }],
    [3.8, { page: 'ai', site: 2, key: true }],
    [4.1, { page: 'ai', site: 2, key: true, hand: '[data-page="safety"]' }],
    [4.3, { page: 'safety', site: 2, key: true }],
    [4.7, { page: 'safety', site: 2, key: true, hand: '[data-page="overview"]' }],
    [4.88, { page: 'overview', site: 2, key: true, hand: '.turn3' }],
    [5.6, { page: 'overview', site: 2, key: true, light: true }],
  ];
  const TYPED = [['address', 'app.example.com', 1.95, 2.22], ['to', 'localhost:5000', 2.28, 2.48], ['name', 'phone', 3.28, 3.43], ['limit', '200k/day', 3.48, 3.66]];
  const part = (p, a, b) => Math.min(1, Math.max(0, (p - a) / (b - a)));
  const last = (list, p) => list.reduce((n, k, i) => (p >= k[0] ? i : n), 0);

  const rail = $('[data-rail]', show);
  const bars = PARTS.map(([, to, name]) => h('button', { type: 'button', onclick: () => {
    scrollTo({ top: scrollY + ride.getBoundingClientRect().top + to / END * room(), behavior: 'smooth' });
  } }, h('i'), name));
  rail.append(...bars);
  const room = () => ride.offsetHeight - ride.firstElementChild.offsetHeight;

  const newSite = { address: 'app.example.com', kind: 'proxy', to: 'localhost:5000', all: 0, bad: 0, ms: 0 };
  const newKey = { name: 'phone', models: 'All models', used: 0, limit: '200k/day', max: 200 };
  const put = (list, o, on, id) => {
    const i = list.indexOf(o);
    if (on && i < 0 && !list.some(e => e[id] === o[id])) { list.push(o); fresh = o; }
    if (!on && i >= 0) list.splice(i, 1);
  };
  let key = 0;
  let form3 = null;
  let theme = false;
  const enter = k => {
    byHand = false;
    win.classList.remove('held');
    if (form3 !== k.form || (k.form && !shut)) {
      shut?.();
      form3 = k.form;
      if (!k.form) form3 = undefined;
    }
    newSite.waits = k.site === 1;
    put(sites, newSite, k.site, 'address');
    put(keys, newKey, k.key, 'name');
    page = k.page;
    paint();
    roll.scrollTop = 0;
    // what was just added has to be on the screen
    const news = (k.key && page === 'ai' && keys.indexOf(newKey)) || (k.site && page === 'sites' && sites.indexOf(newSite));
    const li = news > 0 && $$('.rows', body)[page === 'ai' ? 1 : 0].children[news];
    if (li) roll.scrollTop = li.offsetTop + li.offsetHeight + 110 - roll.clientHeight;
    if (k.form && !shut) k.form();
    if (theme !== !!k.light) { theme = !!k.light; ui.dataset.theme = ''; look(theme ? 'light' : 'dark', true); }
    byHand = true;
  };
  const point = k => {
    const e = k.hand && ($(`.form3 ${k.hand}`, ui) || $(k.hand, ui));
    hand.classList.toggle('on', !!e);
    if (!e) return;
    // where it is without the tilt of the window
    let [left, top] = [0, 0];
    for (let n = e; n && n !== win; n = n.offsetParent) { left += n.offsetLeft - n.scrollLeft; top += n.offsetTop - n.scrollTop; }
    hand.style.transform = `translate(${left + Math.min(e.offsetWidth / 2, 120)}px, ${top + e.offsetHeight / 2}px)`;
  };
  // the light page, a picture that grows out of the switch
  let sun = null;
  const dawn = q => {
    if (!q || q === 1) { sun?.remove(); sun = null; return; }
    if (!sun) {
      sun = ui.cloneNode(true);
      sun.dataset.theme = 'light';
      sun.classList.add('sun');
      sun.inert = true;
      sun.setAttribute('aria-hidden', 'true');
      $('.turn3', sun).replaceChildren(icon('sun'));
      hand.before(sun);
    }
    const [r, w] = [turn.getBoundingClientRect(), ui.getBoundingClientRect()];
    sun.style.clipPath = `circle(${q * 125}% at ${r.left - w.left + 20}px ${r.top - w.top + 20}px)`;
  };

  let at = null;
  let going = 0;
  let chapter = -1;
  const play = () => {
    const goal = Math.min(END, -ride.getBoundingClientRect().top / room() * END);
    // far away there is nothing to see, so nothing has to glide
    if (at === null || goal < -2.5) at = goal;
    at += (goal - at) * 0.13;
    if (Math.abs(goal - at) < 0.002) at = goal;
    const p = at;

    const k = last(KEYS, p);
    if (k !== key) { key = k; enter(KEYS[k][1]); point(KEYS[k][1]); say(); }
    if (form3 && shut) {
      TYPED.forEach(([name, text, a, b]) => {
        const e = $(`.form3 [name="${name}"]`, ui);
        const now = text.slice(0, Math.round(text.length * part(p, a, b)));
        if (!e || e.value === now || win.classList.contains('held')) return;
        e.value = now;
        e.dispatchEvent(new Event('input'));
      });
    }
    const c = last(PARTS, p);
    if (c !== chapter) { chapter = c; say(); bars.forEach((b, i) => b.toggleAttribute('aria-current', i === c)); }
    if (!c) $('[data-same]', show).textContent = CMD.slice(0, Math.round(CMD.length * part(p, -0.6, 0.05))) || ' ';
    bars.forEach((b, i) => b.style.setProperty('--full', part(p, Math.max(-0.6, PARTS[i][0]), PARTS[i + 1]?.[0] ?? END)));

    // the card falls into its place, then the window grows out of it
    const drop = part(p, 0, 0.42) ** 2;
    card.style.transform = `translate(${-104 * (1 - drop)}px, ${-112 * (1 - drop)}px)`;
    const up = 1 - (1 - part(p, 0.45, 1)) ** 3;
    socket.style.opacity = 1 - part(p, 0.45, 0.62);
    win.style.transform = up < 1 ? `translateY(${(1 - up) * 14}%) rotateX(${(1 - up) * 66}deg) scale(${0.6 + up * 0.4})` : '';
    win.style.opacity = part(p, 0.45, 0.6);
    win.style.visibility = up ? '' : 'hidden';
    dawn(part(p, 4.98, 5.6));
    going = at === goal ? 0 : requestAnimationFrame(play);
  };
  const say = () => {
    const [, , name, text, code] = PARTS[Math.max(0, chapter)];
    cap.textContent = name;
    same(code, text);
  };
  const wake = () => { if (!going) going = requestAnimationFrame(play); };
  addEventListener('scroll', wake, { passive: true });
  addEventListener('resize', () => { wake(); point(KEYS[key][1]); });
  // whoever takes over does not need the hand
  win.addEventListener('pointerdown', () => hand.classList.remove('on'));
  play();
})();
