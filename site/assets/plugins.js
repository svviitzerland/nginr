// The plugin page. The list is the one `nginr add` reads, downloads are counted by GitHub.
(() => {
  const $ = q => document.querySelector(q);
  const HOME = 'svviitzerland/nginr-plugins';
  const LIST = `https://raw.githubusercontent.com/${HOME}/main/index.json`;
  const calm = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const NAME = /^[a-z0-9][a-z0-9-]*$/;

  const KINDS = {
    login: ['Login', window.Iso.ICONS.lock],
    names: ['Domains and certificates', 'M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zM4.300 13.200h3.200q.200 2.900 1.200 5.200a7.800 7.800 0 0 1-4.400-5.200zm0-2.400a7.800 7.800 0 0 1 4.400-5.200q-1 2.300-1.200 5.200zm5.600 0q.300-4.200 2.100-6 1.800 1.800 2.100 6zm0 2.400h4.200q-.300 4.200-2.100 6-1.800-1.800-2.100-6zm6.600 0h3.200a7.800 7.800 0 0 1-4.400 5.200q1-2.300 1.200-5.200zm0-2.400q-.200-2.900-1.200-5.200a7.800 7.800 0 0 1 4.400 5.200z'],
    page: ['Web interface', 'M3 4h18v16H3zm2.500 5.500v8h13v-8zM5.500 6v1.500h2V6zm3.500 0v1.500h2V6z'],
    visits: ['Statistics', 'M4 20V11h3.500v9zM10.250 20V4h3.500v16zM16.500 20v-6H20v6z'],
    lists: ['Address lists', window.Iso.ICONS.ban],
    other: ['Extra', 'M8 3h2.500v5h3V3H16v5h2v4a6 6 0 0 1-4.700 5.900V21h-2.600v-3.100A6 6 0 0 1 6 12V8h2z'],
  };
  // what we can say in plainer words than the list does
  const WORDS = {
    ui: ['page', 'Sites, AI, safety and users in your browser, with a light and a dark look.'],
    oidc: ['login', 'Visitors log in with Google, Keycloak, Authentik and others.'],
    plausible: ['visits', 'Counts visitors with Plausible, without a script in your pages.'],
    hetzner: ['names', 'Certificates for domains whose DNS is at Hetzner.'],
    netcup: ['names', 'Certificates for domains whose DNS is at netcup.'],
    route53: ['names', 'Certificates for domains whose DNS is at Amazon Route 53.'],
    duckdns: ['names', 'A free name for a server at home, also when its address changes.'],
    'cloudflare-ips': ['lists', 'The addresses of Cloudflare, kept up to date, for sites behind it.'],
    'spamhaus-drop': ['lists', 'Networks run by criminals, by the Spamhaus Project. Block them all at once.'],
  };
  // shown until the list is here, and when it can not be reached
  const HOSTS = {
    'cloudflare-ips': ['api.cloudflare.com'],
    duckdns: ['www.duckdns.org'],
    hetzner: ['api.hetzner.cloud'],
    netcup: ['ccp.netcup.net'],
    plausible: ['{address}'],
    oidc: ['{issuer}', 'oauth2.googleapis.com', 'openidconnect.googleapis.com', 'graph.microsoft.com'],
    route53: ['route53.amazonaws.com'],
    'spamhaus-drop': ['www.spamhaus.org'],
  };
  let plugins = Object.keys(HOSTS).map(name => ({ name, hosts: HOSTS[name], url: `https://github.com/${HOME}/releases/download/x/${name}.wasm` }));
  let counts = null;
  const view = { tier: 'all', sort: 'downloads', text: '' };

  const source = p => /^https:\/\/github\.com\/([\w.-]+\/[\w.-]+)\/releases\/download\/[^/]+\/([^/]+)$/.exec(p.url || '');
  // official only when nothing says otherwise
  const official = p => !p.by && !p.repo && source(p)?.[1] === HOME;
  const kind = p => KINDS[WORDS[p.name]?.[0] || 'other'];
  const words = p => WORDS[p.name]?.[1] || p.about || '';
  const hosts = p => (p.hosts || []).map(h => (h.startsWith('{') ? (h === '{issuer}' ? 'the login service you pick' : 'the address you give it') : h));
  // the list says where it is. The web interface is the one that is not in `plugins`
  const setup = p => [p.setup, p.repo].find(u => /^https:\/\/github\.com\//.test(u || '')) || `https://github.com/${HOME}/tree/main/${p.name === 'ui' ? 'ui' : `plugins/${p.name}`}`;

  const make = (tag, cls, text) => {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  };
  const badge = p => make('span', `tier ${official(p) ? 'official' : 'community'}`, official(p) ? 'Official' : 'Community');

  // the shelf in the hero: each plugin is a block that plugs into nginr
  let shelf = null;
  const svg = $('[data-shelf]');
  const drawShelf = () => {
    const s = window.Iso(svg, 20);
    s.block(-3.6, -2.2, -0.6, 13.4, 13, 0.6, 'ground');
    const wires = s.group();
    s.block(5, 0.6, 0, 3, 7.4, 3, 'lit');
    s.sign(null, 4.98, 3.1, 0.35, 2.3, '../assets/logo-dark.svg');
    const mid = s.group();
    const blocks = {};
    plugins.slice(0, 7).map((p, i) => {
      const back = i < 4;
      return [p, back ? 1 : -2.4, back ? -1 + i * 2.7 : 0.35 + (i - 4) * 2.7, i];
    }).forEach(([p, x, y, i]) => {
      const cy = y + 0.9;
      const into = Math.min(7.6, Math.max(1, cy));
      s.face(wires, 'cable', [[x + 1.8, cy - 0.09, 0], [3.9, cy - 0.09, 0], [3.9, cy + 0.09, 0], [x + 1.8, cy + 0.09, 0]]);
      s.face(wires, 'cable', [[3.8, Math.min(cy, into) - 0.09, 0], [3.98, Math.min(cy, into) - 0.09, 0], [3.98, Math.max(cy, into) + 0.09, 0], [3.8, Math.max(cy, into) + 0.09, 0]]);
      s.face(wires, 'cable', [[3.9, into - 0.09, 0], [5, into - 0.09, 0], [5, into + 0.09, 0], [3.9, into + 0.09, 0]]);
      const g = s.group('plug');
      g.style.setProperty('--i', i);
      s.block(x, y, 0, 1.8, 1.8, 1.7, 'warm', g);
      s.sign(g, x - 0.02, y + 0.3, 0.25, 1.2, kind(p)[1]);
      g.addEventListener('pointerenter', () => point(p.name));
      g.addEventListener('pointerleave', () => point(null));
      g.addEventListener('click', () => {
        Object.assign(view, { tier: 'all', text: '' });
        $('[data-find]').value = '';
        list();
        const c = document.getElementById(p.name);
        c?.scrollIntoView({ block: 'center', behavior: calm ? 'auto' : 'smooth' });
        c?.querySelector('a').focus({ preventScroll: true });
      });
      blocks[p.name] = { g, way: [[x + 1.8, cy, 0.05], [3.9, cy, 0.05], [3.9, into, 0.05], [4.9, into, 0.05]] };
    });
    s.fit(6);
    shelf = { s, blocks, mid };
  };
  const label = $('[data-shelf-name]');
  const point = name => {
    Object.entries(shelf.blocks).forEach(([n, b]) => b.g.classList.toggle('on', n === name));
    document.querySelectorAll('.plugin').forEach(c => c.classList.toggle('on', c.id === name));
    const p = plugins.find(q => q.name === name);
    label.textContent = p ? words(p) : 'Point at a block to see what it adds.';
  };
  const send = name => {
    const b = shelf.blocks[name];
    if (b) shelf.s.parcel(b.way, { v: 5, layer: () => [shelf.mid] });
  };

  const card = p => {
    const c = make('article', 'card plugin');
    c.id = p.name;
    const top = make('div', 'top');
    const pic = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    pic.setAttribute('aria-hidden', 'true');
    const s = window.Iso(pic, 15);
    s.block(0, 0, 0, 2, 2, 1.7, 'lit');
    s.sign(null, -0.02, 0.35, 0.2, 1.3, kind(p)[1]);
    s.fit(1);
    const head = make('div');
    head.append(make('h3', '', p.name), make('p', 'kind', kind(p)[0]));
    top.append(pic, head, badge(p));
    const about = make('p', 'about', words(p));
    const facts = make('p', 'reach', `Can only reach ${new Intl.ListFormat('en').format(hosts(p)) || 'nothing outside'}.`);
    const more = [];
    if (!official(p) && p.by) more.push(make('p', 'reach', `Made by ${p.by}.`));
    const cmd = make('div', 'cmd');
    const copy = make('button', 'copy', 'Copy');
    copy.type = 'button';
    copy.setAttribute('aria-label', `Copy the command for ${p.name}`);
    copy.addEventListener('click', () => send(p.name));
    cmd.append(make('code', '', `sudo nginr add ${p.name}`), copy);
    const end = make('div', 'end');
    const n = counts?.get(p.name);
    const dl = make('span', 'count', n === undefined ? '' : `${n.toLocaleString('en')} ${n === 1 ? 'download' : 'downloads'}`);
    const link = make('a', '', 'Setup');
    link.href = setup(p);
    link.setAttribute('aria-label', `Setup of ${p.name}`);
    end.append(dl, link);
    c.append(top, about, facts, ...more, cmd, end);
    c.addEventListener('pointerenter', () => point(p.name));
    c.addEventListener('pointerleave', () => point(null));
    return c;
  };

  const grid = $('[data-plugins]');
  const first = $('[data-first]');
  const list = () => {
    const of = t => plugins.filter(p => t === 'all' || (t === 'official') === official(p));
    document.querySelectorAll('[data-tier]').forEach(b => {
      b.setAttribute('aria-pressed', String(b.dataset.tier === view.tier));
      b.querySelector('span').textContent = of(b.dataset.tier).length;
    });
    document.querySelectorAll('[data-sort]').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.sort === view.sort)));
    const text = view.text.trim().toLowerCase();
    const show = of(view.tier)
      .filter(p => [p.name, words(p), p.about, kind(p)[0]].join(' ').toLowerCase().includes(text))
      .sort((a, b) => (view.sort === 'downloads' && counts ? (counts.get(b.name) || 0) - (counts.get(a.name) || 0) : 0) || a.name.localeCompare(b.name));
    grid.replaceChildren(...show.map(card), first);
    $('[data-none]').hidden = show.length > 0 || view.tier === 'community';
    first.hidden = of('community').length > 0 || view.tier === 'official' || !!text;
    $('[data-said]').textContent = `${show.length} ${show.length === 1 ? 'plugin' : 'plugins'}`;
  };

  document.querySelectorAll('[data-tier]').forEach(b => b.addEventListener('click', () => { view.tier = b.dataset.tier; list(); }));
  document.querySelectorAll('[data-sort]').forEach(b => b.addEventListener('click', () => { view.sort = b.dataset.sort; list(); }));
  $('[data-find]').addEventListener('input', e => { view.text = e.target.value; list(); });
  drawShelf();
  list();

  // the command shows one plugin after the other, so that nobody takes one for a must
  const turn = $('[data-turn]');
  let still = calm;
  let at = 0;
  const say = turn.querySelector('span');
  if (calm) say.textContent = '<name>';
  ['pointerenter', 'focusin'].forEach(e => turn.addEventListener(e, () => { still = true; }));
  ['pointerleave', 'focusout'].forEach(e => turn.addEventListener(e, () => { still = calm; }));
  turn.querySelector('.copy').addEventListener('click', () => send(say.textContent));
  setInterval(() => {
    if (still || document.hidden || scrollY > innerHeight || document.querySelector('.shelf:hover')) return;
    const all = Object.keys(shelf.blocks);
    const name = all[at++ % all.length];
    const out = say.animate([{ transform: 'none', opacity: 1 }, { transform: 'translateY(-0.9em)', opacity: 0 }], { duration: 160, easing: 'ease-in' });
    out.onfinish = () => {
      if (still) return;
      say.textContent = name;
      point(name);
      say.animate([{ transform: 'translateY(0.9em)', opacity: 0 }, { transform: 'none', opacity: 1 }], { duration: 260, easing: 'cubic-bezier(0.16, 1, 0.3, 1)' });
    };
  }, 2400);

  // from the author to your server, past the two checks of `nginr add` and the box it runs in
  const check = $('[data-check]');
  if (check) {
    const s = window.Iso(check, 20);
    const FINGER = 'M12 3a8 8 0 0 0-8 8v3h2.400v-3a5.600 5.600 0 0 1 11.200 0v6H20v-6a8 8 0 0 0-8-8zm0 4.200A3.800 3.800 0 0 0 8.200 11v8h2.400v-8a1.400 1.400 0 0 1 2.800 0v9.500h2.400V11A3.800 3.800 0 0 0 12 7.200z';
    const EYE = 'M12 5C6.500 5 3 9.500 2 12c1 2.500 4.500 7 10 7s9-4.500 10-7c-1-2.500-4.500-7-10-7zm0 3a4 4 0 1 1 0 8 4 4 0 0 1 0-8zm0 2.400a1.600 1.600 0 1 0 0 3.200 1.600 1.600 0 0 0 0-3.200z';
    s.block(-8.6, -2.2, -0.6, 20, 7.4, 0.6, 'ground');
    s.face(null, 'belt', [[-6, 0.4, 0], [8, 0.4, 0], [8, 2.4, 0], [-6, 2.4, 0]]);
    const box = s.group('sandbox');
    s.block(6.4, -0.8, 0, 3.8, 4.4, 0.3, 'iron', box);
    s.face(box, 'glass', [[10.2, -0.8, 3], [10.2, 3.6, 3], [10.2, 3.6, 0.3], [10.2, -0.8, 0.3]]);
    s.face(box, 'glass', [[6.4, -0.8, 3], [10.2, -0.8, 3], [10.2, -0.8, 0.3], [6.4, -0.8, 0.3]]);
    const inside = s.group();
    const front = s.group('sandbox');
    s.face(front, 'glass', [[6.4, 3.6, 3], [10.2, 3.6, 3], [10.2, 3.6, 0.3], [6.4, 3.6, 0.3]]);
    s.face(front, 'glass', [[6.4, -0.8, 3], [6.4, 3.6, 3], [6.4, 3.6, 0.3], [6.4, -0.8, 0.3]]);
    const between = s.group();
    const gate = (x, icon) => {
      const g = s.gate(x, 0.2, 2.4, 2.2, 'iron', 'door');
      s.block(x, 0.7, 2.55, 0.25, 1.4, 1.4, 'lit', g);
      s.sign(g, x - 0.02, 0.85, 2.7, 1.1, icon);
      return g;
    };
    const finger = gate(2.4, FINGER);
    const middle = s.group();
    const eye = gate(-2.6, EYE);
    const start = s.group();
    s.laptop(-8.2, 0.1, start);
    s.tag([-8.2, 2.7, 0], 'author', 'middle', 26);
    s.tag([-2.6, 2.6, 0], 'we read it', 'middle', 34);
    s.tag([2.4, 2.6, 0], 'same file?', 'middle', 34);
    s.tag([6.4, 3.6, 0], 'a closed box', 'start', 26);
    s.fit(4);
    const layer = x => (x < -2.6 ? [start] : x < 2.4 ? [middle] : x < 6.4 ? [between] : [inside]);
    const lit = e => s.flash(e, 'on', 500);
    const text = $('[data-check-says]');
    let run = 0;
    const Y = 1.4;
    const TRY = {
      fine: async old => {
        await s.parcel([[-5.8, Y, 0.1], [8.2, Y, 0.35]], { v: 6, layer, at: [[-2.6, () => lit(eye)], [2.4, () => lit(finger)]] });
        if (old()) return;
        lit(box);
        s.block(7.8, 1, 0.3, 0.8, 0.8, 0.8, 'lit', inside);
        text.textContent = 'It is the file we read, so it is installed. It can only reach the places on its card.';
      },
      swap: async old => {
        await s.parcel([[-5.8, Y, 0.1], [1.7, Y, 0.1]], { v: 6, layer, at: [[-2.6, () => lit(eye)], [-0.8, g => g.tone('bad')]] });
        if (old()) return;
        s.burst([2.2, Y, 1]);
        lit(finger);
        text.textContent = 'The fingerprint is different. nginr stops and installs nothing.';
        await s.parcel([[1.7, Y, 0.1], [0.4, Y, 1.4], [-0.8, Y, 0.1]], { v: 7, tone: 'bad', layer });
      },
      nosy: async old => {
        s.block(7.8, 1, 0.3, 0.8, 0.8, 0.8, 'lit', inside);
        for (const to of [[8.2, 3.1, 0.35], [9.6, Y, 0.35], [8.2, -0.3, 0.35]]) {
          await s.parcel([[8.2, Y, 0.35], to], { v: 5, tone: 'bad', size: 0.6, layer: () => [inside] });
          if (old()) return;
          lit(front);
        }
        text.textContent = 'It wants your files and other places. The box has no door to them.';
      },
    };
    document.querySelectorAll('[data-try]').forEach(b => b.addEventListener('click', () => {
      const mine = ++run;
      document.querySelectorAll('[data-try]').forEach(o => o.setAttribute('aria-pressed', String(o === b)));
      check.querySelectorAll('.parcel').forEach(g => g.remove());
      inside.replaceChildren();
      text.textContent = 'On its way.';
      TRY[b.dataset.try](() => mine !== run);
    }));
  }

  (async () => {
    try {
      const l = (await window.remember(LIST)).plugins.filter(p => NAME.test(p.name));
      if (l.length) { plugins = l; drawShelf(); list(); }
    } catch { /* the list above stays */ }
    // every repository that plugins come from. All versions of a plugin count together.
    const sum = new Map();
    await Promise.all([...new Set(plugins.map(p => source(p)?.[1]).filter(Boolean))].map(async repo => {
      try {
        const files = (await window.remember(`https://api.github.com/repos/${repo}/releases?per_page=100`, rs => rs.flatMap(r => r.assets.map(a => [a.name, a.download_count])))) || [];
        plugins.filter(p => source(p)?.[1] === repo).forEach(p => sum.set(p.name, files.filter(f => f[0] === source(p)[2]).reduce((n, f) => n + f[1], 0)));
      } catch { /* no number is better than a wrong one */ }
    }));
    if (!sum.size) return;
    counts = sum;
    $('[data-total]').textContent = `${[...sum.values()].reduce((a, b) => a + b, 0).toLocaleString('en')} downloads so far, updates included. Counted by GitHub.`;
    list();
  })();
})();
