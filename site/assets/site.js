// where this file is, to find the other pages from any of them
window.nginrAt = document.currentScript.src;

// one of several ways to say the same, as a small switch with a sign for each
(() => {
  const SIGNS = {
    Command: 'M5 7l5 5-5 5M13 17h6',
    Nginrfile: 'M7 3h7l4 4v14H7zM10 11h5M10 15h5',
  };
  // the way that was used last, if it is one of these
  window.chosen = names => {
    let old = null;
    try { old = localStorage.getItem('nginr how'); } catch { /* storage is off */ }
    return names.includes(old) ? old : names[0];
  };
  window.choice = (names, label, done) => {
    const how = document.createElement('div');
    how.className = 'how';
    how.setAttribute('role', 'group');
    how.setAttribute('aria-label', label);
    const thumb = document.createElement('i');
    const all = names.map(n => {
      const b = document.createElement('button');
      b.type = 'button';
      const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
      const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
      const logo = window.LOGOS?.[n.toLowerCase()];
      svg.setAttribute('viewBox', '0 0 24 24');
      svg.setAttribute('aria-hidden', 'true');
      if (logo) svg.setAttribute('class', 'logo');
      path.setAttribute('d', logo || SIGNS[n]);
      svg.append(path);
      b.append(svg, n);
      b.addEventListener('click', () => {
        if (b.getAttribute('aria-pressed') === 'true') return;
        how.set(n);
        done(n);
      });
      return b;
    });
    const slide = () => {
      const b = all.find(a => a.getAttribute('aria-pressed') === 'true');
      if (b?.offsetWidth) Object.assign(thumb.style, { width: `${b.offsetWidth}px`, height: `${b.offsetHeight}px`, transform: `translate(${b.offsetLeft}px, ${b.offsetTop}px)` });
    };
    how.set = n => {
      all.forEach((b, i) => b.setAttribute('aria-pressed', String(names[i] === n)));
      slide();
    };
    how.append(thumb, ...all);
    new ResizeObserver(slide).observe(how);
    return how;
  };
})();

(() => {
  // Keys in the examples are only places for one. Each is marked, and a line under the code
  // says where the real one comes from.
  const MADE = 'from `openssl rand -hex 32`';
  const YOURS = {
    'your tunnel key': how => (how === 'Nginrfile' ? MADE : 'from `nginr tunnel add`'),
    'your agent key': () => MADE,
    'your auth key': () => MADE,
    'your link secret': () => MADE,
    'your AI key': () => 'from `nginr ai key web`',
    'your bot token': () => 'from @BotFather',
    'your chat number': () => 'from `getUpdates`, see below',
    'your password hash': () => 'from `nginr hash-password`',
  };
  const VARIABLES = {
    LINK_SECRET: MADE,
    CF_TOKEN: 'from your Cloudflare account',
    HETZNER_TOKEN: 'from your Hetzner account',
    OPENAI_API_KEY: 'from OpenAI',
    BOT_TOKEN: 'from @BotFather',
    CHAT_ID: 'from `getUpdates`, see below',
    DISCORD_WEBHOOK: 'from the settings of your channel',
    CROWDSEC_KEY: 'from `cscli bouncers add nginr`',
    TUNNEL_KEY: 'from `openssl rand -hex 32`',
    ID: 'and',
    SECRET: 'from your login provider',
  };
  const PLACE = /<(your [A-Za-z ]+)>|\{\$([A-Z_]+)\}/g;
  const words = (to, text) => text.split('`').forEach((t, i) => {
    const e = i % 2 ? document.createElement('code') : null;
    if (e) e.textContent = t;
    to.append(e || t);
  });
  window.secrets = (code, how) => {
    const found = new Map();
    const walk = document.createTreeWalker(code, NodeFilter.SHOW_TEXT);
    const all = [];
    while (walk.nextNode()) all.push(walk.currentNode);
    all.forEach(n => {
      const parts = [];
      let at = 0;
      for (const m of n.data.matchAll(PLACE)) {
        const says = m[1] ? YOURS[m[1]]?.(how) : VARIABLES[m[2]];
        if (!says) continue;
        const e = document.createElement('span');
        e.className = 'fill';
        e.textContent = m[0];
        parts.push(n.data.slice(at, m.index), e);
        at = m.index + m[0].length;
        found.set(m[0], says);
      }
      if (parts.length) n.replaceWith(...parts, n.data.slice(at));
    });
    if (!found.size) return null;
    const from = document.createElement('p');
    from.className = 'whence';
    found.forEach((says, what) => {
      const one = document.createElement('span');
      const b = document.createElement('b');
      b.textContent = what.replace(/[<>{}$]/g, '').replace(/^y/, 'Y');
      one.append(b, ' ');
      words(one, says);
      from.append(one, ' ');
    });
    return from;
  };
  window.copied = (b, code) => {
    const open = [...code.querySelectorAll('.fill')].filter(f => !f.closest('.out'));
    const mine = open.find(f => f.textContent.startsWith('<'));
    b.textContent = mine ? `Copied, now put in ${mine.textContent.slice(1, -1)}` : 'Copied';
    b.classList.add('done');
    open.forEach(f => f.classList.add('look'));
    clearTimeout(b.wait);
    b.wait = setTimeout(() => {
      b.textContent = 'Copy';
      b.classList.remove('done');
      open.forEach(f => f.classList.remove('look'));
    }, mine ? 3500 : 1400);
  };
  document.querySelectorAll('.prose pre').forEach(pre => {
    const from = window.secrets(pre.querySelector('code'), pre.closest('[data-how]')?.dataset.how);
    if (!from) return;
    pre.classList.add('asks');
    pre.after(from);
  });

  // copy buttons: on command lines and on every docs code block
  document.querySelectorAll('.prose pre').forEach(pre => {
    const b = document.createElement('button');
    b.className = 'copy';
    b.type = 'button';
    b.textContent = 'Copy';
    pre.appendChild(b);
  });
  document.addEventListener('click', e => {
    const b = e.target.closest('.copy');
    if (!b) return;
    const code = b.parentElement.querySelector('code');
    if (!code || !navigator.clipboard) return;
    // what the terminal asks is not part of the command
    const c = code.cloneNode(true);
    c.querySelectorAll('.out').forEach(o => o.remove());
    navigator.clipboard.writeText(c.textContent.trim()).then(() => window.copied(b, code));
  });

  // docs: section menu on small screens
  const menu = document.querySelector('.doc-menu');
  const side = document.querySelector('.side');
  if (menu && side) {
    menu.addEventListener('click', () => {
      menu.setAttribute('aria-expanded', String(side.classList.toggle('open')));
    });
    side.addEventListener('click', e => {
      if (e.target.closest('a')) { side.classList.remove('open'); menu.setAttribute('aria-expanded', 'false'); }
    });
  }

  // docs: one topic at a time. Without this script all of them are on the page.
  const topics = [...document.querySelectorAll('.prose section[id]')];
  if (!side || !topics.length) return;
  const links = [...side.querySelectorAll('a')];
  const name = t => t.querySelector('h1, h2').firstChild.textContent.trim();
  const node = (tag, cls, text = '') => {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    e.textContent = text;
    return e;
  };
  document.documentElement.classList.add('one');
  const next = node('nav', 'onto');
  next.setAttribute('aria-label', 'More topics');
  document.querySelector('.prose').append(next);
  const order = links.map(a => topics.find(t => `#${t.id}` === a.hash)).filter(Boolean);
  const show = first => {
    let at = null;
    try { at = document.getElementById(decodeURIComponent(location.hash.slice(1))); } catch { /* not one of ours */ }
    const topic = at?.closest('.prose section') || topics[0];
    topics.forEach(t => t.classList.toggle('here', t === topic));
    links.forEach(a => (a.hash === `#${topic.id}` ? a.setAttribute('aria-current', 'page') : a.removeAttribute('aria-current')));
    if (menu) menu.textContent = topic === topics[0] ? 'All topics' : name(topic);
    document.title = topic === topics[0] ? 'Docs | nginr' : `${name(topic)} | nginr`;
    const i = order.indexOf(topic);
    next.replaceChildren(...(i > 0 ? [[order[i - 1], 'Before'], [order[i + 1], 'Next']] : []).filter(([t]) => t && t !== topics[0]).map(([t, word]) => {
      const a = node('a', word.toLowerCase());
      a.href = `#${t.id}`;
      a.append(node('span', '', word), node('b', '', name(t)));
      return a;
    }));
    const part = at?.closest('details');
    if (part) part.open = true;
    if (part) part.scrollIntoView({ behavior: 'instant' });
    else if (!first || location.hash) scrollTo({ top: 0, behavior: 'instant' });
    links.find(a => a.hasAttribute('aria-current'))?.scrollIntoView({ block: 'nearest' });
  };
  addEventListener('hashchange', () => show());

  // docs: what can be said by command and in the Nginrfile. The choice counts for all topics
  const pills = [];
  topics.filter(t => t.querySelector('.either')).forEach(topic => {
    const parts = [...topic.querySelectorAll('.either > *')];
    const set = name => parts.forEach(p => { p.hidden = p.dataset.how !== name; });
    const pill = window.choice([...new Set(parts.map(p => p.dataset.how))], 'Show how', name => {
      try { localStorage.setItem('nginr how', name); } catch { /* storage is off */ }
      pills.forEach(p => p(name));
    });
    pills.push(name => { set(name); pill.set(name); });
    const title = topic.querySelector('h2');
    const row = node('div', 'ask');
    title.before(row);
    row.append(title, pill);
  });
  pills.forEach(p => p(window.chosen(['Command', 'Nginrfile'])));

  // docs: the box at the top and the one beside the topics open the search
  const box = place => {
    const b = node('button', 'search', 'Search the docs');
    b.type = 'button';
    b.dataset.find = '';
    b.append(node('kbd'));
    place.after(b);
  };
  box(topics[0].querySelector('.lead'));
  box(links[0]);
  show(true);
})();

// JSON from GitHub, kept for an hour because it answers only so often
window.remember = async (url, pick = x => x) => {
  const key = `nginr ${url}`;
  let old = null;
  try { old = JSON.parse(localStorage.getItem(key)); } catch { /* storage is off */ }
  if (old && Date.now() - old.at < 36e5) return old.v;
  try {
    const r = await fetch(url);
    if (!r.ok) throw new Error(r.status);
    const v = pick(await r.json());
    try { localStorage.setItem(key, JSON.stringify({ at: Date.now(), v })); } catch { /* storage is off */ }
    return v;
  } catch (e) {
    if (old) return old.v;
    throw e;
  }
};

// stars next to the GitHub sign
(async () => {
  const s = document.querySelector('[data-stars]');
  if (!s) return;
  try {
    const n = await window.remember('https://api.github.com/repos/svviitzerland/nginr', r => r.stargazers_count);
    if (!Number.isFinite(n)) return;
    s.querySelector('b').textContent = n < 1000 ? n : `${(n / 1000).toFixed(1).replace('.0', '')}k`;
    s.closest('a').setAttribute('aria-label', `nginr on GitHub, ${n} stars`);
    s.hidden = false;
  } catch { /* the sign alone is fine */ }
})();

// the marker in the floating bar follows the pointer and the section being read
(() => {
  const nav = document.querySelector('.nav nav');
  if (!nav) return;
  const links = [...nav.querySelectorAll(':scope > a, .usedrop > button')];
  const i = document.createElement('i');
  nav.prepend(i);
  const put = a => {
    nav.style.setProperty('--o', a ? 1 : 0);
    if (!a) return;
    nav.style.setProperty('--x', `${a.offsetLeft + (a.parentElement === nav ? 0 : a.parentElement.offsetLeft)}px`);
    nav.style.setProperty('--w', `${a.offsetWidth}px`);
  };
  const here = () => links.find(a => a.hasAttribute('aria-current') || a.hasAttribute('data-here'));
  links.forEach(a => ['pointerenter', 'focus'].forEach(e => a.addEventListener(e, () => put(a))));
  nav.addEventListener('pointerleave', () => put(here()));
  nav.addEventListener('focusout', () => put(here()));
  addEventListener('resize', () => put(here()));
  document.fonts?.ready.then(() => put(here()));
  put(here());
  const parts = links.filter(a => a.getAttribute('href')?.startsWith('#')).map(a => [a, document.querySelector(a.hash)]);
  if (!parts.length) return;
  const spy = new IntersectionObserver(es => es.forEach(e => {
    const a = parts.find(p => p[1] === e.target)[0];
    a.toggleAttribute('aria-current', e.isIntersecting);
    put(here());
  }), { rootMargin: '-45% 0px -54% 0px' });
  parts.forEach(p => spy.observe(p[1]));
})();

// the menu in the bar: a mouse opens it by being there, the rest with a click
(() => {
  const drop = document.querySelector('.usedrop');
  if (!drop) return;
  const button = drop.querySelector('button');
  let mouse = false;
  let away = 0;
  const set = on => {
    clearTimeout(away);
    drop.classList.toggle('open', on);
    button.setAttribute('aria-expanded', String(on));
  };
  const open = () => drop.classList.contains('open');
  drop.addEventListener('pointerenter', e => { if (e.pointerType === 'mouse') set(true); });
  drop.addEventListener('pointerleave', e => { if (e.pointerType === 'mouse') away = setTimeout(set, 160, false); });
  button.addEventListener('pointerdown', e => { mouse = e.pointerType === 'mouse'; });
  button.addEventListener('click', e => {
    // it is open already because the mouse is there. A key press has no `detail`
    set(mouse && e.detail ? true : !open());
  });
  drop.addEventListener('keydown', e => {
    const all = [button, ...drop.querySelectorAll('.usemenu a')].filter(a => a.offsetParent);
    const at = all.indexOf(document.activeElement);
    if (e.key === 'ArrowDown' || (e.key === 'ArrowUp' && at > 0)) {
      e.preventDefault();
      set(true);
      const to = all[Math.min(all.length - 1, at + (e.key === 'ArrowDown' ? 1 : -1))];
      requestAnimationFrame(() => to.focus());
    }
  });
  drop.addEventListener('focusout', e => { if (e.relatedTarget && !drop.contains(e.relatedTarget)) set(false); });
  document.addEventListener('keydown', e => {
    if (e.key !== 'Escape' || !open()) return;
    if (drop.contains(document.activeElement)) button.focus();
    set(false);
  });
  document.addEventListener('pointerdown', e => { if (!drop.contains(e.target)) set(false); });
})();

// the name in the footer, a field of blocks that rise under the pointer
(() => {
  const cv = document.querySelector('[data-field]');
  if (!cv) return;
  const GLYPH = {
    n: ['.....', '.....', '####.', '##.##', '##.##', '##.##', '##.##', '.....', '.....'],
    g: ['.....', '.....', '#####', '##.##', '##.##', '#####', '...##', '...##', '#####'],
    i: ['##', '..', '##', '##', '##', '##', '##', '..', '..'],
    r: ['....', '....', '####', '##.#', '##..', '##..', '##..', '....', '....'],
  };
  const rows = [...'nginr'].map(c => GLYPH[c]);
  const word = GLYPH.n.map((_, y) => rows.map(g => g[y]).join('.'));
  const WW = word[0].length;
  const ROWS = 13;
  const calm = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const g = cv.getContext('2d');
  let W = 0;
  let H = 0;
  let u = 0;
  let cols = 0;
  let from = 0;
  let up = [];
  let seen = false;
  let frame = 0;
  let mouse = null;
  let waves = [];
  const mix = (a, b, k) => `rgb(${a.map((v, i) => v + (b[i] - v) * k | 0)})`;
  const TOP = [[38, 32, 28], [255, 132, 72]];
  const SIDE = [[25, 21, 18], [150, 60, 24]];
  const size = () => {
    const d = Math.min(devicePixelRatio || 1, 2);
    W = cv.clientWidth;
    H = cv.clientHeight;
    cv.width = W * d;
    cv.height = H * d;
    g.setTransform(d, 0, 0, d, 0, 0);
    u = Math.min(W / (WW + 3), H / (ROWS * 0.62 + 1.6));
    cols = Math.ceil(W / u) + 8;
    cols += (cols - WW) % 2 ? 1 : 0;
    from = (cols - WW) / 2;
    up = new Float32Array(cols * ROWS);
    draw(0);
  };
  const spot = (x, y) => [W / 2 + (x - cols / 2) * u - (y - ROWS / 2) * u * 0.18, H - (ROWS - y) * u * 0.62 + u * 0.4];
  function draw(t) {
    g.clearRect(0, 0, W, H);
    for (let y = 0; y < ROWS; y++) {
      for (let x = 0; x < cols; x++) {
        const on = word[y - 2]?.[x - from] === '#';
        const [sx, sy] = spot(x, y);
        let want = on ? 0.3 : 0.02;
        let heat = on ? 0.74 : 0;
        if (mouse) {
          const k = Math.max(0, 1 - Math.hypot(sx + u / 2 - mouse[0], (sy - mouse[1]) * 1.4) / (u * 5));
          want += k * k * 0.75;
          heat += k * k * 0.6;
        }
        waves.forEach(w => {
          const r = (t - w.t) / 1000 * u * 17;
          const k = Math.max(0, 1 - Math.abs(Math.hypot(sx - w.x, (sy - w.y) * 1.5) - r) / (u * 1.8)) * Math.max(0, 1 - (t - w.t) / w.life);
          want += k * 0.6;
          heat += k * 0.6;
        });
        const i = y * cols + x;
        up[i] += (want - up[i]) * (t ? 0.16 : 1);
        const h = up[i] * u;
        const far = 0.35 + 0.65 * y / ROWS;
        heat = Math.min(1, heat) * (on ? 1 : far);
        const w = u * 0.88;
        const d = u * 0.62 * 0.86;
        const k = u * 0.18 * 0.86;
        g.fillStyle = mix(SIDE[0], SIDE[1], heat);
        g.fillRect(sx - k, sy + d - h, w, h + 1.5);
        g.fillStyle = mix(TOP[0], TOP[1], heat);
        g.beginPath();
        g.moveTo(sx, sy - h);
        g.lineTo(sx + w, sy - h);
        g.lineTo(sx + w - k, sy + d - h);
        g.lineTo(sx - k, sy + d - h);
        g.fill();
      }
    }
  }
  const tick = t => {
    if (!seen) { frame = 0; return; }
    waves = waves.filter(w => t - w.t < w.life);
    draw(t);
    frame = requestAnimationFrame(tick);
  };
  const drop = (x, y, life = 2600) => { if (!calm) waves.push({ x, y, t: performance.now(), life }); };
  new IntersectionObserver(es => {
    const was = seen;
    seen = es[es.length - 1].isIntersecting && !calm;
    if (seen && !was) drop(0, H / 2, 3400);
    if (seen && !frame) frame = requestAnimationFrame(tick);
  }, { threshold: 0.2 }).observe(cv);
  const at = e => { const r = cv.getBoundingClientRect(); return [e.clientX - r.left, e.clientY - r.top]; };
  cv.addEventListener('pointermove', e => { mouse = at(e); });
  cv.addEventListener('pointerleave', () => { mouse = null; });
  cv.addEventListener('pointerdown', e => { const [x, y] = at(e); drop(x, y); });
  new ResizeObserver(size).observe(cv);
})();

// search, on every page: Command K, Control K or a slash
(() => {
  const root = new URL('../', window.nginrAt);
  const mac = /Mac|iP(hone|ad)/.test(navigator.platform);
  document.querySelectorAll('[data-find] kbd').forEach(k => { k.textContent = mac ? '⌘K' : 'Ctrl K'; });
  const node = (tag, cls, text = '') => {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    e.textContent = text;
    return e;
  };
  const flat = e => e.textContent.replace(/\s+/g, ' ').trim();

  const PAGES = [
    ['', 'Home', 'Start, config builder and web interface', 'try demo builder generator'],
    ['web-server/', 'Web server', 'Show files, an app or PHP', 'static react vue wordpress laravel folder'],
    ['reverse-proxy/', 'Reverse proxy', 'Put an app online', 'websocket'],
    ['tunnel/', 'Tunnel', 'Reach an app behind a router', 'router ngrok cloudflared homelab'],
    ['load-balancer/', 'Load balancer', 'Share the visitors', 'smart sticky'],
    ['mail-proxy/', 'Mail proxy', 'One address for your mail', 'imap pop3 smtp email dovecot postfix'],
    ['ai-gateway/', 'AI gateway', 'One address for all models', 'claude gpt gemini ollama openai llm'],
    ['architecture/', 'Architecture', 'What happens inside', 'how it works'],
    ['platforms/', 'Platforms', 'Docker, Swarm, Nomad and Kubernetes', 'compose container k8s'],
    ['plugins/', 'Plugins', 'What can be added', 'extension wasm'],
  ].map(([to, title, of, also]) => ({ to: new URL(to, root).href, kind: 'Pages', title, of, text: '', also, rank: 3 }));
  const FIRST = ['quick-start', 'reverse-proxy', 'tunnel', 'ai', 'containers', 'cli'];

  // what somebody reads there, with a space between the blocks
  const text = (e, without) => {
    const c = e.cloneNode(true);
    c.querySelectorAll(`${without}, .flag, .copy, .how, .by, .whence`).forEach(x => x.remove());
    c.querySelectorAll('p, li, pre, td, th, h3').forEach(x => x.append(' '));
    return flat(c);
  };

  // The docs are the index, so there is nothing to keep up to date. Other pages fetch them.
  const read = doc => {
    const at = id => new URL(`docs/#${id}`, root).href;
    const out = [];
    doc.querySelectorAll('.prose section[id]').forEach(t => {
      if (t.id === 'introduction') return;
      const name = t.querySelector('h2').firstChild.textContent.trim();
      const lead = t.querySelector('.lead');
      out.push({ to: at(t.id), id: t.id, kind: 'Docs', title: name, of: lead ? flat(lead) : '', text: text(t, 'details, table, h2, .lead'), also: t.dataset.also || '', rank: 3 });
      t.querySelectorAll('details').forEach(d => out.push({ to: at(d.id), kind: 'Docs', title: flat(d.firstElementChild), of: name, text: text(d, 'summary'), also: '', rank: 2 }));
      t.querySelectorAll('tr').forEach(r => {
        const [a, b] = r.children;
        if (a?.tagName !== 'TD' || !b || !a.querySelector('code')) return;
        const command = t.id === 'cli';
        const to = command ? b.querySelector('a')?.getAttribute('href') : '';
        out.push({ to: at(to?.startsWith('#') ? to.slice(1) : r.closest('details')?.id || t.id), kind: command ? 'Commands' : 'Options', title: flat(a), of: command ? flat(b) : name, text: flat(b), also: '', rank: command ? 2.5 : 1 });
      });
    });
    return out;
  };
  let index = null;
  const load = () => {
    index ||= document.querySelector('.prose section[id]')
      ? Promise.resolve(read(document))
      : fetch(new URL('docs/', root)).then(r => {
        if (!r.ok) throw new Error(r.status);
        return r.text();
      }).then(t => read(new DOMParser().parseFromString(t, 'text/html')));
    index.catch(() => { index = null; });
    return index;
  };

  const words = q => q.toLowerCase().split(/\s+/).filter(Boolean);
  const find = (all, q) => {
    const want = words(q);
    const whole = want.join(' ');
    return all.map(e => {
      const title = e.title.toLowerCase();
      const also = e.also.split(' ');
      const rest = `${e.of} ${e.text}`.toLowerCase();
      let n = (title === whole && e.kind !== 'Options') || title === `nginr ${whole}` ? 12 : title.startsWith(whole) ? 5 : 0;
      for (const w of want) {
        if (title.split(/[^\w]+/).some(t => t.startsWith(w)) || title.startsWith(w)) n += 9;
        else if (also.some(a => a.startsWith(w))) n += also.includes(w) ? 14 : 8;
        else if (title.includes(w)) n += 5;
        else if (rest.includes(w)) n += 1;
        else return [0, e];
      }
      return [n + e.rank, e];
    }).filter(([n]) => n).sort((a, b) => b[0] - a[0]).slice(0, 14).map(([, e]) => e);
  };
  // the words that were looked for, marked
  const mark = (to, text, want) => {
    const low = text.toLowerCase();
    // a letter that changes its length would move the marks
    let at = low.length === text.length ? 0 : text.length;
    if (at) to.append(text);
    while (at < text.length) {
      const next = want.map(w => [low.indexOf(w, at), w.length]).filter(([i]) => i >= 0).sort((a, b) => a[0] - b[0] || b[1] - a[1])[0];
      if (!next) { to.append(text.slice(at)); break; }
      to.append(text.slice(at, next[0]), node('mark', '', text.slice(next[0], next[0] + next[1])));
      at = next[0] + next[1];
    }
    return to;
  };
  // the place in the text, if the title does not say why it was found
  const under = (e, want) => {
    const seen = `${e.title} ${e.of}`.toLowerCase();
    const w = want.find(x => !seen.includes(x) && e.text.toLowerCase().includes(x));
    if (!w) return e.of;
    const i = e.text.toLowerCase().indexOf(w);
    const from = i < 40 ? 0 : e.text.indexOf(' ', i - 34) + 1;
    // a folded part says which topic it belongs to
    return `${e.rank === 2 ? `${e.of} › ` : from ? '… ' : ''}${e.text.slice(from, i + 70)}`;
  };

  let box = null;
  let input;
  let out;
  let rows = [];
  let on = 0;
  const pick = (n, scroll) => {
    on = n;
    rows.forEach((r, i) => r.setAttribute('aria-selected', String(i === n)));
    if (rows[n]) input.setAttribute('aria-activedescendant', rows[n].id);
    else input.removeAttribute('aria-activedescendant');
    if (scroll) rows[n]?.scrollIntoView({ block: 'nearest' });
  };
  let mouse = null;
  let turn = 0;
  const list = async () => {
    const me = ++turn;
    const q = input.value.trim();
    let all = PAGES;
    let whole = true;
    try { all = [...PAGES, ...await load()]; } catch { whole = false; }
    if (me !== turn) return;
    const want = words(q);
    const found = q ? find(all, q) : [...FIRST.map(id => all.find(e => e.id === id)).filter(Boolean), ...PAGES.slice(1)];
    out.replaceChildren();
    rows = [];
    for (const kind of [...new Set(found.map(e => e.kind))]) {
      const group = node('div');
      group.setAttribute('role', 'group');
      group.setAttribute('aria-label', kind);
      group.append(node('h2', '', kind));
      found.filter(e => e.kind === kind).forEach(e => {
        const a = node('a');
        a.href = e.to;
        a.id = `found-${rows.length}`;
        a.tabIndex = -1;
        a.setAttribute('role', 'option');
        const n = rows.length;
        a.append(mark(node('b', kind === 'Commands' || kind === 'Options' ? 'code' : ''), e.title, want), mark(node('span'), under(e, want), want));
        a.addEventListener('pointermove', e => {
          // a list that changes below a mouse at rest is not a choice
          const moved = mouse && (mouse[0] !== e.clientX || mouse[1] !== e.clientY);
          mouse = [e.clientX, e.clientY];
          if (moved && on !== n) pick(n);
        });
        rows.push(a);
        group.append(a);
      });
      out.append(group);
    }
    if (!found.length) out.append(node('p', '', 'Nothing found. Try one word.'));
    if (!whole) out.append(node('p', '', 'The docs could not be loaded, so these are only the pages.'));
    out.scrollTop = 0;
    pick(0);
  };
  const build = () => {
    box = node('dialog', 'find-box');
    box.setAttribute('aria-label', 'Search');
    const top = node('div', 'find-top');
    input = node('input');
    Object.assign(input, { type: 'text', placeholder: 'Search the docs, commands and pages', autocomplete: 'off', spellcheck: false, enterKeyHint: 'go' });
    input.setAttribute('role', 'combobox');
    input.setAttribute('aria-label', 'Search');
    input.setAttribute('aria-expanded', 'true');
    input.setAttribute('aria-controls', 'found');
    input.setAttribute('aria-autocomplete', 'list');
    const shut = node('button', '', 'Close');
    shut.type = 'button';
    shut.addEventListener('click', () => box.close());
    out = node('div', 'found');
    out.id = 'found';
    out.setAttribute('role', 'listbox');
    out.setAttribute('aria-label', 'Found');
    top.append(input, shut);
    box.append(top, out);
    document.body.append(box);
    input.addEventListener('input', list);
    box.addEventListener('keydown', e => {
      if (e.isComposing) return;
      const step = { ArrowDown: 1, ArrowUp: -1 }[e.key];
      if (step && rows.length) {
        e.preventDefault();
        pick((on + step + rows.length) % rows.length, true);
      }
      if (e.key === 'Enter' && e.target === input) {
        e.preventDefault();
        rows[on]?.click();
      }
    });
    // beside it is out
    box.addEventListener('click', e => {
      if (e.target === box) box.close();
      const a = e.target.closest('.found a');
      if (!a || e.metaKey || e.ctrlKey || e.shiftKey) return;
      box.close();
      // the same place again changes no address, so nothing else would hear of it
      if (a.href === location.href) dispatchEvent(new HashChangeEvent('hashchange'));
    });
  };
  const open = () => {
    if (!box) build();
    if (box.open) return;
    input.value = '';
    box.showModal();
    input.focus();
    list();
  };
  document.addEventListener('click', e => { if (e.target.closest('[data-find]')) open(); });
  document.addEventListener('keydown', e => {
    if (e.isComposing) return;
    if ((e.metaKey || e.ctrlKey) && !e.shiftKey && !e.altKey && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      if (box?.open) box.close();
      else open();
    } else if (e.key === '/' && !e.metaKey && !e.ctrlKey && !e.altKey && !e.target.closest('input, textarea, select, [contenteditable]') && !document.querySelector('dialog[open]')) {
      e.preventDefault();
      open();
    }
  });
})();
