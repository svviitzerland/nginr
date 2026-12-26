(() => {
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
    navigator.clipboard.writeText(code.innerText.trim()).then(() => {
      b.textContent = 'Copied';
      b.classList.add('done');
      setTimeout(() => { b.textContent = 'Copy'; b.classList.remove('done'); }, 1400);
    });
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

  // docs: search in all topics and their folded parts
  const entries = topics.slice(1).flatMap(t => [
    { id: t.id, title: name(t), of: '', words: `${t.dataset.also || ''} ${t.textContent}`.toLowerCase(), also: (t.dataset.also || '').split(' ') },
    ...[...t.querySelectorAll('details')].map(d => ({ id: d.id, title: d.firstElementChild.textContent, of: name(t), words: d.textContent.toLowerCase(), also: [] })),
  ]);
  const search = text => {
    const want = text.toLowerCase().split(/\s+/).filter(Boolean);
    return entries.map(e => {
      const title = e.title.toLowerCase();
      const all = `${title} ${e.of.toLowerCase()} ${e.words}`;
      if (!want.every(w => all.includes(w))) return [0, e];
      return [want.reduce((n, w) => n + (title.startsWith(w) ? 9 : title.includes(w) ? 6 : e.also.some(a => a.startsWith(w)) ? 7 : 1), e.of ? 0 : 0.5), e];
    }).filter(([n]) => n).sort((a, b) => b[0] - a[0]).slice(0, 8).map(([, e]) => e);
  };
  const box = (place, hides) => {
    const input = node('input', 'search');
    Object.assign(input, { type: 'search', placeholder: 'Search the docs', autocomplete: 'off', spellcheck: false });
    input.setAttribute('aria-label', 'Search the docs');
    const out = node('div', 'results');
    out.setAttribute('aria-live', 'polite');
    place.after(input, out);
    const list = () => {
      const q = input.value.trim();
      const found = q ? search(q) : [];
      hides().forEach(e => e.classList.toggle('away', Boolean(q)));
      out.replaceChildren(...found.map(e => {
        const a = node('a');
        a.href = `#${e.id}`;
        a.append(node('b', '', e.title), node('span', '', e.of));
        return a;
      }));
      if (q && !found.length) out.append(node('p', '', 'Nothing found. Try one word.'));
    };
    input.addEventListener('input', list);
    input.addEventListener('keydown', e => {
      if (e.key === 'Enter') out.querySelector('a')?.click();
      if (e.key === 'Escape') { input.value = ''; list(); }
    });
    out.addEventListener('click', e => { if (e.target.closest('a')) { input.value = ''; list(); show(); } });
    return input;
  };
  const top = topics[0];
  const main = box(top.querySelector('.lead'), () => [top.querySelector('.tasks')]);
  const small = box(links[0], () => [...side.querySelectorAll('h2, a:not(.first, .results a)')]);
  document.addEventListener('keydown', e => {
    if (e.key !== '/' || e.ctrlKey || e.metaKey || e.target.closest('input, textarea')) return;
    e.preventDefault();
    (top.classList.contains('here') ? main : small).focus();
  });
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
