// Small 3D pictures as SVG. x runs up to the right, y down to the right, z is up.
// Blocks are drawn in the order they are added, so add the far ones first.
window.Iso = (svg, u = 20) => {
  const NS = 'http://www.w3.org/2000/svg';
  const calm = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const box = [1e9, 1e9, -1e9, -1e9];
  const p = (x, y, z = 0) => [(x + y) * 0.866 * u, (y - x) * 0.5 * u - z * u];
  const see = q => { box[0] = Math.min(box[0], q[0]); box[1] = Math.min(box[1], q[1]); box[2] = Math.max(box[2], q[0]); box[3] = Math.max(box[3], q[1]); return q; };
  const el = (name, at, to = svg) => {
    const e = document.createElementNS(NS, name);
    Object.entries(at).forEach(([k, v]) => e.setAttribute(k, v));
    to.append(e);
    return e;
  };
  svg.textContent = '';
  svg.classList.add('iso');
  const face = (g, c, pts) => el('polygon', { class: c, points: pts.map(q => see(p(...q)).map(v => v.toFixed(1)).join()).join(' ') }, g);
  const s = { p, svg };
  s.group = (cls = '') => el('g', { class: cls });
  s.block = (x, y, z, w, d, h, tone = '', to) => {
    const g = el('g', { class: `b ${tone}` }, to || svg);
    const [X, Y, Z] = [x + w, y + d, z + h];
    face(g, 'l', [[x, y, Z], [x, Y, Z], [x, Y, z], [x, y, z]]);
    face(g, 'r', [[x, Y, Z], [X, Y, Z], [X, Y, z], [x, Y, z]]);
    face(g, 't', [[x, y, Z], [X, y, Z], [X, Y, Z], [x, Y, Z]]);
    return g;
  };
  // a door frame across the way
  s.gate = (x, y, d, h, tone = '', cls = '') => {
    const g = s.group(cls);
    s.block(x, y, 0, 0.35, 0.35, h, tone, g);
    s.block(x, y + d - 0.35, 0, 0.35, 0.35, h, tone, g);
    s.block(x, y, h, 0.35, d, 0.35, tone, g);
    return g;
  };
  s.path = (pts, cls = 'way') => el('polyline', { class: cls, points: pts.map(q => see(p(...q)).join()).join(' ') });
  s.text = (at, str, anchor = 'middle', dy = 0, cls = '') => {
    const [x, y] = p(...at);
    const w = str.length * 7.4;
    see([x - (anchor === 'middle' ? w / 2 : anchor === 'end' ? w : 0), y + dy - 14]);
    see([x + (anchor === 'middle' ? w / 2 : anchor === 'end' ? 0 : w), y + dy + 5]);
    const t = el('text', { x, y: y + dy, 'text-anchor': anchor, class: cls });
    t.textContent = str;
    return t;
  };
  s.fit = (pad = 8) => { svg.setAttribute('viewBox', [box[0] - pad, box[1] - pad, box[2] - box[0] + 2 * pad, box[3] - box[1] + 2 * pad].map(v => v.toFixed(0)).join(' ')); };
  // a visitor walks along the points, and the promise ends when it arrives
  s.run = (pts, { v = 9, tone = '', under } = {}) => new Promise(done => {
    const q = pts.map(a => p(...a));
    const at = [0];
    for (let i = 1; i < q.length; i++) at.push(at[i - 1] + Math.hypot(q[i][0] - q[i - 1][0], q[i][1] - q[i - 1][1]));
    const len = at[at.length - 1];
    const where = d => {
      let i = 1;
      while (i < at.length - 1 && at[i] < d) i++;
      const k = Math.max(0, Math.min(1, (d - at[i - 1]) / (at[i] - at[i - 1] || 1)));
      return [q[i - 1][0] + (q[i][0] - q[i - 1][0]) * k, q[i - 1][1] + (q[i][1] - q[i - 1][1]) * k];
    };
    const g = el('g', { class: `dot ${tone}` });
    // it passes behind this one instead of shining through it
    if (under) svg.insertBefore(g, under);
    const halo = el('circle', { r: u * 0.55, class: 'halo' }, g);
    const tail = el('polyline', { class: 'tail' }, g);
    const core = el('circle', { r: u * 0.19 }, g);
    let t0 = 0;
    const put = d => {
      const [x, y] = where(d);
      [halo, core].forEach(c => { c.setAttribute('cx', x); c.setAttribute('cy', y); });
      tail.setAttribute('points', [0, 0.4, 0.8, 1.2].map(b => where(Math.max(0, d - b * u)).join()).join(' '));
      // it goes in instead of stopping in front
      if (!calm) g.style.opacity = Math.max(0, Math.min(1, (len - d) / (u * 0.7)));
    };
    const step = t => {
      t0 = t0 || t;
      const d = calm ? len : (t - t0) / 1000 * v * u;
      put(d);
      if (d < len && svg.isConnected && g.isConnected) { requestAnimationFrame(step); return; }
      setTimeout(() => g.remove(), calm ? 500 : 0);
      done();
    };
    // before the first frame, or it shows up in the corner
    put(0);
    requestAnimationFrame(step);
  });
  s.face = (to, cls, pts) => face(to || svg, cls, pts);
  // something flat on the side that looks at the visitor, `k` units wide and high
  s.sign = (to, x, y, z, k, make) => {
    const [ox, oy] = p(x, y, z + k);
    const f = k * u / 24;
    const g = el('g', { transform: `matrix(${0.866 * f} ${0.5 * f} 0 ${f} ${ox} ${oy})`, class: 'sign' }, to || svg);
    if (make.endsWith('.svg')) el('image', { href: make, width: 24, height: 24 }, g);
    else el('path', { d: make }, g);
    return g;
  };
  // words painted on that side, `k` units high
  s.paint = (to, x, y, z, k, str) => {
    const [ox, oy] = p(x, y, z);
    const g = el('g', { transform: `matrix(0.866 0.5 0 1 ${ox} ${oy})`, class: 'paint' }, to || svg);
    el('text', { style: `font-size:${k * u}px` }, g).textContent = str;
    return g;
  };
  // the same on the side that looks down to the left
  s.flat = (to, x, y, z, k, d) => {
    const [ox, oy] = p(x, y, z + k);
    const f = k * u / 24;
    const g = el('g', { transform: `matrix(${0.866 * f} ${-0.5 * f} 0 ${f} ${ox} ${oy})`, class: 'sign' }, to || svg);
    el('path', { d }, g);
    return g;
  };
  // a name on a small plate
  s.tag = (at, str, anchor = 'middle', dy = 0, to) => {
    const [x, y] = p(...at);
    const k = svg.clientWidth && svg.clientWidth < 430 ? 1.6 : 1;
    const w = (str.length * 7.7 + 20) * k;
    const left = x - (anchor === 'middle' ? w / 2 : anchor === 'end' ? w : 0);
    see([left, y + dy - 14 * k]);
    see([left + w, y + dy + 12 * k]);
    const g = el('g', { class: 'plate' }, to || svg);
    el('rect', { x: left, y: y + dy - 14 * k, width: w, height: 25 * k, rx: 12.5 * k }, g);
    const t = el('text', { x: left + w / 2, y: y + dy + 3.5 * k, 'text-anchor': 'middle', style: `font-size:${13.5 * k}px` }, g);
    t.textContent = str;
    g.words = t;
    return g;
  };
  s.laptop = (x, y, to) => {
    const g = el('g', { class: 'laptop' }, to || svg);
    s.block(x + 1.5, y, 0.16, 0.14, 2.6, 1.7, '', g);
    face(g, 'screen', [[x + 1.5, y + 0.16, 1.7], [x + 1.5, y + 2.44, 1.7], [x + 1.5, y + 2.44, 0.34], [x + 1.5, y + 0.16, 0.34]]);
    s.block(x, y, 0, 1.6, 2.6, 0.16, '', g);
    face(g, 'keys', [[x + 0.75, y + 0.3, 0.17], [x + 1.35, y + 0.3, 0.17], [x + 1.35, y + 2.3, 0.17], [x + 0.75, y + 2.3, 0.17]]);
    return g;
  };
  // a computer with shelves and small lights
  s.rack = (x, y, w, d, h, to) => {
    const g = el('g', { class: 'rack' }, to || svg);
    s.block(x, y, 0, w, d, h, '', g);
    const n = Math.max(2, Math.round(h / 0.55));
    for (let i = 0; i < n; i++) {
      const z = 0.18 + i * (h - 0.2) / n;
      const t = z + (h - 0.2) / n - 0.16;
      face(g, 'shelf', [[x, y + 0.16, t], [x, y + d - 0.16, t], [x, y + d - 0.16, z], [x, y + 0.16, z]]);
      const m = (z + t) / 2;
      [0, 1].forEach(k => face(g, `led l${(i + k) % 3}`, [[x, y + 0.34 + k * 0.3, m + 0.07], [x, y + 0.5 + k * 0.3, m + 0.07], [x, y + 0.5 + k * 0.3, m - 0.07], [x, y + 0.34 + k * 0.3, m - 0.07]]));
    }
    return g;
  };
  // a parcel that slides along. `layer(x)` says between which things it is drawn,
  // `at` lists places where something happens to it.
  s.parcel = (pts, { v = 7, tone = 'lit', size = 1, shape: [w, d, h] = [0.76, 0.76, 0.76], layer, at = [] } = {}) => new Promise(done => {
    const g = el('g', { class: 'parcel' });
    el('ellipse', { rx: u * 0.95, ry: u * 0.55, class: 'halo' }, g);
    const box1 = el('g', {}, g);
    const keep = box.slice();
    const cube = s.block(-w / 2, -d / 2, 0, w, d, h, tone, box1);
    keep.forEach((b, i) => { box[i] = b; });
    g.size = size;
    g.tone = t => cube.setAttribute('class', `b ${t}`);
    const seg = pts.slice(1).map((q, i) => Math.hypot(...q.map((c, j) => c - pts[i][j])));
    const len = seg.reduce((a, b) => a + b, 0);
    const todo = [...at];
    let k = size;
    let t0 = 0;
    let was = null;
    const step = t => {
      t0 = t0 || t;
      let d = calm ? len : Math.min(len, (t - t0) / 1000 * v);
      const over = d >= len;
      let i = 0;
      while (i < seg.length - 1 && d > seg[i]) { d -= seg[i]; i++; }
      const q = pts[i].map((c, j) => c + (pts[i + 1][j] - c) * Math.min(1, d / (seg[i] || 1)));
      while (todo.length && (over || (pts[pts.length - 1][0] > pts[0][0] ? q[0] >= todo[0][0] : q[0] <= todo[0][0]))) todo.shift()[1](g);
      k += (g.size - k) * 0.16;
      if (layer) {
        const [to, before = null] = layer(q[0]);
        const key = [to, before];
        if (!was || was[0] !== to || was[1] !== before) { to.insertBefore(g, before); was = key; }
      }
      const [x, y] = p(...q);
      g.setAttribute('transform', `translate(${x.toFixed(1)} ${y.toFixed(1)})`);
      box1.setAttribute('transform', `scale(${k.toFixed(3)})`);
      if (!over && g.isConnected && svg.isConnected) { requestAnimationFrame(step); return; }
      setTimeout(() => g.remove(), calm ? 500 : 0);
      done(g);
    };
    if (layer) { const [to, before = null] = layer(pts[0][0]); to.insertBefore(g, before); }
    // before the first frame, or it shows up in the corner
    g.setAttribute('transform', `translate(${p(...pts[0]).map(c => c.toFixed(1)).join(' ')})`);
    box1.setAttribute('transform', `scale(${size})`);
    requestAnimationFrame(step);
  });
  // splinters where something hits
  s.burst = (at, tone = '') => {
    if (calm) return;
    const [x, y] = p(...at);
    for (let i = 0; i < 12; i++) {
      const c = el('rect', { x: x - 2.5, y: y - 2.5, width: 5, height: 5, class: `chip ${tone}` });
      const a = Math.PI * (0.55 + 0.95 * Math.random());
      const r = u * (1.2 + 2.6 * Math.random());
      c.animate([{ transform: 'none', opacity: 1 }, { transform: `translate(${Math.cos(a) * r}px, ${-Math.abs(Math.sin(a)) * r * 0.8}px)`, opacity: 1, offset: 0.5 }, { transform: `translate(${Math.cos(a) * r * 1.4}px, ${u}px)`, opacity: 0 }], { duration: 750, easing: 'cubic-bezier(0.2, 0.7, 0.4, 1)' }).onfinish = () => c.remove();
    }
  };
  s.flash = (g, tone = 'on', ms = 380) => { g.classList.add(tone); clearTimeout(g.off); g.off = setTimeout(() => g.classList.remove(tone), ms); };
  return s;
};

// signs, drawn on a field of 24 by 24
window.Iso.ICONS = {
  lock: 'M7 10V8a5 5 0 0 1 10 0v2h1v10H6V10zm2.4 0h5.2V8a2.6 2.6 0 0 0-5.2 0z',
  www: 'M4 9h9V5l8 7-8 7v-4H4z',
  ban: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zm-6 8h12v3H6z',
  waf: 'M12 3l8 3v6c0 5-3.500 8-8 9-4.500-1-8-4-8-9V6z',
  limit: 'M12 4a9 9 0 1 0 0 18 9 9 0 0 0 0-18zm-1.300 4h2.600v4.500l3.200 2-1.400 2.200-4.400-2.800zM9 1h6v2H9z',
  compress: 'M10.700 2h2.600v5h3L12 11.300 7.700 7h3zm0 20h2.600v-5h3L12 12.700 7.700 17h3zM4 10.800h3v2.400H4zm13 0h3v2.400h-3z',
  headers: 'M3 4h18v16H3zm2.500 5v8.500h13V9zm3.300 3.200l2.200 2 4-4 1.600 1.700-5.600 5.300-3.800-3.300z',
  log: 'M5 3h14v18H5zm3 4v2h8V7zm0 4v2h8v-2zm0 4v2h5v-2z',
};

// little pictures for the cards
window.Iso.glyph = (svg, name) => {
  const s = window.Iso(svg, 11);
  const app = (x, y) => { s.block(x, y, 0, 2.6, 2.6, 1.8, 'lit'); };
  const sheets = (x, y) => [0, 0.75, 1.5].forEach((z, i) => s.block(x, y, z, 2.6, 2.6, 0.4, i === 2 ? 'lit' : 'warm'));
  const draw = {
    app: () => app(0, 0),
    files: () => sheets(0, 0),
    both: () => { app(1.9, 1.9); sheets(-1.9, -1.9); },
    ai: () => { s.block(0, 0, 0, 3, 3, 1, 'lit'); s.block(0.75, 0.75, 1, 1.5, 1.5, 1.1, 'lit'); },
    share: () => [2.7, 0, -2.7].forEach(k => s.block(k * 0.75, k * 0.75, 0, 1.6, 1.6, 1.5, 'lit')),
    off: () => { s.block(0, 0, 0, 3, 3, 0.5); s.block(0.4, 0.4, 0.5, 1, 2.2, 0.7, 'warm'); },
    big: () => { s.block(0, 0, 0, 3, 3, 2.6, 'warm'); s.block(-1.6, 1.4, 0, 0.9, 0.9, 0.7, 'lit'); },
    disk: () => [0, 0.8, 1.6].forEach((z, i) => s.block(0, 0, z, 3, 3, 0.5, i ? '' : 'lit')),
    forget: () => { s.block(0, 0, 0, 3, 3, 0.3); s.gate(1.3, 0.4, 2.2, 1.6, 'warm'); },
    lines: () => [0, 1.1, 2.2].forEach((y, i) => s.block([0, 0.9, 0.2][i], y, 0, [3, 2.1, 2.8][i], 0.6, 0.5, i === 1 ? 'lit' : 'warm')),
    lanes: () => { s.block(0, 0, 0, 3.6, 1.1, 0.3, 'lit'); s.block(0, 1.9, 0, 3.6, 1.1, 0.3); s.gate(1, 1.9, 1.1, 1.1); s.gate(2.3, 1.9, 1.1, 1.1); },
  };
  draw[name]();
  s.fit(3);
};
