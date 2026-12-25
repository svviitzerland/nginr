// The nginr machine, drawn in 3D on a plain canvas. No library.
//
// World units: x runs from the clients to the apps, y across the workers, z is up.
// Every box is drawn from its three visible faces, back to front. What a request does is
// written down as async steps that walk along a path, so the drawing and the story are one.
(() => {
  const LANES = [-5.7, -2.3, 1.1, 4.5];
  const COLS = [-2.7, -1.6, -0.5, 0.6];
  const OFF = [-0.85, 0, 0.85];
  const CLIENT_X = -17.5;
  const LOOP_X = -5.8;
  const DECK = 3.7;

  const BG = [20, 17, 15];
  const IRON = { t: [52, 45, 40], a: [36, 31, 27], b: [27, 23, 20] };
  const BASE = { t: [31, 27, 24], a: [24, 20, 18], b: [18, 15, 13] };
  const EMBER = { t: [255, 122, 61], a: [178, 72, 28], b: [130, 50, 18] };
  const FROST = { t: [150, 200, 222], a: [84, 124, 142], b: [58, 90, 104] };
  const REQ = [255, 132, 66];
  const ANS = [255, 228, 208];
  const BAD = [255, 78, 78];
  // orange is the web, pale blue is AI, cream is a new version of the settings
  const CREAM = { t: [255, 236, 218], a: [190, 164, 142], b: [140, 116, 98] };
  const ICE = { t: [58, 80, 92], a: [38, 55, 65], b: [28, 41, 49] };
  const ASK = [120, 200, 240];
  const TOLD = [214, 240, 252];

  const calm = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const mix = (a, b, k) => [a[0] + (b[0] - a[0]) * k, a[1] + (b[1] - a[1]) * k, a[2] + (b[2] - a[2]) * k];
  const css = (c, a = 1) => `rgba(${c[0] | 0},${c[1] | 0},${c[2] | 0},${a})`;
  const pick = a => a[Math.random() * a.length | 0];

  // a polyline with its corners rounded, and the length at each of its points
  function trace(pts, r = 0.7) {
    const out = [pts[0]];
    const sub = (a, b) => a.map((v, i) => v - b[i]);
    const len = v => Math.hypot(...v);
    for (let i = 1; i < pts.length - 1; i++) {
      const p = pts[i];
      const u = sub(pts[i - 1], p);
      const w = sub(pts[i + 1], p);
      const lu = len(u);
      const lw = len(w);
      if (!lu || !lw) continue;
      const k = Math.min(r, lu / 2, lw / 2);
      const a = p.map((v, j) => v + u[j] / lu * k);
      const b = p.map((v, j) => v + w[j] / lw * k);
      for (let t = 0; t <= 1.001; t += 0.2) {
        out.push(p.map((v, j) => (1 - t) * (1 - t) * a[j] + 2 * t * (1 - t) * v + t * t * b[j]));
      }
    }
    out.push(pts[pts.length - 1]);
    const at = [0];
    for (let i = 1; i < out.length; i++) at.push(at[i - 1] + len(sub(out[i], out[i - 1])));
    return { p: out, at, len: at[at.length - 1] };
  }
  function along(w, s) {
    if (s <= 0) return w.p[0];
    if (s >= w.len) return w.p[w.p.length - 1];
    let i = 1;
    while (w.at[i] < s) i++;
    const k = (s - w.at[i - 1]) / (w.at[i] - w.at[i - 1] || 1);
    return w.p[i - 1].map((v, j) => v + (w.p[i][j] - v) * k);
  }

  const LOGO = [
    new Path2D('M150 110H320A120 120 0 0 1 320 350H256V490H150Z'),
    new Path2D('M276 350H312L402 490H366Z'),
    new Path2D('M336 350H372L462 490H426Z'),
    new Path2D('M396 350H432L522 490H486Z'),
  ];
  const LOGO_CUT = new Path2D('M352 172L292 230L352 288');

  // with `ai` there are apps that ask AI models among the clients, and models next to the apps
  window.Machine = function Machine(stage, view, { ai = false } = {}) {
    const CLIENTS = ai ? [-7.6, -5, -2.4, 2.8, 5.4] : [-6.6, -3.6, -0.6, 2.4, 5.4];
    const APPS = ai ? [-7.6, -4.4, -1.2] : [-4.4, -0.6, 3.2];
    const MODELS = ai ? [3, 6.2, 9.4] : [];
    const BUS = ai ? [9.8, 10.4, 11] : [10.2, 11, 11.8];
    const LINES = [11.7, 12.3, 12.9];
    const VISITORS = ai ? 3 : CLIENTS.length;
    const anyone = () => Math.random() * VISITORS | 0;
    const canvas = stage.querySelector('canvas');
    const g = canvas.getContext('2d');
    const layer = document.createElement('div');
    layer.className = 'tags';
    canvas.after(layer);
    const caption = stage.querySelector('.say');

    const m = { view, mode: '', focus: -1, ambient: true, up: [true, true, true], awake: [true, true, true] };
    const packets = [];
    const rings = [];
    const beams = [];
    const skip = [0, 0, 0];
    const rested = [0, 0, 0];
    let epoch = 0;
    let turn = 0;

    /* ---------- the parts ---------- */
    const solids = [];
    const flats = [];
    const box = (list, x0, x1, y0, y1, z0, z1, o = {}) => {
      const b = { x0, x1, y0, y1, z0, z1, heat: 0, mat: IRON, lane: -1, show: null, ...o };
      list.push(b);
      return b;
    };
    const board = box([], -11.7, 9, -7.6, 9.5, -0.9, 0, { mat: BASE });
    const workers = LANES.map((c, w) => {
      const lane = { lane: w };
      const tile = box(flats, -8.9, 8.2, c - 1.42, c + 1.42, 0, 0.25, { ...lane });
      const loop = box(solids, -7, -4.6, c - 0.95, c + 0.95, 0.25, 1.6, { ...lane, logo: true });
      const cells = COLS.map(x => [-0.55, 0.55].map(d =>
        box(flats, x - 0.42, x + 0.42, c + d - 0.38, c + d + 0.38, 0.25, 0.42, { ...lane, rest: 0.34, heat: 0.34, up: 1, show: () => m.mode !== 'memory' || w !== m.focus })));
      const flag = box(flats, 2, 2.9, c - 0.45, c + 0.45, 0.25, 0.5, { ...lane, show: () => m.mode !== 'memory' || w !== m.focus });
      flag.version = 1;
      const pool = OFF.map(d => box(solids, 5.1, 7.3, c + d - 0.27, c + d + 0.27, 0.25, 0.75, { ...lane, rest: 0.12, heat: 0.12, show: () => m.mode !== 'memory' || w !== m.focus }));
      const gate = [
        box(solids, -10.9, -10.5, c - 1.35, c - 1.05, 0, 2.5, lane),
        box(solids, -10.9, -10.5, c + 1.05, c + 1.35, 0, 2.5, lane),
        box(solids, -10.9, -10.5, c - 1.35, c + 1.35, 2.5, 2.8, lane),
      ];
      const steps = [-2.6, -0.9, 0.8, 2.5, 4.2].map(x =>
        box(solids, x - 0.14, x + 0.14, c - 1, c + 1, DECK - 0.95, DECK + 0.95, { ...lane, glass: true, show: () => m.mode === 'lanes' && w === m.focus }));
      const pins = [];
      for (let i = 0; i < 9; i++) for (let j = 0; j < 5; j++) {
        const x = -3.6 + i * 0.72;
        const y = c - 1 + j * 0.5;
        pins.push(box(flats, x - 0.13, x + 0.13, y - 0.13, y + 0.13, 0.25, 0.4, { ...lane, rest: 0.2, heat: 0.2, show: () => m.mode === 'memory' && w === m.focus }));
      }
      const loans = OFF.map(d => box(solids, 4.6, 6.4, c + d - 0.32, c + d + 0.32, 0.25, 0.8, { ...lane, rest: 0.75, heat: 0.75, show: () => m.mode === 'memory' && w === m.focus }));
      const line = ai && box(solids, 5.1, 7.3, c + 1.18, c + 1.38, 0.25, 0.6, { ...lane, mat: ICE, ice: true, rest: 0.25, heat: 0.25, show: () => m.mode !== 'memory' || w !== m.focus });
      return { c, tile, loop, cells, flag, pool, gate, steps, pins, loans, line };
    });
    const clients = CLIENTS.map((y, i) => box(solids, CLIENT_X - 0.8, CLIENT_X + 0.8, y - 0.8, y + 0.8, -0.35, 0, i < VISITORS ? {} : { mat: ICE, ice: true, rest: 0.25, heat: 0.25 }));
    const wide = ai ? 1.1 : 1.3;
    const apps = APPS.map((y, k) => box(solids, 14, 14 + 2 * wide, y - wide, y + wide, -0.6, 0.7, { app: k }));
    const models = MODELS.map(y => [
      box(solids, 14, 16.2, y - 1.1, y + 1.1, -0.6, 0.3, { mat: ICE, ice: true }),
      box(solids, 14.5, 15.7, y - 0.6, y + 0.6, 0.3, 0.95, { mat: ICE, ice: true, rest: 0.6, heat: 0.6 }),
    ]);
    const disk = [0, 1, 2].map(i => box(solids, -2.2, 0.2, -11.4, -9.6, -0.6 + i * 0.5, -0.2 + i * 0.5, { show: () => m.mode === '' }));
    const main = box(solids, -8.4, -5.6, 7.2, 8.8, 0, 0.9);
    const conf = [
      box(solids, -3.6, -1.7, 7.2, 8.8, 0, 0.6, { heat: 1, rest: 1 }),
      box(solids, -0.9, 1, 7.2, 8.8, 0, 0.6, { cold: 1, show: () => m.mode === 'reload' }),
    ];
    const logs = box(solids, 4.4, 7.2, 7.2, 8.8, 0, 0.55);
    m.parts = { workers, apps, models, conf, main, logs, clients, disk };

    /* ---------- the wires ---------- */
    // requests and the drawn lines share these ways, so a light never leaves its line
    const ON = 0.27;
    const clientWay = (i, w) => [
      [CLIENT_X + 0.8, CLIENTS[i], 0], [-15, CLIENTS[i], 0], [-15, -0.6, 0], [-13, -0.6, 0],
      [-13, LANES[w], 0], [-9, LANES[w], 0], [-8.8, LANES[w], ON], [LOOP_X, LANES[w], ON],
    ];
    const appWay = (w, k) => [
      [LOOP_X, LANES[w], ON], [4.3, LANES[w], ON], [4.3, LANES[w] + OFF[k], ON], [8.1, LANES[w] + OFF[k], ON],
      [9, LANES[w] + OFF[k], 0], [BUS[k], LANES[w] + OFF[k], 0], [BUS[k], APPS[k], 0], [15.3, APPS[k], 0],
    ];
    const modelWay = (w, k) => [
      [LOOP_X, LANES[w], ON], [4.3, LANES[w], ON], [4.3, LANES[w] + 1.28, ON], [8.1, LANES[w] + 1.28, ON],
      [9, LANES[w] + 1.28, 0], [LINES[k], LANES[w] + 1.28, 0], [LINES[k], MODELS[k], 0], [15.1, MODELS[k], 0],
    ];
    const cellWay = (w, col) => [[LOOP_X, LANES[w], ON], [COLS[col], LANES[w], ON]];
    const wires = [];
    LANES.forEach((_, w) => {
      CLIENTS.forEach((_, i) => wires.push(i < VISITORS ? { w: trace(clientWay(i, w)), lane: w, app: -1 } : { w: trace(clientWay(i, w).slice(0, 4)), lane: w, app: -1, ice: true }));
      MODELS.forEach((_, k) => wires.push({ w: trace(modelWay(w, k)), lane: w, app: k, ice: true }));
      OFF.forEach((_, k) => wires.push({ w: trace(appWay(w, k)), lane: w, app: k }));
    });

    /* ---------- the camera ---------- */
    const cam = { yaw: view.yaw, pitch: view.pitch, x: view.at[0], y: view.at[1], z: view.at[2], span: view.span };
    const turnBy = { yaw: 0, pitch: 0 };
    let W = 0;
    let H = 0;
    let S = 1;
    let sy = 0;
    let cy = 0;
    let sp = 0;
    let cp = 0;
    let ox = 0;
    let oy = 0;
    const raw = (x, y, z) => [(x * cy - y * sy) * S, ((x * sy + y * cy) * sp - z * cp) * S];
    const at = p => {
      const r = raw(p[0], p[1], p[2]);
      return [r[0] + ox, r[1] + oy];
    };
    const deep = (x, y) => x * sy + y * cy;
    function aim() {
      const yaw = cam.yaw + turnBy.yaw;
      const pitch = Math.max(0.3, Math.min(1.25, cam.pitch + turnBy.pitch));
      sy = Math.sin(yaw); cy = Math.cos(yaw); sp = Math.sin(pitch); cp = Math.cos(pitch);
      S = Math.min(W / cam.span, H / (cam.span * (m.view.tall || 0.62)));
      const c = raw(cam.x, cam.y, cam.z);
      const [fx, fy] = m.view.put || [0.5, 0.5];
      ox = W * fx - c[0];
      oy = H * fy - c[1];
    }

    /* ---------- drawing ---------- */
    const fade = b => (m.focus >= 0 && b.lane >= 0 && b.lane !== m.focus ? 0.72 : 0);
    const poly = pts => {
      g.beginPath();
      pts.forEach((p, i) => (i ? g.lineTo(p[0], p[1]) : g.moveTo(p[0], p[1])));
      g.closePath();
    };
    function draw(b) {
      if (b.show && !b.show()) return;
      const f = fade(b);
      const glow = b.cold ? CREAM : b.ice ? FROST : EMBER;
      const heat = b.cold ? Math.max(b.heat, 0.55 * b.cold) : b.heat;
      const col = k => mix(mix(b.mat[k], glow[k], Math.min(1, heat)), BG, f);
      const edge = `rgba(255,226,204,${(b.off ? 0.12 : 0.2) * (1 - f)})`;
      const X = sy > 0 ? b.x1 : b.x0;
      const Y = cy > 0 ? b.y1 : b.y0;
      g.lineWidth = 1;
      g.lineJoin = 'round';
      const side = (pts, c) => {
        poly(pts.map(at));
        g.fillStyle = b.glass ? css(c, 0.42) : css(c);
        g.fill();
        g.strokeStyle = edge;
        g.stroke();
      };
      side([[X, b.y0, b.z0], [X, b.y1, b.z0], [X, b.y1, b.z1], [X, b.y0, b.z1]], col('a'));
      side([[b.x0, Y, b.z0], [b.x1, Y, b.z0], [b.x1, Y, b.z1], [b.x0, Y, b.z1]], col('b'));
      side([[b.x0, b.y0, b.z1], [b.x1, b.y0, b.z1], [b.x1, b.y1, b.z1], [b.x0, b.y1, b.z1]], col('t'));
      if (b.logo) logo(b, col('t'), f);
      if (heat > 0.5 && !b.glass) spot([(b.x0 + b.x1) / 2, (b.y0 + b.y1) / 2, b.z1], (heat - 0.4) * 1.5, b.cold ? CREAM.t : b.ice ? ASK : REQ, (1 - f) * 0.4);
    }
    function logo(b, ground, f) {
      const o = at([b.x0, b.y0, b.z1]);
      const size = 1.45;
      const u = raw(size, 0, 0);
      const v = raw(0, size, 0);
      const mid = [(b.x1 - b.x0 - size * 0.9) / 2 / size, (b.y1 - b.y0 - size) / 2 / size];
      g.save();
      // letters read from the lower left, whatever way the machine is turned
      g.transform(u[0], u[1], v[0], v[1], o[0], o[1]);
      g.translate(mid[0], mid[1]);
      g.scale(1 / 448, 1 / 448);
      g.translate(-130, -76);
      g.fillStyle = css(mix(mix(EMBER.t, [255, 240, 228], b.heat), BG, f));
      LOGO.forEach(p => g.fill(p));
      g.strokeStyle = css(ground);
      g.lineWidth = 44;
      g.stroke(LOGO_CUT);
      g.restore();
    }
    const spots = new Map();
    function spot(p, r, c, a) {
      // one soft disc per colour, made once
      const key = c.join();
      if (!spots.has(key)) {
        const s = document.createElement('canvas');
        s.width = s.height = 64;
        const q = s.getContext('2d');
        const d = q.createRadialGradient(32, 32, 0, 32, 32, 32);
        d.addColorStop(0, css(c, 0.9));
        d.addColorStop(0.35, css(c, 0.32));
        d.addColorStop(1, css(c, 0));
        q.fillStyle = d;
        q.fillRect(0, 0, 64, 64);
        spots.set(key, s);
      }
      const [x, y] = at(p);
      const d = r * S * 2;
      g.globalCompositeOperation = 'lighter';
      g.globalAlpha = Math.max(0, Math.min(1, a));
      g.drawImage(spots.get(key), x - d / 2, y - d / 2, d, d);
      g.globalAlpha = 1;
      g.globalCompositeOperation = 'source-over';
    }
    function line(w, s0, s1, style, width) {
      g.beginPath();
      let q = at(along(w, s0));
      g.moveTo(q[0], q[1]);
      for (let i = 0; i < w.p.length; i++) {
        if (w.at[i] > s0 && w.at[i] < s1) { q = at(w.p[i]); g.lineTo(q[0], q[1]); }
      }
      q = at(along(w, s1));
      g.lineTo(q[0], q[1]);
      g.strokeStyle = style;
      g.lineWidth = width;
      g.stroke();
    }
    const cover = solids.concat(workers.map(q => q.flag));
    const hidden = p => cover.some(b => !b.glass && (!b.show || b.show()) && p[0] > b.x0 && p[0] < b.x1 && p[1] > b.y0 && p[1] < b.y1 && p[2] >= b.z0 && p[2] < b.z1 - 0.02);
    function drawPacket(k) {
      if (k.still) { line(k.w, 0, k.w.len, css(k.c, 0.9), 2.5); return; }
      const n = 7;
      for (let i = 0; i < n; i++) {
        const a = k.s - k.tail * (1 - i / n);
        const b = k.s - k.tail * (1 - (i + 1) / n);
        if (b <= 0) continue;
        if (hidden(along(k.w, (a + b) / 2))) continue;
        line(k.w, Math.max(0, a), b, css(k.c, 0.75 * (i + 1) / n * k.a), Math.max(1.4, S * 0.1));
      }
      const p = along(k.w, k.s);
      if (hidden(p)) return;
      spot(p, k.big ? 1 : 0.6, k.c, k.a);
      const q = at(p);
      g.beginPath();
      g.arc(q[0], q[1], Math.max(1.6, S * (k.big ? 0.15 : 0.1)), 0, 7);
      g.fillStyle = css(mix(k.c, [255, 255, 255], 0.65), k.a);
      g.fill();
    }
    function drawRing(r) {
      const n = 60;
      const arc = (from, to, style, width) => {
        g.beginPath();
        for (let i = 0; i <= n; i++) {
          const t = (from + (to - from) * i / n) * Math.PI * 2 - Math.PI / 2;
          const q = at([r.p[0] + Math.cos(t) * r.r, r.p[1] + Math.sin(t) * r.r, r.p[2]]);
          if (i) g.lineTo(q[0], q[1]); else g.moveTo(q[0], q[1]);
        }
        g.strokeStyle = style;
        g.lineWidth = width;
        g.stroke();
      };
      g.lineCap = 'round';
      arc(0, 1, 'rgba(255,226,204,.16)', 3);
      if (r.left > 0) arc(0, r.left, css(mix(BAD, REQ, r.left)), 5);
      g.lineCap = 'butt';
    }

    function frame(dt) {
      g.setTransform(dpr, 0, 0, dpr, 0, 0);
      g.clearRect(0, 0, W, H);
      const v = m.view;
      const k = calm ? 1 : 1 - Math.exp(-dt * 4.5);
      cam.yaw += (v.yaw - cam.yaw) * k;
      cam.pitch += (v.pitch - cam.pitch) * k;
      cam.span += (v.span - cam.span) * k;
      cam.x += (v.at[0] - cam.x) * k;
      cam.y += (v.at[1] - cam.y) * k;
      cam.z += (v.at[2] - cam.z) * k;
      aim();

      const c = at([-1, 1, 0]);
      const halo = g.createRadialGradient(c[0], c[1], 0, c[0], c[1], 17 * S);
      halo.addColorStop(0, 'rgba(255,122,61,.13)');
      halo.addColorStop(1, 'rgba(255,122,61,0)');
      g.fillStyle = halo;
      g.fillRect(0, 0, W, H);

      const cool = Math.exp(-dt * 2.6);
      const now = performance.now();
      [solids, flats].forEach(l => l.forEach(b => {
        const rest = b.rest || 0;
        if (!b.hold) b.heat = rest + (b.heat - rest) * cool;
      }));
      apps.forEach((b, i) => { b.off = !m.up[i]; b.mat = b.off ? BASE : IRON; if (skip[i] && now > skip[i]) skip[i] = 0; });
      models.forEach((parts, i) => { if (rested[i] && now > rested[i]) rested[i] = 0; parts.forEach((b, j) => { b.off = !m.awake[i]; b.mat = b.off ? BASE : ICE; b.rest = j && !b.off ? 0.6 : 0; }); });

      draw(board);
      // a lit seam around the board
      const seam = [[-11.7, 9.5], [9, 9.5], [9, -7.6], [-11.7, -7.6], [-11.7, 9.5]];
      for (let i = 0; i < 4; i++) {
        const [a, b] = [seam[i], seam[i + 1]];
        const nx = (b[1] - a[1]) > 0 ? -1 : (b[1] - a[1]) < 0 ? 1 : 0;
        const ny = (b[0] - a[0]) > 0 ? 1 : (b[0] - a[0]) < 0 ? -1 : 0;
        if (deep(nx, ny) <= 0.01) continue;
        const p = at([a[0], a[1], -0.45]);
        const q = at([b[0], b[1], -0.45]);
        g.beginPath(); g.moveTo(p[0], p[1]); g.lineTo(q[0], q[1]);
        g.strokeStyle = 'rgba(255,122,61,.5)'; g.lineWidth = 1.5; g.stroke();
      }
      const order = (a, b) => deep(a.x0 + a.x1, a.y0 + a.y1) - deep(b.x0 + b.x1, b.y0 + b.y1);
      flats.filter(b => b.z1 === 0.25).sort(order).forEach(draw);
      // one stroke for all lines of a kind, so that shared stretches are not brighter
      const kinds = {};
      wires.forEach(w => {
        const f = m.focus >= 0 && w.lane !== m.focus;
        const up = w.app < 0 || (w.ice ? m.awake : m.up)[w.app];
        const key = `${w.ice ? '130,200,235' : '255,140,84'},${f ? 0.07 : up ? 0.3 : 0.1}`;
        (kinds[key] = kinds[key] || []).push(w.w);
      });
      Object.entries(kinds).forEach(([c, list]) => {
        g.beginPath();
        list.forEach(w => w.p.forEach((p, i) => { const q = at(p); if (i) g.lineTo(q[0], q[1]); else g.moveTo(q[0], q[1]); }));
        g.strokeStyle = `rgba(${c})`;
        g.lineWidth = 1.4;
        g.stroke();
      });
      flats.filter(b => b.z1 !== 0.25).sort(order).forEach(draw);

      for (let i = packets.length - 1; i >= 0; i--) {
        const p = packets[i];
        if (p.still) { p.life -= dt; if (p.life <= 0) { packets.splice(i, 1); p.done(); } continue; }
        p.s += p.v * dt;
        if (p.s >= p.w.len) { packets.splice(i, 1); p.done(); }
      }
      const things = solids.map(b => ({ d: deep(b.x0 + b.x1, b.y0 + b.y1) / 2, z: b.z0, b }));
      packets.forEach(p => { const q = along(p.w, p.still ? 0 : p.s); things.push({ d: deep(q[0], q[1]), z: q[2], p }); });
      things.sort((a, b) => (a.d - b.d) || (a.z - b.z));
      things.forEach(t => (t.b ? draw(t.b) : drawPacket(t.p)));

      beams.forEach(b => {
        b.t = Math.min(1, b.t + dt * 2.6);
        line(b.w, 0, b.w.len * b.t, css(b.c, 0.85 * b.a), 2);
      });
      for (let i = beams.length - 1; i >= 0; i--) if (beams[i].out) { beams[i].a -= dt * 1.4; if (beams[i].a <= 0) beams.splice(i, 1); }
      rings.forEach(drawRing);
      const one = packets.find(q => q.big);
      if (one && m.onbig) m.onbig(along(one.w, one.s));
      place();
    }

    /* ---------- labels ---------- */
    const tags = [];
    m.tag = (id, p, html, o = {}) => {
      const e = document.createElement(o.say ? 'button' : 'span');
      if (o.say) { e.type = 'button'; e.addEventListener('click', () => { m.say(o.say); tags.forEach(t => t.e.classList.toggle('on', t.e === e)); }); }
      e.className = 'tag3 ' + (o.side || '');
      e.innerHTML = html;
      layer.append(e);
      const t = { id, p, e, in: o.in, side: o.side, w: 0 };
      tags.push(t);
      return t;
    };
    function place() {
      tags.forEach(t => {
        const on = !t.in || t.in.includes(m.mode);
        t.e.hidden = !on;
        if (!on) return;
        const q = at(t.p);
        if (t.text !== t.e.textContent) { t.text = t.e.textContent; t.w = t.e.offsetWidth; }
        // a name near the edge moves in, one whose part is out of the picture goes
        const from = t.side === 'right' ? 0 : t.side === 'left' ? 1 : 0.5;
        const x = Math.max(4, Math.min(W - t.w - 4, q[0] - t.w * from));
        t.e.style.visibility = q[0] < -20 || q[0] > W + 20 || q[1] < -10 || q[1] > H + 10 ? 'hidden' : '';
        t.e.style.transform = `translate(${x.toFixed(1)}px,${q[1].toFixed(1)}px) translateY(var(--dy,-50%))`;
      });
    }

    /* ---------- the story ---------- */
    m.say = text => { if (caption && text) caption.textContent = text; };
    const never = new Promise(() => {});
    // resolves when the packet arrives, and never if the scene has changed meanwhile
    const go = (pts, o = {}) => {
      const mine = epoch;
      const w = trace(pts);
      return new Promise(done => {
        packets.push({ w, s: 0, v: o.v || 17, c: o.c || REQ, tail: o.tail || 3, big: o.big, a: 1, still: calm, life: 0.7, done });
      }).then(() => (mine === epoch ? undefined : never));
    };
    const wait = ms => {
      const mine = epoch;
      return new Promise(r => setTimeout(r, calm ? Math.min(ms, 500) : ms)).then(() => (mine === epoch ? undefined : never));
    };
    const back = pts => pts.slice().reverse();
    m.go = go;
    m.wait = wait;
    const lit = (b, h = 1) => { b.heat = Math.max(b.heat, h); };

    m.file = async (o = {}) => {
      const w = o.w ?? (Math.random() * 4 | 0);
      const c = o.c ?? anyone();
      const col = o.col ?? (Math.random() * 4 | 0);
      const say = o.say ? m.say : () => {};
      const v = o.say ? 13 : 19;
      const q = workers[w];
      lit(clients[c]);
      say('A visitor asks for a file. The front door leads them to one worker.');
      await go(clientWay(c, w), { v, big: o.say });
      lit(q.loop);
      say(`Worker ${w + 1} reads the wish and finds the right site. No other worker is needed.`);
      if (o.say) await wait(900);
      await go(cellWay(w, col), { v, big: o.say });
      q.cells[col].forEach(b => lit(b, 1.1));
      say('The file lies ready on the worker\'s own shelf, already packed. No need to look on the disk.');
      if (o.say) await wait(1300);
      await go(back(cellWay(w, col)), { v, c: ANS, big: o.say });
      lit(q.loop);
      say('It goes out in one piece.');
      await go(back(clientWay(c, w)), { v, c: ANS, big: o.say });
      lit(clients[c]);
      say('Done. One worker did all of it.');
    };

    m.proxy = async (o = {}) => {
      const w = o.w ?? (Math.random() * 4 | 0);
      const c = o.c ?? anyone();
      const say = o.say ? m.say : () => {};
      const v = o.say ? 13 : 19;
      const q = workers[w];
      lit(clients[c]);
      say('A visitor wants something from your app.');
      await go(clientWay(c, w), { v, big: o.say });
      lit(q.loop);
      if (o.say) await wait(300);
      const choose = not => {
        for (let i = 0; i < 3; i++) { const k = turn++ % 3; if (k !== not && !skip[k]) return k; }
        return not >= 0 ? (not + 1) % 3 : 0;
      };
      let k = o.app ?? choose(-1);
      say(`Worker ${w + 1} picks app ${k + 1}. The line to it is already open.`);
      if (o.say) await wait(900);
      lit(q.pool[k]);
      await go(appWay(w, k), { v, big: o.say });
      if (!m.up[k]) {
        skip[k] = performance.now() + 10000;
        rings.push({ p: [15.3, APPS[k], 0.75], r: 1.7, left: 0 });
        m.say(`App ${k + 1} does not answer. nginr leaves it out for 10 seconds and asks another app instead.`);
        m.onskip && m.onskip();
        await go(back(appWay(w, k)), { v, c: BAD, big: o.say });
        rings.length = 0;
        lit(q.loop);
        k = choose(k);
        if (o.say) await wait(700);
        lit(q.pool[k]);
        await go(appWay(w, k), { v, big: o.say });
        if (!m.up[k]) { m.say('No app is answering. The visitor gets an error page.'); await go(back(appWay(w, k)), { v, c: BAD }); await go(back(clientWay(c, w)), { v, c: BAD }); return; }
      }
      lit(apps[k]);
      m.served && m.served(k);
      say(`App ${k + 1} answers.`);
      if (o.say) await wait(600);
      await go(back(appWay(w, k)), { v, c: ANS, big: o.say });
      lit(q.pool[k]);
      say('The answer goes on to the visitor right away. The line to the app stays open for the next one.');
      await go(back(clientWay(c, w)), { v, c: ANS, big: o.say });
      lit(clients[c]);
    };

    // an app asks an AI model. The key is changed at the worker and the answer comes in pieces.
    m.ask = async (o = {}) => {
      const w = o.w ?? (Math.random() * 4 | 0);
      const c = o.c ?? VISITORS + (Math.random() * (CLIENTS.length - VISITORS) | 0);
      const say = o.say ? m.say : () => {};
      const v = o.say ? 13 : 19;
      const q = workers[w];
      const names = m.names || ['model 1', 'model 2', 'model 3'];
      lit(clients[c]);
      say('An app of yours asks an AI. It knows only nginr, and it has a key of its own.');
      await go(clientWay(c, w), { v, big: o.say, c: ASK });
      lit(q.loop);
      say('nginr checks that key and puts the real one in its place.');
      if (o.say) await wait(1500);
      const left = [0, 1, 2].filter(k => !rested[k]);
      let k = o.model ?? left[0] ?? 0;
      for (let tries = 0; ; tries++) {
        lit(q.line);
        await go(modelWay(w, k), { v, big: o.say, c: ASK });
        if (m.awake[k]) break;
        rested[k] = performance.now() + 10000;
        if (o.say) rings.push({ p: [15.1, MODELS[k], 1], r: 1.6, left: 0 });
        m.say(`${names[k]} does not answer. nginr leaves it alone for 10 seconds and asks the next one.`);
        await go(back(modelWay(w, k)), { v, c: BAD, big: o.say });
        rings.length = 0;
        lit(q.loop);
        const next = [0, 1, 2].find(n => n !== k && !rested[n]);
        if (next === undefined || tries > 1) { m.say('No model is left, so your app gets an error.'); await go(back(clientWay(c, w)), { v, c: BAD, big: o.say }); return; }
        k = next;
        if (o.say) await wait(600);
      }
      models[k].forEach(b => lit(b, 1.3));
      say(`${names[k]} answers, word by word.`);
      if (o.say) await wait(700);
      const n = calm ? 1 : o.say ? 7 : 3;
      const word = async (i, way, big) => { if (i) await wait(i * 150); await go(back(way), { v, c: TOLD, tail: 1.2, big }); };
      const all = Array.from({ length: n }, (_, i) => word(i, modelWay(w, k), o.say && !i).then(() => {
        lit(q.loop, 0.8);
        if (!i) say('Each word goes on to your app at once.');
        return word(0, clientWay(c, w), o.say && !i);
      }));
      await Promise.all(all);
      lit(clients[c]);
    };

    // up through the handlers of the full pipeline, then to an app and back
    m.full = async (o = {}) => {
      const w = m.focus >= 0 ? m.focus : 1;
      const q = workers[w];
      const c = 2;
      const v = 11;
      lit(clients[c]);
      m.say('This wish is special. Maybe the page needs a login, or it is a live chat.');
      await go(clientWay(c, w), { v, big: true });
      lit(q.loop);
      m.say('The short way does not guess. It hands the wish upstairs before it says a word.');
      await wait(1500);
      const y = LANES[w];
      const names = ['firewall', 'new address', 'too fast?', 'login', 'saved answers'];
      let from = [[LOOP_X, y, 1.6], [LOOP_X, y, DECK]];
      const xs = [-2.6, -0.9, 0.8, 2.5, 4.2];
      for (let i = 0; i < 5; i++) {
        await go([...from, [xs[i], y, DECK]], { v, big: true });
        lit(q.steps[i], 0.9);
        m.say(`Upstairs, step by step. ${names[i][0].toUpperCase()}${names[i].slice(1)}.`);
        await wait(320);
        from = [[xs[i], y, DECK]];
      }
      await go([[xs[4], y, DECK], [6.2, y, DECK], [6.2, y, 0.6], [8.1, y, 0.6], [9, y, 0], [BUS[1], y, 0], [BUS[1], APPS[1], 0], [15.3, APPS[1], 0]], { v: 15, big: true });
      lit(apps[1]);
      await wait(300);
      await go(back(appWay(w, 1)), { v: 15, c: ANS, big: true });
      m.say('Same quality, only more steps. The visitor can not tell which way it went.');
      await go(back(clientWay(c, w)), { v: 15, c: ANS, big: true });
    };

    // a waiting connection borrows a buffer, answers and gives it back
    m.wake = async () => {
      const w = m.focus;
      const q = workers[w];
      const pin = pick(q.pins);
      const loan = pick(q.loans.filter(b => !b.away));
      if (!loan) return;
      loan.away = true;
      const home = [loan.x0, loan.y0, loan.z0];
      const size = [loan.x1 - loan.x0, loan.y1 - loan.y0, loan.z1 - loan.z0];
      const put = p => { loan.x0 = p[0]; loan.y0 = p[1]; loan.z0 = p[2]; loan.x1 = p[0] + size[0]; loan.y1 = p[1] + size[1]; loan.z1 = p[2] + size[2]; };
      const fly = async (a, b) => {
        for (let i = 1; i <= 26; i++) {
          const t = i / 26;
          const e = t < 0.5 ? 2 * t * t : 1 - (2 - 2 * t) ** 2 / 2;
          put([a[0] + (b[0] - a[0]) * e, a[1] + (b[1] - a[1]) * e, a[2] + (b[2] - a[2]) * e + Math.sin(Math.PI * e) * 1.4]);
          if (!calm) await wait(16);
        }
      };
      loan.back = () => { put(home); loan.away = false; pin.hold = false; loan.back = null; };
      const c = anyone();
      m.say('A quiet visitor starts to speak.');
      await go(clientWay(c, w), { v: 15, big: true });
      lit(q.loop);
      pin.hold = true;
      pin.heat = 1.2;
      m.say('The worker lends them a notepad.');
      const spotAt = [(pin.x0 + pin.x1) / 2 - size[0] / 2, (pin.y0 + pin.y1) / 2 - size[1] / 2, 0.7];
      await fly(home, spotAt);
      m.say('It notes the wish and answers.');
      await wait(700);
      await go(back(clientWay(c, w)), { v: 15, c: ANS, big: true });
      m.say('The notepad goes back for the next visitor. Being connected costs about 2 KB again.');
      await fly(spotAt, home);
      loan.back();
    };

    // one file in four forms, made when first asked for
    const made = [true, false, false, false];
    m.made = made;
    m.form = async col => {
      const w = m.focus;
      const q = workers[w];
      const name = ['plain', 'gzip', 'zstd', 'br'][col];
      const c = 1;
      m.say(col ? `A visitor asks for the file, packed as ${name}.` : 'A visitor asks for the file as it is.');
      await go(clientWay(c, w), { v: 15, big: true });
      lit(q.loop);
      await go(cellWay(w, col), { v: 13, big: true });
      if (!made[col]) {
        m.say(`Nobody wanted ${name} before, so nginr packs it now. Only this once.`);
        for (let i = 0; i < 5; i++) { q.cells[col][1].heat = i % 2 ? 0.2 : 0.9; await wait(240); }
        made[col] = true;
        q.cells[col].forEach(b => { b.rest = 0.55; b.heat = 1.2; });
        await wait(400);
      } else {
        q.cells[col].forEach(b => lit(b, 1.2));
        m.say('It lies ready. Nothing left to do.');
        await wait(700);
      }
      await go(back(cellWay(w, col)), { v: 13, c: ANS, big: true });
      await go(back(clientWay(c, w)), { v: 15, c: ANS, big: true });
      m.say(`Sent. Ask for ${col ? name : 'it'} again and it is there at once.`);
    };

    // somebody goes quiet, and a limit runs out
    m.stall = async (p, text, end, app) => {
      rings.length = 0;
      packets.length = 0;
      const w = m.focus;
      m.say(text);
      const cw = clientWay(2, w);
      if (p === 'gate') await go(cw.slice(0, 6).map((q, i) => (i === 5 ? [-10.7, q[1], 0] : q)), { v: 16, big: true });
      else await go(cw, { v: 16, big: true });
      if (app) await go(appWay(w, 1), { v: 16, big: true });
      if (p === 'client') await go(back(cw), { v: 16, c: ANS, big: true });
      const spots3 = { gate: [-10.7, LANES[w], 0.05], loop: [LOOP_X, LANES[w], 0.3], app: [15.3, APPS[1], 0.75], client: [CLIENT_X, CLIENTS[2], 0.05] };
      const ring = { p: spots3[p], r: p === 'loop' ? 2 : 1.9, left: 1 };
      rings.push(ring);
      const t0 = performance.now();
      const long = calm ? 600 : 2600;
      while (ring.left > 0) { await wait(16); ring.left = 1 - (performance.now() - t0) / long; }
      m.say(end);
      if (app) await go(back(appWay(w, 1)), { v: 18, c: BAD });
      if (p !== 'client') await go(back(cw), { v: 18, c: BAD });
      rings.length = 0;
    };

    // one pointer moves
    let version = 1;
    const beam = (n, w, c) => {
      const from = conf[n - 1];
      const x = (from.x0 + from.x1) / 2;
      const f = workers[w].flag;
      const b = { w: trace([[x, 8, 0.6], [x, 7, 4], [2.45, LANES[w] + 1, 4], [2.45, LANES[w], 0.5]], 2), t: 0, a: 1, c };
      beams.push(b);
      return b;
    };
    // every worker shows the version in use, also when a reload was cut short
    m.version = () => version;
    m.settle = () => {
      workers.forEach(q => { q.flag.cold = version === 2 ? 1 : 0; });
      conf[version - 1].rest = 1;
      conf[2 - version].rest = version === 2 ? 0.3 : 0;
    };
    m.reload = async bad => {
      const old = version;
      const next = 3 - old;
      const [a, b] = [conf[old - 1], conf[next - 1]];
      const say = m.onversion || (() => {});
      m.say('nginr reads the new settings and checks every line. The old ones stay in use meanwhile.');
      say(next, 'being checked');
      for (let i = 0; i < 6; i++) { lit(main, 0.8); b.heat = i % 2 ? 0.2 : 1; await wait(230); }
      if (bad) {
        rings.push({ p: [(b.x0 + b.x1) / 2, 8, 0.65], r: 1.6, left: 0.001 });
        say(next, 'rejected');
        m.say('There is a mistake in the new file. nginr tells you the line and keeps the old settings. Visitors notice nothing.');
        await wait(2600);
        rings.length = 0;
        say(next, 'new file');
        return;
      }
      say(old, 'finishing');
      say(next, 'in use');
      m.say('All fine. Each worker uses the new settings from its next visitor on.');
      for (let w = 0; w < 4; w++) {
        const r = beam(next, w, next === 2 ? CREAM.t : REQ);
        await wait(420);
        const f = workers[w].flag;
        f.cold = next === 2 ? 1 : 0;
        f.rest = 0.8;
        lit(f, 1.4);
        r.out = true;
      }
      version = next;
      a.rest = old === 1 ? 0.3 : 0;
      b.rest = 1;
      await wait(500);
      say(old, 'old');
      m.say('Done. Nothing was restarted and nobody was disconnected.');
    };

    // change what the scene is about: whatever was under way ends here
    m.set = o => {
      epoch++;
      workers.forEach(q => q.loans.forEach(b => b.back && b.back()));
      m.settle();
      packets.length = rings.length = beams.length = 0;
      solids.concat(flats).forEach(b => { b.hold = false; });
      m.up = [true, true, true];
      m.awake = [true, true, true];
      skip.fill(0);
      rested.fill(0);
      Object.assign(m, { mode: '', focus: -1, ambient: false }, o);
      workers.forEach(q => { q.flag.rest = 0.5; q.cells.forEach((col, i) => col.forEach(b => { b.rest = m.mode === 'files' ? (made[i] ? 0.55 : 0.04) : 0.34; })); });
      tags.forEach(t => t.e.classList.remove('on'));
      if (calm) { Object.assign(cam, { yaw: m.view.yaw, pitch: m.view.pitch, span: m.view.span, x: m.view.at[0], y: m.view.at[1], z: m.view.at[2] }); }
    };
    m.skipped = k => skip[k] > performance.now();

    /* ---------- running ---------- */
    let dpr = 1;
    let last = 0;
    let seen = false;
    let raf = 0;
    let since = 0;
    const size = () => {
      const r = stage.getBoundingClientRect();
      dpr = Math.min(2, devicePixelRatio || 1);
      W = r.width; H = r.height;
      canvas.width = W * dpr; canvas.height = H * dpr;
      if (!raf) { frame(0); }
    };
    const loop = t => {
      raf = requestAnimationFrame(loop);
      const dt = Math.min(0.05, (t - last) / 1000 || 0);
      last = t;
      since += dt;
      if (m.ambient && !calm && since > 0.24 && packets.length < 26) {
        since = 0;
        const r = Math.random();
        (ai && r > 0.68 ? m.ask : r < (ai ? 0.4 : 0.55) ? m.file : m.proxy)();
      }
      frame(dt);
    };
    const run = () => {
      const on = seen && !document.hidden;
      if (on && !raf) { last = performance.now(); raf = requestAnimationFrame(loop); }
      if (!on && raf) { cancelAnimationFrame(raf); raf = 0; }
    };
    new ResizeObserver(size).observe(stage);
    new IntersectionObserver(es => { seen = es[es.length - 1].isIntersecting; run(); }).observe(stage);
    document.addEventListener('visibilitychange', run);

    // turn it by hand
    let grab = null;
    canvas.addEventListener('pointerdown', e => { grab = [e.clientX, e.clientY, turnBy.yaw, turnBy.pitch]; canvas.setPointerCapture(e.pointerId); canvas.classList.add('held'); });
    canvas.addEventListener('pointermove', e => {
      if (!grab) return;
      turnBy.yaw = grab[2] - (e.clientX - grab[0]) * 0.006;
      if (e.pointerType === 'mouse') turnBy.pitch = Math.max(-0.35, Math.min(0.6, grab[3] + (e.clientY - grab[1]) * 0.004));
    });
    const drop = () => { grab = null; moved(); canvas.classList.remove('held'); };
    canvas.addEventListener('pointerup', drop);
    canvas.addEventListener('pointercancel', drop);
    const moved = () => stage.classList.toggle('turned', !!(turnBy.yaw || turnBy.pitch));
    m.home = () => { turnBy.yaw = turnBy.pitch = 0; moved(); };
    canvas.addEventListener('dblclick', m.home);
    canvas.addEventListener('keydown', e => {
      const d = { ArrowLeft: [0.12, 0], ArrowRight: [-0.12, 0], ArrowUp: [0, 0.06], ArrowDown: [0, -0.06] }[e.key];
      if (e.key === 'Home') m.home(); else if (d) { turnBy.yaw += d[0]; turnBy.pitch += d[1]; moved(); } else return;
      e.preventDefault();
    });
    workers.forEach(q => { q.flag.rest = 0.5; });
    m.at = { LANES, CLIENTS, APPS, MODELS, COLS, CLIENT_X, LOOP_X, DECK };
    size();
    return m;
  };
})();
