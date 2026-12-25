(() => {
  const $ = (s, e = document) => e.querySelector(s);
  const $$ = (s, e = document) => [...e.querySelectorAll(s)];
  const press = (all, one) => all.forEach(b => b.setAttribute('aria-pressed', String(b === one)));
  const calm = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const rest = ms => new Promise(r => setTimeout(r, ms));
  // runs a scene again and again, but only while somebody can see it
  const whileSeen = (el, fn) => {
    let seen = false;
    let on = false;
    const loop = async () => { on = true; while (seen) await fn(); on = false; };
    new IntersectionObserver(es => { seen = es[es.length - 1].isIntersecting && !calm; if (seen && !on) loop(); }).observe(el);
  };

  /* ---------- the machine ---------- */
  const stage = $('[data-stage]');
  const narrow = matchMedia('(max-width: 700px)');
  if (stage && window.Machine) {
    const view = () => ({ yaw: -0.76, pitch: 0.58, at: [0.6, 0.9, 0], span: narrow.matches ? 40 : 41, put: [0.5, 0.5], tall: 0.55 });
    const m = window.Machine(stage, view(), { ai: true });
    m.names = ['Claude', 'GPT', 'Your own model'];
    narrow.addEventListener('change', () => { m.view = view(); });
    const { CLIENT_X, APPS, MODELS, LANES } = m.at;
    m.tag('clients', [CLIENT_X, -9.2, 0], 'visitors', { say: 'Everybody who opens your site, on a phone or a laptop.', side: 'up' });
    m.tag('askers', [CLIENT_X, 7, 0], 'apps that use AI', { say: 'Your chat, your editor or anything else that talks to an AI.', side: 'down' }).e.classList.add('ai');
    m.tag('kernel', [-10.7, LANES[0] - 1.6, 2.9], 'front door', { say: 'The operating system leads each visitor to one worker.', side: 'up' });
    m.tag('w', [-1, LANES[0] - 1.6, 0.4], 'workers', { say: 'One worker for each processor core. A worker looks after its visitors from start to finish, so nobody waits for another one.', side: 'up' });
    m.tag('conf', [-2.6, 9.4, 0], 'your settings', { say: 'One short file, the Nginrfile. You can change it while nginr runs.', side: 'down' });
    const names = APPS.map((y, i) => m.tag('app' + i, [16.8, y, 0.4], `app ${i + 1}`, { side: 'right' }));
    const minds = MODELS.map((y, i) => m.tag('model' + i, [16.6, y, 0.4], ['Claude', 'GPT', 'your own model'][i], { side: 'right' }));
    minds.forEach(t => t.e.classList.add('ai'));
    // a phone has room for the two that can break
    [names[0], names[2], minds[1], minds[2]].forEach(t => t.e.classList.add('spare'));
    // each button tells one story, step by step, with nobody else on the machine
    const play = $('[data-play]');
    const text = $('.say', play);
    const steps = $('[data-steps]', play);
    const keys = $$('[data-do]', play);
    const down = $('[data-do="down"]');
    const hush = $('[data-do="hush"]');
    const STORY = {
      file: ['You ask for a picture. The front door leads you to a free worker.', 'The worker finds your site.', 'The picture lies ready on its shelf, so nobody has to search for it.', 'It comes back to you.', 'Done. One worker did everything, and that is why it is quick.'],
      proxy: ['You want something from an app, like your orders.', 'The worker picks an app. The line to it is already open.', 'The app answers.', 'The answer comes back to you.', 'Done. The app never talks to visitors itself.'],
      down: ['App 2 just broke, and you ask for something.', 'The worker tries app 2.', 'No answer. nginr leaves app 2 out for 10 seconds and asks another one.', 'The other app answers.', 'The answer comes back to you.', 'Done. App 2 is broken and you noticed nothing.'],
      ask: ['Your app asks an AI. It knows only nginr, and it has a key of its own.', 'nginr checks that key and puts the real one in its place.', 'Claude answers, word by word.', 'Each word goes on to your app at once.', 'Done. The real key never left your server.'],
      hush: ['Claude just went down, and your app asks something.', 'nginr checks the key of the app and asks Claude.', 'No answer. nginr asks GPT instead.', 'GPT answers, word by word.', 'Each word goes on to your app at once.', 'Done. Your app never knew that Claude was down.'],
    };
    const you = m.tag('you', [CLIENT_X, 0, 0], 'you', { side: 'up' });
    you.e.classList.add('you');
    you.e.style.opacity = 0;
    m.onbig = q => { you.p = [q[0], q[1], q[2] + 0.9]; };
    let run = 0;
    let turn = 0;
    const show = (what, n) => {
      text.textContent = STORY[what][n];
      [...steps.children].forEach((e, i) => { e.className = i < n ? 'done' : i === n ? 'now' : ''; });
    };
    const mark = what => keys.forEach(b => {
      b.setAttribute('aria-pressed', String(b.dataset.do === what));
    });
    const jobs = $$('[data-job]', play);
    const turnTo = job => {
      play.classList.toggle('cool', job === 'ai');
      press(jobs, jobs.find(b => b.dataset.job === job));
      $$('[data-moves]', play).forEach(e => { e.hidden = e.dataset.moves !== job; });
    };
    const broken = is => {
      m.up[1] = !is;
      down.textContent = is ? 'Repair app 2' : 'Break app 2';
      names[1].e.classList.toggle('bad', is);
    };
    const asleep = is => {
      m.awake[0] = !is;
      hush.textContent = is ? 'Wake Claude up' : 'Take Claude down';
      minds[0].e.classList.toggle('bad', is);
    };
    const tell = async what => {
      const mine = ++run;
      const ofAi = what === 'ask' || what === 'hush';
      mark(what);
      const was = [m.up[1], m.awake[0]];
      // from the start again, also when a story is under way
      m.set({ ambient: false });
      broken(what === 'down' ? was[0] : !was[0]);
      asleep(what === 'hush' ? was[1] : !was[1]);
      const again = what === 'down' && !was[0] ? 'App 2 works again, and visitors go there too.' : what === 'hush' && !was[1] ? 'Claude is back, and it is asked first again.' : '';
      if (again) {
        steps.replaceChildren();
        you.e.style.opacity = 0;
        text.textContent = again;
        m.ambient = true;
        return;
      }
      if (what === 'ask') asleep(false);
      steps.replaceChildren(...STORY[what].map(() => document.createElement('i')));
      let n = 0;
      m.say = () => { if (mine === run) show(what, Math.min(n++, STORY[what].length - 1)); };
      const c = ofAi ? 3 : 1;
      you.e.textContent = ofAi ? 'your app' : 'you';
      you.e.classList.toggle('ai', ofAi);
      you.p = [CLIENT_X, m.at.CLIENTS[c], 0.9];
      you.e.style.opacity = 1;
      const app = what === 'down' ? 1 : m.up[1] ? turn++ % 3 : (turn++ % 2) * 2;
      await (ofAi ? m.ask({ say: true, c, w: 2, model: 0 }) : what === 'file' ? m.file({ say: true, c }) : m.proxy({ say: true, c, app }));
      if (mine !== run) return;
      show(what, STORY[what].length - 1);
      m.say = () => {};
      await rest(2200);
      if (mine !== run) return;
      you.e.style.opacity = 0;
      m.ambient = true;
    };
    m.say = () => {};
    const start = what => {
      tell(what);
      // the picture has to be in view, that is where it happens
      const r = stage.getBoundingClientRect();
      if (r.top < -60 || play.getBoundingClientRect().bottom > innerHeight) play.scrollIntoView({ block: 'end', behavior: calm ? 'auto' : 'smooth' });
    };
    keys.forEach(b => b.addEventListener('click', () => start(b.dataset.do)));
    // the switch shows the other job at once
    jobs.forEach(b => b.addEventListener('click', () => { turnTo(b.dataset.job); start(b.dataset.job === 'ai' ? 'ask' : 'file'); }));
  }

  /* ---------- cards ---------- */
  const card = k => { const e = $(`[data-card="${k}"]`); return { e, say: t => { $('[data-say]', e).textContent = t; }, svg: $('.pic', e), btn: $('.btn', e) }; };
  const button = (g, label, fn) => {
    g.classList.add('push');
    g.setAttribute('role', 'button');
    g.setAttribute('tabindex', '0');
    g.setAttribute('aria-label', label);
    g.addEventListener('click', fn);
    g.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fn(); } });
  };

  // three apps, one or more of them broken
  {
    const c = card('share');
    const s = window.Iso(c.svg, 20);
    const YS = [-3.4, 1, 5.4];
    const road = i => [[0.8, 2, 0], [5, 2, 0], [5, YS[i] + 1, 0], [9, YS[i] + 1, 0]];
    s.path([[-6.5, 2, 0], [0, 2, 0]]);
    YS.forEach((y, i) => s.path(road(i)));
    const up = [true, true, true];
    const count = [0, 0, 0];
    const texts = [];
    const apps = YS.map((y, i) => s.block(9, y, 0, 2.2, 2.2, 1.8, 'warm'));
    const gate = s.block(-0.6, 0.8, 0, 2.4, 2.4, 1.5, 'lit');
    s.text([0.6, 3.4, 0], 'nginr', 'middle', 26, 'strong');
    s.text([-6.5, 2, 0], 'visitors', 'middle', 26);
    YS.forEach((y, i) => texts.push(s.text([10.1, y + 1.1, 1.8], 'app 3, 000', 'middle', -30)));
    s.fit();
    const show = () => texts.forEach((t, i) => { t.textContent = up[i] ? `app ${i + 1}, ${count[i]}` : 'broken'; });
    apps.forEach((a, i) => button(a, `Break or repair app ${i + 1}`, () => {
      up[i] = !up[i];
      a.setAttribute('class', `b push ${up[i] ? 'warm' : 'off'}`);
      const n = up.filter(Boolean).length;
      c.say(n === 3 ? 'All three copies work. Visitors are shared between them.' : n ? `App ${i + 1} is ${up[i] ? 'back' : 'broken'}. Visitors go to the ${n === 1 ? 'one' : 'two'} that still work${n === 1 ? 's' : ''}.` : 'No copy is left, so visitors see an error. Repair one.');
      show();
    }));
    show();
    let turn = 0;
    whileSeen(c.e, async () => {
      (async () => {
        await s.run([[-6.5, 2, 0], [0.8, 2, 0]], { v: 10, under: gate });
        s.flash(gate);
        let i = turn++ % 3;
        for (let k = 0; k < 3 && !up[i]; k++) i = turn++ % 3;
        if (!up[i]) { await s.run([[0.8, 2, 0], [-6.5, 2, 0]], { v: 12, tone: 'evil', under: gate }); return; }
        await s.run(road(i), { v: 11, under: gate });
        count[i]++;
        if (up[i]) s.flash(apps[i]);
        show();
        await s.run(road(i).reverse(), { v: 13, tone: 'ans', under: gate });
        await s.run([[0.8, 2, 0], [-6.5, 2, 0]], { v: 13, tone: 'ans', under: gate });
      })();
      await rest(620);
    });
  }

  // five requests a second, counted the way nginr counts them
  {
    const c = card('greedy');
    const pips = $('[data-pips]', c.e);
    let past = [];
    for (let i = 0; i < 12; i++) { const e = document.createElement('i'); e.className = 'free'; pips.append(e); }
    c.btn.addEventListener('click', () => {
      const now = performance.now();
      past = past.filter(t => now - t < 1000);
      const ok = past.length < 5;
      if (ok) past.push(now);
      const i = document.createElement('i');
      i.className = ok ? '' : 'no';
      i.textContent = ok ? '200' : '429';
      const free = $('.free', pips);
      if (free) free.replaceWith(i);
      else { pips.firstChild.remove(); pips.append(i); }
      c.say(ok ? 'Here you go. 200 means you got the page.' : 'Too fast. 429 means slow down. Others are not affected.');
    });
  }

  // certificates: 90 days, renewed when a third is left
  {
    const c = card('lock');
    const range = $('input', c.e);
    const certs = [1, 2, 3, 4, 5, 6, 7].map(n => { const e = document.createElement('i'); e.textContent = n; $('[data-certs]', c.e).append(e); return e; });
    const show = () => {
      const d = +range.value;
      const left = 90 - d % 60;
      certs.forEach((e, i) => { e.className = i < Math.floor(d / 60) ? 'past' : i === Math.floor(d / 60) ? 'now' : ''; });
      c.say(`Day ${d + 1}. Certificate ${Math.floor(d / 60) + 1}, good for ${left} more days. ${d >= 60 ? 'Renewed without you.' : ''}`);
    };
    range.addEventListener('input', show);
    show();
  }

  // new settings under traffic
  {
    const c = card('swap');
    const s = window.Iso(c.svg, 20);
    s.path([[-9, 1, 0], [11, 1, 0]]);
    s.block(11, -0.2, 0, 2.4, 2.4, 1.7, 'warm');
    const box = s.block(-0.4, -0.7, 0, 3.4, 3.4, 1.3, 'lit');
    let cap = s.block(0.5, 0.2, 1.3, 1.6, 1.6, 0.5, 'warm');
    s.text([-9, 1, 0], 'visitors', 'middle', 26);
    s.text([11, 2.2, 0], 'your site', 'middle', 26);
    s.fit();
    let n = 0;
    let busy = false;
    whileSeen(c.e, async () => {
      s.run([[-9, 1, 0], [11, 1, 0]], { v: 10, tone: n % 2 ? 'ans' : '', under: box });
      await rest(430);
    });
    c.btn.addEventListener('click', async () => {
      if (busy) return;
      busy = true;
      c.say('nginr reads the new file and checks every line first.');
      for (let i = 0; i < 4; i++) { s.flash(cap, 'on', 130); await rest(260); }
      n++;
      box.setAttribute('class', `b ${n % 2 ? 'open' : 'lit'}`);
      c.say('Done. The new settings are in use, and nobody had to wait.');
      busy = false;
    });
  }

  // a small thing on a big floor
  {
    const s = window.Iso(card('size').svg, 20);
    for (let x = 4; x >= 0; x--) for (let y = 0; y < 5; y++) if (x !== 2 || y !== 2) s.block(x * 2, y * 2, 0, 1.86, 1.86, 0.2, 'off');
    s.block(4, 4, 0, 1.86, 1.86, 1.9, 'lit');
    s.fit();
  }

  // what `nginr adapt` really prints for this file
  {
    const c = card('move');
    const from = 'server {\n    listen 80;\n    server_name example.com;\n    location / {\n        proxy_pass http://127.0.0.1:3000;\n    }\n}';
    const to = 'http://example.com {\n    location / {\n        reverse_proxy 127.0.0.1:3000\n    }\n}';
    const sheet = $('[data-sheet]', c.e);
    let done = false;
    let run = 0;
    sheet.textContent = from;
    c.btn.addEventListener('click', async () => {
      done = !done;
      const mine = ++run;
      $('[data-name]', c.e).textContent = done ? 'nginr adapt --nginx nginx.conf' : 'nginx.conf';
      c.btn.textContent = done ? 'Show nginx.conf' : 'Convert';
      const text = done ? to : from;
      if (calm || !done) { sheet.textContent = text; return; }
      for (let i = 1; i <= text.length; i += 3) { if (mine !== run) return; sheet.textContent = text.slice(0, i); await rest(16); }
      if (mine === run) sheet.textContent = text;
    });
  }

  /* ---------- breaking in ---------- */
  {
    const root = $('[data-siege]');
    const s = window.Iso($('.pic', root), 20);
    const Y = 2.6;
    const HOME = [-7.4, Y, 0.1];
    const DOOR = [-1, Y, 0.1];
    const TOWN = [7, Y, 0.1];

    // ground, moat and the road over it
    s.block(-10.4, -4.4, -0.7, 21.4, 13.4, 0.7, 'ground');
    s.face(null, 'water', [[-3.2, -4.4, 0], [-1.5, -4.4, 0], [-1.5, 9, 0], [-3.2, 9, 0]]);
    s.face(null, 'street', [[-7.4, 1.6, 0], [7, 1.6, 0], [7, 3.6, 0], [-7.4, 3.6, 0]]);
    s.block(-3.4, 1.4, 0, 2.1, 2.4, 0.12, 'wood');

    // the site it guards, a small town
    const town = s.group('town');
    const house = (x, y, w, d, h) => {
      s.block(x, y, 0, w, d, h, 'warm', town);
      for (let z = 0.35; z < h - 0.4; z += 0.75) for (let b = y + 0.25; b < y + d - 0.3; b += 0.62) s.face(town, 'pane', [[x, b, z + 0.42], [x, b + 0.36, z + 0.42], [x, b + 0.36, z], [x, b, z]]);
    };
    house(8, -2.6, 1.9, 1.9, 1.8);
    house(7.6, 0.8, 2.6, 3.2, 3.2);
    house(6.4, -1.4, 1.2, 1.5, 1.1);
    house(6.9, 5.2, 2, 2, 1.7);

    // the wall. Each stone knows where it is, so a hit can run through them.
    const stones = [];
    const masonry = (to, x, y0, y1, z0, z1) => {
      const H = 0.5;
      for (let r = 0, z = z0; z < z1 - 0.05; r++, z += H) {
        for (let a = y0 - (r % 2 ? 0.55 : 0); a < y1 - 0.02; a += 1.1) {
          const l = Math.max(a, y0);
          const e = Math.min(a + 1.1, y1);
          if (e - l < 0.05) continue;
          const t = Math.min(z + H, z1);
          const f = s.face(to, `stone s${Math.floor(Math.random() * 4)}`, [[x, l, t], [x, e, t], [x, e, z], [x, l, z]]);
          stones.push([f, (l + e) / 2, (z + t) / 2]);
        }
      }
    };
    const teeth = (to, x, w, y0, y1, z) => { for (let a = y0; a < y1 - 0.3; a += 1) s.block(x, a, z, w, 0.58, 0.5, 'rock', to); };
    const wallPart = (to, x, w, y0, y1, h) => { s.block(x, y0, 0, w, y1 - y0, h, 'rock', to); masonry(to, x, y0, y1, 0, h); teeth(to, x, 0.45, y0, y1, h); };
    const far = s.group();
    const inside = s.group();
    const near = s.group('near');
    wallPart(far, 0, 1.2, -4.2, -1, 2.6);
    wallPart(far, -0.4, 2, -1, 1.2, 4);
    // the gate between the towers
    s.face(near, 'dark', [[0.6, 1.2, 2.5], [0.6, 4, 2.5], [0.6, 4, 0], [0.6, 1.2, 0]]);
    const bars = s.group('bars');
    near.append(bars);
    for (let a = 1.42; a < 4; a += 0.4) s.face(bars, 'bar', [[0.2, a, 2.5], [0.2, a + 0.13, 2.5], [0.2, a + 0.13, 0.05], [0.2, a, 0.05]]);
    for (let z = 0.5; z < 2.5; z += 0.7) s.face(bars, 'bar', [[0.2, 1.2, z + 0.12], [0.2, 4, z + 0.12], [0.2, 4, z], [0.2, 1.2, z]]);
    s.block(0, 1.2, 2.5, 1.2, 2.8, 1.3, 'rock', near);
    masonry(near, 0, 1.2, 4, 2.5, 3.8);
    teeth(near, 0, 0.45, 1.3, 4, 3.8);
    s.sign(near, -0.02, 2, 2.62, 1.15, './assets/logo-sign.svg');
    wallPart(near, -0.4, 2, 4, 6.2, 4);
    wallPart(near, 0, 1.2, 6.2, 8.8, 2.6);
    // flags on the towers
    [[far, 0.4], [near, 5.4]].forEach(([to, y]) => {
      s.block(0.6, y, 4, 0.12, 0.12, 2, 'wood', to);
      s.face(to, 'flag3', [[0.6, y + 0.1, 6], [0.6, y + 1.7, 5.65], [0.6, y + 0.1, 5.2]]);
    });
    const front = s.group();
    const laptop = s.laptop(-9.6, 1.3, front);
    s.tag([-9.6, 3.9, 0], 'visitor', 'middle', 26);
    s.tag([7.6, 4, 0], 'your site', 'start', 30);
    s.tag([0, 8.8, 0], 'nginr', 'middle', 24);
    const stamp = s.tag([0, Y, 4.3], '404', 'middle', -46);
    stamp.classList.add('stamp');
    s.fit(4);
    const layer = x => (x < -0.3 ? [front] : [inside]);
    const call = (text, tone = '') => {
      stamp.words.textContent = text;
      stamp.setAttribute('class', `plate stamp ${text ? 'show' : ''} ${tone}`);
    };
    // the hit runs through the wall, stone by stone
    const hit = () => {
      s.burst([-0.3, Y, 1.2]);
      stones.forEach(([f, y, z]) => {
        const d = Math.hypot(y - Y, z - 1.2);
        if (d < 6.5 && !calm) f.animate([{ fill: '#ff5a4a' }, { fill: '#7c3a30', offset: 0.35 }, {}], { duration: 620, delay: d * 75, easing: 'ease-out' });
      });
      if (!calm) near.animate([{ transform: 'none' }, { transform: 'translate(2.5px,-1.5px)' }, { transform: 'translate(-1.5px,1px)' }, { transform: 'none' }], { duration: 230 });
    };
    call('');
    // tried on a running nginr: name, what is sent, what nginr answers, kind
    const TRICKS = [
      ['Visit like anybody else', 'GET /', '200. Come in. nginr hands over the page.', 'good'],
      ['Read the database', "GET /?id=1' OR '1'='1", '403. The firewall knows this trick and refuses it.'],
      ['Plant a script', 'GET /?q=<script>alert(1)</script>', '403. The firewall refuses this one too.'],
      ['Steal the passwords', 'GET /.env', '404. nginr acts as if the file does not exist. No setting needed.'],
      ['Climb out of the folder', 'GET /../../../etc/passwd', '404. There is no way out of your website folder.'],
      ['Lie about the size', 'Content-Length: 4 and Content-Length: 5', '400. A request that contradicts itself is thrown away.'],
      ['Block the line', 'half a request, then silence', 'Nothing more came for 30 seconds, so nginr hung up.', 'slow'],
    ];
    let run = 0;
    const send = async (t, b) => {
      const mine = ++run;
      const old = () => mine !== run;
      press($$('button', root), b);
      $('[data-sent]', root).textContent = t[1];
      const verdict = $('[data-verdict]', root);
      verdict.textContent = 'On its way.';
      const good = t[3] === 'good';
      const tone = good ? 'lit' : 'bad';
      call('');
      bars.classList.remove('up');
      town.classList.remove('awake');
      $$('.parcel', root).forEach(d => d.remove());
      laptop.classList.toggle('evil', !good);
      if (t[3] === 'slow') {
        await s.parcel([HOME, [-4.4, Y, 0.1]], { v: 6, tone, layer });
        if (old()) return;
        const wait = s.parcel([[-4.4, Y, 0.1], [-4.1, Y, 0.1]], { v: 0.13, tone, layer });
        for (let i = 30; i >= 0; i -= 2) { if (old()) return; call(`${i} s`); await rest(calm ? 20 : 130); }
        await wait;
        if (old()) return;
        verdict.textContent = t[2];
        call('bye', 'no');
        s.burst([-4.1, Y, 0.4]);
        return;
      }
      if (good) setTimeout(() => { if (!old()) bars.classList.add('up'); }, 450);
      await s.parcel([HOME, DOOR], { v: 7.5, tone, layer });
      if (old()) return;
      verdict.textContent = t[2];
      call(t[2].slice(0, 3), good ? 'yes' : 'no');
      if (!good) {
        hit();
        await s.parcel([DOOR, [-2.4, Y, 1.7], [-4, Y, 0.1], HOME], { v: 11, tone, layer });
        return;
      }
      await s.parcel([DOOR, TOWN], { v: 8, tone, layer });
      if (old()) return;
      town.classList.add('awake');
      await rest(500);
      if (old()) return;
      await s.parcel([TOWN, HOME], { v: 9, tone: 'open', layer });
      if (!old()) bars.classList.remove('up');
    };
    const box = $('[data-tricks]', root);
    TRICKS.forEach((t, i) => {
      const b = document.createElement('button');
      b.type = 'button';
      b.textContent = t[0];
      b.className = t[3] === 'good' ? 'good' : '';
      b.addEventListener('click', () => send(t, b));
      box.append(b);
    });
    $('[data-sent]', root).textContent = 'Pick a trick';
    $('[data-verdict]', root).textContent = 'The first one is a normal visit, the others are attacks. The firewall is one word in your settings.';
  }

  /* ---------- nginx next to nginr ---------- */
  const TLS = `    listen 443 ssl;
    http2 on;
    server_name example.com;
    ssl_certificate     /etc/letsencrypt/live/example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;`;
  const TO_HTTPS = `server {
    listen 80;
    server_name example.com;
    return 301 https://$host$request_uri;
}
`;
  const HEADS = `        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;`;
  const JOBS = {
    'One app': {
      nginx: `${TO_HTTPS}server {\n${TLS}\n    location / {\n        proxy_pass http://127.0.0.1:3000;\n${HEADS}\n    }\n}`,
      nginr: 'example.com {\n\treverse_proxy localhost:3000\n}',
      note: 'nginx also needs a second tool for the certificate. nginr gets and renews it by itself.',
    },
    'Two copies of an app': {
      nginx: `upstream app {\n    least_conn;\n    server app1:8080;\n    server app2:8080;\n    keepalive 32;\n}\n${TO_HTTPS}server {\n${TLS}\n    location / {\n        proxy_pass http://app;\n        proxy_http_version 1.1;\n        proxy_set_header Connection "";\n${HEADS}\n    }\n}`,
      nginr: 'example.com {\n\treverse_proxy app1:8080 app2:8080 {\n\t\tlb_policy least_conn\n\t\thealth_uri /health\n\t}\n}',
      note: 'nginr also asks each copy if it is well. nginx has that only in its paid edition.',
    },
    'A website': {
      nginx: `${TO_HTTPS}server {\n${TLS}\n    root /srv/www;\n    index index.html;\n    gzip on;\n    gzip_types text/css application/javascript application/json image/svg+xml;\n    location ~ /\\. {\n        deny all;\n    }\n}`,
      nginr: 'example.com {\n\troot * /srv/www\n\tencode zstd br gzip\n\tfile_server\n}',
      note: 'Secret files like .env and .git are never handed out, without a rule for it.',
    },
    'A website and an app': {
      nginx: `${TO_HTTPS}server {\n${TLS}\n    root /srv/www;\n    location /api/ {\n        proxy_pass http://127.0.0.1:3000;\n${HEADS}\n    }\n    location / {\n        try_files $uri /index.html;\n    }\n}`,
      nginr: 'example.com {\n\thandle /api/* {\n\t\treverse_proxy localhost:3000\n\t}\n\thandle {\n\t\troot * /srv/www\n\t\ttry_files {path} /index.html\n\t\tfile_server\n\t}\n}',
      note: 'Visitors of /api reach the app. Everybody else gets the pages.',
    },
  };
  const WORDS = /\b(ai|ui|reverse_proxy|root|encode|file_server|try_files|handle|lb_policy|health_uri|redir|header|waf|ban|rate_limit|log|servers|protocols)\b/;
  const paint = (line, el) => {
    const hit = line.match(WORDS);
    if (!hit || line.trim().indexOf(hit[0]) !== 0) { el.append(line); return; }
    const k = document.createElement('span');
    k.className = 'k';
    k.textContent = hit[0];
    el.append(line.slice(0, hit.index), k, line.slice(hit.index + hit[0].length));
  };
  const jobs = $('[data-jobs]');
  const showJob = (name, b) => {
    press($$('button', jobs), b);
    const j = JOBS[name];
    ['nginx', 'nginr'].forEach(k => {
      const code = $(`[data-code="${k}"]`);
      code.textContent = '';
      if (k === 'nginx') code.textContent = j[k];
      else j[k].split('\n').forEach((l, i) => { if (i) code.append('\n'); paint(l, code); });
      $(`[data-count="${k}"]`).textContent = `${j[k].split('\n').length} lines`;
    });
    $('[data-note]').textContent = j.note;
  };
  Object.keys(JOBS).forEach((name, i) => {
    const b = document.createElement('button');
    b.type = 'button';
    b.textContent = name;
    b.addEventListener('click', () => showJob(name, b));
    jobs.append(b);
    if (!i) showJob(name, b);
  });

  /* ---------- benchmarks ---------- */
  // title, one number for each server, their unit, what it means and the name of its tab. Without a tab it is only in the table.
  const RACES = {
    web: { names: ['nginr', 'nginx', 'Caddy'], tests: [
      ['Static file, 1 KB', [714, 398, 56], 'k', 'Handing out one small file, again and again.', 'Small files'],
      ['Static file with access log', [610, 382, 41], 'k'],
      ['Static file, 10,000 connections', [552, 316, 48], 'k', 'The same file with 10,000 visitors connected at the same time.', '10,000 visitors'],
      ['HTTPS, HTTP/1.1', [528, 295, 61], 'k'],
      ['HTTPS, HTTP/2', [1270, 459, 29], 'k', 'The way most browsers connect today. nginr filled the network of the machine before it ran out of power, so its real limit is higher.', 'HTTP/2'],
      ['HTTPS, HTTP/3', [741, 430, 32], 'k', 'The newest way to connect, switched on in all three.', 'HTTP/3'],
      ['New TLS connections', [18, 9.3, 7.5], 'k', 'Everybody comes for the first time and needs a fresh encrypted connection.', 'New visitors'],
      ['Reverse proxy', [280, 244, 31], 'k', 'Passing requests on to an app and the answers back. The closest race of all.', 'To an app'],
      ['Reverse proxy, HTTP/3', [271, 235, 17], 'k'],
      ['gzip JSON', [693, 47, 29], 'k', 'Not a fair fight, and good to know. nginr compresses a file once and keeps the result. The other two do it again for every visitor.', 'Compression'],
      ['Memory, idle', [42, 115, 45], 'MB'],
      ['Memory, HTTPS load', [46, 123, 68], 'MB'],
      ['Memory, 10,000 connections', [66, 120, 507], 'MB', 'What the whole server needs while it serves 10,000 visitors.', 'Memory'],
      ['Memory, HTTP/3 load', [79, 190, 142], 'MB'],
    ] },
    ai: { names: ['nginr', 'agentgateway', 'Bifrost', 'LiteLLM'], tests: [
      ['Short questions', [58, 19.1, 5.3, 1.7], 'k', 'Apps ask one short question after the other. The model answers at once, so all you see is the work of the gateway.', 'Questions'],
      ['Short questions, 256 at once', [66.5, 19.2, 5.1, 1.7], 'k', 'The same with 256 apps that ask at the same moment.', '256 at once'],
      ['Wait for the first word, 2,000 chats', [2.1, 21, 2623, 368], 'ms', 'How much a gateway adds until the first word is there. One chat in a hundred waits even longer.', '2,000 chats'],
      ['Long questions, 400 KB each', [3, 3.1, 0.67, 1], 'k', 'A whole book in every question. The two are level here, and nginr needs a little over half the CPU for it.', 'Long questions'],
      ['Memory', [30, 39, 780, 4500], 'MB', 'What each gateway needs while it answers short questions.', 'Memory'],
      ['Memory, long questions', [118, 125, 1110, 4730], 'MB'],
      ['CPU for one question', [0.06, 0.2, 0.72, 1.21], 'ms', 'How long the processor is busy with one question. What it does not need is left for your site.', 'CPU'],
    ] },
  };
  const num = (v, u) => {
    if (u === 'MB') return v >= 1000 ? `${(v / 1000).toFixed(1)} GB` : `${v} MB`;
    if (u === 'ms') return v >= 1000 ? `${(v / 1000).toFixed(1)} s` : `${v} ms`;
    return v >= 1000 ? `${(v / 1000).toFixed(2)}M` : v < 1 ? `${v * 1000}` : v < 20 ? `${v.toFixed(1)}k` : `${v}k`;
  };
  const ahead = ([, [a, b], u]) => {
    const r = u === 'k' ? a / b : b / a;
    return Math.abs(r - 1) < 0.05 ? 'level' : `${r >= 10 ? Math.round(r) : r < 1.2 ? r.toFixed(2) : r.toFixed(1)}x${u === 'k' ? '' : ' less'}`;
  };
  const race = $('[data-race]');
  const flip = to => {
    $$('[data-view]', race).forEach(v => { v.hidden = v.dataset.view !== to; });
    race.classList.toggle('all', to === 'table');
    press($$('[data-show]', race), $(`[data-show="${to}"]`, race));
  };
  const showTest = (names, t, b) => {
    const [title, all, unit, about] = t;
    const speed = unit === 'k';
    const top = Math.max(...all);
    press($$('[data-tests] button', race), b);
    $('[data-title]', race).textContent = title;
    $('[data-best]', race).textContent = speed ? 'Answers a second, longer is better' : 'Shorter is better';
    $('[data-about]', race).textContent = about;
    $$('.lane', race).forEach((r, i) => {
      const v = all[i];
      r.style.setProperty('--w', v / top);
      r.style.setProperty('--t', `${(0.55 * top / v).toFixed(2)}s`);
      r.classList.toggle('still', !speed);
      const s = $('span', r);
      s.textContent = num(v, unit);
      if (i) return;
      const e = document.createElement('em');
      const x = ahead(t);
      e.textContent = `${x}${x === 'level' ? ' with' : speed ? '' : ' than'} ${names[1]}`;
      s.append(e);
    });
  };
  const showSide = side => {
    const { names, tests } = RACES[side];
    race.classList.toggle('of-ai', side === 'ai');
    press($$('[data-side]', race), $(`[data-side="${side}"]`, race));
    $('[data-lanes]', race).innerHTML = names.map((n, i) => `<div class="lane${i ? '' : ' me'}" style="--w:0"><b>${n}</b><div class="track"><div class="beam"><i></i></div></div><span></span></div>`).join('');
    $('[data-heads]', race).innerHTML = `<tr><th>Test</th>${names.map((n, i) => `<th${i ? '' : ' class="me"'}>${n}</th>`).join('')}<th>vs ${names[1]}</th></tr>`;
    $('[data-rows]', race).innerHTML = tests.map(t => `<tr><td>${t[0]}</td>${t[1].map((v, i) => `<td${i ? '' : ' class="me"'}>${num(v, t[2])}</td>`).join('')}<td class="x">${ahead(t)}</td></tr>`).join('');
    $('[data-tests]', race).replaceChildren(...tests.filter(t => t[4]).map(t => {
      const b = document.createElement('button');
      b.type = 'button';
      b.textContent = t[4];
      b.addEventListener('click', () => { flip('chart'); showTest(names, t, b); });
      return b;
    }));
    // the beams grow from nothing
    race.getBoundingClientRect();
    showTest(names, tests[0], $('[data-tests] button', race));
  };
  $$('[data-side]', race).forEach(b => b.addEventListener('click', () => {
    race.classList.add('tried');
    if (b.getAttribute('aria-pressed') === 'false') showSide(b.dataset.side);
  }));
  $$('[data-show]', race).forEach(b => b.addEventListener('click', () => flip(b.dataset.show)));
  showSide('web');
  // the dots rest while nobody looks
  new IntersectionObserver(es => race.classList.toggle('run', es[es.length - 1].isIntersecting)).observe(race);

  /* ---------- config builder ---------- */
  $$('[data-glyph]').forEach(e => window.Iso.glyph(e, e.dataset.glyph));
  const form = $('[data-builder]');
  const out = $('[data-out]');
  const why = $('[data-why]');
  const wrong = $('[data-wrong]');
  const RULES = {
    domain: [/^(\*\.)?([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]*[a-z0-9])?$/i, 'A domain looks like example.com'],
    app: [/^[a-z0-9]([a-z0-9.-]*[a-z0-9])?:\d{1,5}$/i, 'An app address looks like localhost:3000'],
    root: [/^\/[\w./-]*$/, 'A folder starts with a slash, like /srv/www'],
  };
  // each line of the file in plain words
  const WHY = [
    [/protocols/, 'Lets browsers use HTTP/3, the newest way to connect, next to the older ones.'],
    [/servers/, 'Settings for the whole server, not only for this site.'],
    [/^www\./, 'Visitors who type www in front land here.'],
    [/redir/, 'Sends them on to your domain, to the same page.'],
    [/encode/, 'Compresses pages before they leave. Browsers unpack them by themselves.'],
    [/\bwaf\b/, 'The firewall. It refuses requests that look like known attacks.'],
    [/\bban\b/, 'Ten refused requests in a minute, and that visitor is locked out for an hour.'],
    [/rate_limit/, 'Each visitor may ask 100 times a second, with room for 50 more.'],
    [/Strict-Transport/, 'Tells browsers to use only the private connection for a year.'],
    [/nosniff/, 'Tells browsers not to guess what kind of file they got.'],
    [/X-Frame/, 'Nobody can show your site inside theirs.'],
    [/^header/, 'Notes for the browser that go along with every page.'],
    [/^log/, 'Writes a line for every request.'],
    [/lb_policy/, 'A new visitor goes to the copy that is least busy.'],
    [/health_uri/, 'Asks /health on the app every 10 seconds. An app that does not answer gets no visitors.'],
    [/^ai$/, 'One address for all your models. Add them with nginr ai add anthropic, and generate a key with nginr ai key web.'],
    [/^ui$/, 'The page to manage nginr in your browser. It needs the plugin first, with sudo nginr add ui.'],
    [/^admin\./, 'A name of its own for the page where you manage nginr.'],
    [/reverse_proxy app1/, 'Your three copies. Put their real addresses here.'],
    [/reverse_proxy/, 'Passes visitors on to your app.'],
    [/handle \/api/, 'Everything under /api goes to the app.'],
    [/^handle/, 'All other addresses get your pages.'],
    [/^root/, 'The folder with your pages.'],
    [/try_files/, 'If there is no such page, show the front page.'],
    [/file_server/, 'Hands out the files in the folder.'],
    [/\{$/, 'Your domain. HTTPS switches on by itself because the name is here.'],
    [/^\}/, 'The end of this part.'],
  ];
  const explain = l => { const t = l.trim(); return t === '{' ? 'Settings for the whole server start here.' : (WHY.find(w => w[0].test(t)) || ['', ''])[1]; };
  const HINT = 'Point at a line, or tap it, to read what it does.';

  // the way of a visitor: in on the far lane, back on the near one
  const road = $('[data-road]');
  let R = null;
  let had = null;
  const drawRoad = (kind, on) => {
    const s = R = window.Iso(road, 20);
    const I = window.Iso.ICONS;
    const inn = [['www', 'www'], ['ban', 'locked out?'], ['waf', 'attack?'], ['limit', 'too fast?']].filter(g => on.has(g[0]));
    const off = [['log', 'written down'], ['headers', 'safer browsing'], ['compress', 'lighter']].filter(g => on.has(g[0]));
    const END = 14;
    const IN = 1;
    const OUT = 4.8;
    s.block(-5.6, -1, -0.6, 23, 7.8, 0.6, 'ground');
    s.face(null, 'street', [[-1.6, 0, 0], [END, 0, 0], [END, 2, 0], [-1.6, 2, 0]]);
    s.face(null, 'street', [[-1.6, 3.8, 0], [END, 3.8, 0], [END, 5.8, 0], [-1.6, 5.8, 0]]);
    for (let x = -1; x < END - 0.6; x += 1.3) [IN, OUT].forEach(y => s.face(null, 'dash', [[x, y - 0.05, 0], [x + 0.6, y - 0.05, 0], [x + 0.6, y + 0.05, 0], [x, y + 0.05, 0]]));

    // where the visitor wants to go
    s.apps = [];
    const pages = y => { const g = s.group('pages'); [0, 0.62, 1.24].forEach((z, i) => s.block(END, y, z, 2.3, 2.5, 0.34, i === 2 ? 'open' : 'warm', g)); [0.5, 1, 1.5].forEach((d, i) => s.face(g, 'line3', [[END + 1.9 - d, y + 0.35, 1.59], [END + 2.05 - d, y + 0.35, 1.59], [END + 2.05 - d, y + [2.1, 1.7, 1.3][i], 1.59], [END + 1.9 - d, y + [2.1, 1.7, 1.3][i], 1.59]])); return g; };
    if (kind === 'share') s.apps = [-0.7, 2, 4.7].map(y => s.rack(END, y, 1.7, 1.9, 2.5));
    if (kind === 'files') s.apps = [pages(1.7)];
    if (kind === 'ai') s.apps = [-0.9, 1.9, 4.7].map(y => { const g = s.group('mind'); s.block(END, y, 0, 2.2, 2.1, 0.9, '', g); const c = s.group('core'); g.append(c); s.block(END + 0.5, y + 0.45, 0.9, 1.2, 1.2, 0.8, '', c); return g; });
    if (kind === 'app') s.apps = [s.rack(END, 1.3, 2.4, 3.2, 3)];
    if (kind === 'both') s.apps = [s.rack(END, -0.5, 2.1, 2.5, 2.7), pages(3.5)];
    if (on.has('health') && kind !== 'files' && kind !== 'ai') s.tag([END + 1, 0.6, 3.1], 'checked', 'middle', -30);

    // the gates, the far ones first
    const lane = (list, y, up) => {
      const to = s.group();
      const gap = Math.min(3.5, (END - 4) / Math.max(1, list.length));
      const gates = list.map((g, i) => [g, up ? 3.6 + i * gap : END - 2.6 - (list.length - 1 - i) * gap]).reverse().map(([g, x]) => {
        const e = s.gate(x, y, 2, 2, 'iron', `door ${had && !had.has(g[0]) ? 'new' : ''}`);
        s.block(x, y + 0.35, 2.35, 0.22, 1.3, 1.3, 'lit', e);
        s.sign(e, x - 0.02, y + 0.5, 2.5, 1, I[g[0]]);
        to.append(e);
        return { name: g[0], x, e, text: g[1] };
      });
      return { to, gates };
    };
    s.in = lane(inn, 0, true);
    s.off = lane(off, 3.8, false);
    s.lock = s.group('door');
    s.block(1, -0.3, 0, 0.4, 0.4, 2.4, 'iron', s.lock);
    s.block(1, 5.7, 0, 0.4, 0.4, 2.4, 'iron', s.lock);
    s.block(1, -0.3, 2.4, 0.4, 6.4, 0.4, 'iron', s.lock);
    s.block(1, 2.1, 2.8, 0.22, 1.6, 1.6, 'lit', s.lock);
    s.sign(s.lock, 0.98, 2.3, 3, 1.2, I.lock);
    s.front = s.group();
    s.laptop(-4.6, 1.6, s.front);
    // a phone has room for a few names, the signs say the rest
    const named = l => (road.clientWidth < 430 && inn.length + off.length > 2 ? [] : l.gates);
    named(s.in).forEach(g => s.tag([g.x, 0.35, 3.65], g.text, 'end', 0));
    named(s.off).forEach(g => s.tag([g.x, 5.8, 0], g.text, 'middle', 34));
    s.tag([1, 2.1, 4.4], 'private, HTTPS', 'end', -2);
    s.tag([-4.6, 4.2, 0], kind === 'ai' ? 'your apps' : on.has('h3') ? 'visitor, HTTP/3 too' : 'visitor', 'middle', 28);
    s.layer = l => x => {
      if (x < 1) return [s.front];
      const next = l.gates.find(g => g.x < x);
      return [l.to, next ? next.e : null];
    };
    s.way = [[-2.4, IN, 0.05], [END - 0.3, IN, 0.05]];
    s.home = [[END - 0.3, OUT, 0.05], [-2.4, OUT, 0.05]];
    s.fit(6);
    had = new Set(on);
  };
  whileSeen(road, async () => {
    const s = R;
    const lit = e => s.flash(e, 'on', 420);
    // sealed on the open road, open inside nginr, sealed again on the way back
    await s.parcel(s.way, { v: 6.5, layer: s.layer(s.in), at: [[1, g => { g.tone('open'); lit(s.lock); }], ...[...s.in.gates].reverse().map(d => [d.x, () => lit(d.e)])] });
    if (s !== R) return;
    s.apps.forEach(a => s.flash(a, 'on', 600));
    await rest(350);
    if (s !== R) return;
    await s.parcel(s.home, { v: 6.5, tone: 'open', size: 1.7, layer: s.layer(s.off), at: [...s.off.gates.map(d => [d.x, g => { lit(d.e); if (d.name === 'compress') g.size = 0.85; }]), [1.4, g => { g.tone('lit'); lit(s.lock); }]] });
    await rest(300);
  });

  let before = [];
  let last = '';
  const build = () => {
    const kind = form.elements.kind.value;
    $$('[data-for]', form).forEach(e => { e.hidden = !e.dataset.for.split(' ').includes(kind); });
    const bad = Object.keys(RULES).filter(k => {
      const el = form.elements[k];
      const no = !el.closest('label').hidden && !RULES[k][0].test(el.value.trim());
      el.setAttribute('aria-invalid', String(no));
      return no;
    });
    if (bad.length) form.elements[bad[0]].closest('.input').after(wrong);
    wrong.textContent = bad.length ? RULES[bad[0]][1] : '';
    wrong.hidden = !bad.length;
    const extras = $$('.extras input:checked', form).filter(e => !e.closest('label').hidden).map(e => e.value);
    const now = kind + extras;
    if (now !== last) { drawRoad(kind, new Set(extras)); last = now; }
    if (bad.length) return;
    const text = globalThis.nginrfile({
      kind,
      domain: form.elements.domain.value.trim(),
      app: form.elements.app.value.trim(),
      root: form.elements.root.value.trim(),
      extras,
    });
    const lines = text.split('\n');
    out.textContent = '';
    let fresh = '';
    lines.forEach(l => {
      const s = document.createElement('span');
      const isNew = before.length && l.trim() && !before.includes(l);
      if (isNew && !fresh && !/^\s*[{}]/.test(l)) fresh = explain(l);
      s.className = 'ln' + (isNew ? ' fresh' : '');
      s.dataset.why = l.trim() ? explain(l) : '';
      paint(l, s);
      s.append('\n');
      out.append(s);
    });
    why.textContent = fresh || HINT;
    before = lines;
  };
  ['pointerover', 'click'].forEach(e => out.addEventListener(e, ev => {
    const l = ev.target.closest('.ln');
    if (!l || !l.dataset.why) return;
    $$('.ln.on', out).forEach(o => o.classList.remove('on'));
    l.classList.add('on');
    why.textContent = l.dataset.why;
  }));
  form.addEventListener('input', build);
  form.addEventListener('submit', e => e.preventDefault());
  const file = () => out.textContent.trimEnd() + '\n';
  const done = (b, text) => { const old = b.textContent; b.textContent = text; b.classList.add('done'); setTimeout(() => { b.textContent = old; b.classList.remove('done'); }, 1400); };
  $('[data-take]').addEventListener('click', e => {
    e.stopPropagation();
    navigator.clipboard?.writeText(file()).then(() => done(e.target, 'Copied'));
  });
  $('[data-save]').addEventListener('click', e => {
    e.stopPropagation();
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([file()], { type: 'application/octet-stream' }));
    a.download = 'Nginrfile';
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  });
  build();

  /* ---------- the wire ---------- */
  const wire = $('[data-wire]');
  const main = $('main');
  const [base, lit] = $$('path', wire);
  const bead = $('[data-bead]');
  let len = 0;
  let ys = [];
  const lay = () => {
    const W = main.clientWidth;
    const box = main.getBoundingClientRect();
    const secs = $$('.sec', main).map(e => { const r = e.getBoundingClientRect(); return [r.top - box.top, r.bottom - box.top]; });
    const inner = Math.min(W, 1120);
    const side = Math.max(9, (W - inner) / 2 - 34);
    const L = side;
    const Rr = W - side;
    const r = Math.min(46, W / 12);
    let d = `M${W / 2} ${secs[0][0] - 6}`;
    let x = W / 2;
    secs.forEach(([top], i) => {
      const y = top + 26;
      const to = i === secs.length - 1 ? W / 2 : i % 2 ? L : Rr;
      const k = Math.sign(to - x) || 1;
      const q = Math.min(r, Math.abs(to - x) / 2);
      d += ` V${y - q} Q${x} ${y} ${x + k * q} ${y} H${to - k * q} Q${to} ${y} ${to} ${y + q}`;
      x = to;
    });
    d += ` V${secs[secs.length - 1][0] + 30 + r}`;
    base.setAttribute('d', d);
    lit.setAttribute('d', d);
    len = lit.getTotalLength();
    was = null;
    lit.style.strokeDasharray = len;
    // the length at which the wire has reached a height
    ys = [];
    for (let i = 0; i <= 400; i++) ys.push(lit.getPointAtLength(len * i / 400).y);
    glow();
  };
  let moving = 0;
  let was = null;
  let gap = 0;
  // Going down, the bead stands still on the screen while the page moves behind it. Where the
  // wire runs sideways it has more way to go than the page, and glides after it.
  const glow = () => {
    if (!len) return;
    const top = main.getBoundingClientRect().top;
    const want = innerHeight * 0.62 - top;
    let i = ys.findIndex(y => y > want);
    if (i < 0) i = 400;
    const to = i ? len * (i - (i < 400 ? (ys[i] - want) / (ys[i] - ys[i - 1] || 1) : 0)) / 400 : 0;
    if (was) gap += (to - was[0]) - (want - was[1]);
    was = [to, want];
    gap = calm || !i || i === 400 ? 0 : gap * 0.86;
    if (Math.abs(gap) < 0.5) gap = 0;
    const shown = Math.min(len, Math.max(0, to - gap));
    lit.style.strokeDashoffset = len - shown;
    const p = lit.getPointAtLength(shown);
    const near = Math.abs(p.y - want) < 3;
    bead.style.transform = `translate(${p.x}px, ${near ? innerHeight * 0.62 : p.y + top}px)`;
    bead.classList.toggle('down', near && [-80, 80].every(d => Math.abs(lit.getPointAtLength(shown + d).x - p.x) < 0.1 && shown + d > 0 && shown + d < len));
    moving = gap ? requestAnimationFrame(glow) : 0;
  };
  addEventListener('scroll', () => { if (!moving) moving = requestAnimationFrame(glow); }, { passive: true });
  new ResizeObserver(lay).observe(main);
})();
