(() => {
  const stage = document.querySelector('[data-stage]');
  if (!stage || !window.Machine) return;
  const small = matchMedia('(max-width: 900px)');
  const Y = -0.76;
  // where the camera goes, and what the scene is about
  const SCENES = {
    map: { view: { yaw: Y, pitch: 0.58, at: [0.8, 1.2, 0], span: 42 }, set: { mode: '', ambient: true }, say: 'Drag to turn the machine. Press a name to learn what it does.' },
    lanes: { view: { yaw: Y, pitch: 0.5, at: [-0.4, 1.4, 1.2], span: 30 }, set: { mode: 'lanes', focus: 2 }, say: 'Below is the short way. Upstairs are the extra steps.' },
    memory: { view: { yaw: Y, pitch: 0.66, at: [-2.4, 4.4, 0], span: 21 }, set: { mode: 'memory', focus: 3 }, say: 'Each small pin is a visitor who is connected but quiet.' },
    files: { view: { yaw: Y, pitch: 0.68, at: [-3, 4, 0], span: 20 }, set: { mode: 'files', focus: 3 }, say: 'The same file, packed in up to four ways. Browsers choose the one they like.' },
    proxy: { view: { yaw: -0.66, pitch: 0.6, at: [4.8, 0.6, 0], span: 31 }, set: { mode: 'proxy', focus: 1 }, say: 'Three copies of an app. They take turns.' },
    ai: { view: { yaw: -0.7, pitch: 0.6, at: [2.8, 4.6, 0], span: 35 }, set: { mode: 'ai', focus: 2 }, say: 'Blue is AI. Your apps ask on the left, the models are on the right.' },
    limits: { view: { yaw: Y, pitch: 0.6, at: [0.6, 1, 0], span: 41 }, set: { mode: 'limits', focus: 1 }, say: 'The ring shows how much patience is left.' },
    reload: { view: { yaw: -0.52, pitch: 0.7, at: [-1, 2.2, 0.6], span: 25 }, set: { mode: 'reload' }, say: 'The small tile on each worker shows which settings it uses.' },
  };
  const fit = v => ({ ...v, tall: 0.62, put: small.matches ? [0.5, 0.56] : [0.5, 0.5], span: small.matches ? v.span * 0.97 : v.span });
  const m = window.Machine(stage, fit(SCENES.map.view), { ai: true });
  m.names = ['Claude', 'GPT', 'Your own model'];

  /* ---------- names on the parts ---------- */
  const { LANES, APPS, MODELS, COLS, CLIENT_X, DECK } = m.at;
  const all = ['', 'limits'];
  m.tag('askers', [CLIENT_X, 7, 0], 'apps that use AI', { in: ['', 'ai'], side: 'down', say: 'Your chat, your editor or anything else that talks to an AI.' }).e.classList.add('ai');
  const minds = MODELS.map((y, i) => m.tag('m' + i, [16.6, y, 0.4], ['Claude', 'GPT', 'own model'][i], { in: ['', 'ai'], side: 'right' }));
  minds.forEach(t => t.e.classList.add('ai'));
  m.tag('clients', [CLIENT_X, -9.2, 0], 'visitors', { in: [...all, 'lanes'], say: 'Everybody who opens your site, with any browser.' });
  m.tag('kernel', [-10.7, LANES[0] - 1.6, 2.9], 'front door', { in: all, side: 'up', say: 'The operating system. On Linux it leads each visitor to the worker on the processor core where their data arrives.' });
  m.tag('loop', [-5.8, LANES[0] - 1, 1.8], 'worker', { in: [''], side: 'up', say: 'There is one worker for each processor core. It looks after thousands of visitors by helping whoever is ready.' });
  m.tag('cache', [-1, LANES[0] - 1.1, 0.5], 'ready files', { in: [''], side: 'up extra', say: 'Files that were asked for before, packed and ready. Each worker has a shelf of its own.' });
  m.tag('flag', [2.45, LANES[0] - 0.6, 0.6], 'settings', { in: [''], side: 'up extra', say: 'Each worker always has the current settings at hand.' });
  m.tag('pool', [6.2, LANES[0] - 1.3, 0.8], 'lines to apps', { in: [''], side: 'up extra', say: 'Open lines to your apps. Keeping them open saves dialing again.' });
  m.tag('main', [-7, 9.3, 0], 'office', { in: [''], side: 'down', say: 'Loads your settings and renews certificates. It never holds up a visitor.' });
  m.tag('nf', [-2.6, 9.3, 0], 'Nginrfile', { in: [''], side: 'down', say: 'Your settings, in one short file.' });
  m.tag('log', [5.8, 9.3, 0], 'visitor log', { in: [''], side: 'down', say: 'Collects notes from all workers and writes them down ten times a second, so nobody waits for the disk.' });
  m.tag('disk', [-1, -10.6, 1], 'disk', { in: [''], side: 'up', say: 'Your files. nginr looks here when a file is not on the shelf, and checks for changes at most once a second.' });
  ['firewall', 'new address', 'too fast?', 'login', 'saved answers'].forEach((n, i) => m.tag('d' + i, [-2.6 + i * 1.7, LANES[2] - 1, DECK + 1.05], n, { in: ['lanes'], side: 'up extra' }));
  m.tag('l2', [-0.9, LANES[2] + 1.5, 0.2], 'short way', { in: ['lanes'], side: 'down' });
  m.tag('mp', [-0.7, LANES[3] + 1.5, 0.2], 'quiet visitors, about 2 KB each', { in: ['memory'], side: 'down' });
  m.tag('mb', [5.6, LANES[3] - 1.6, 0.9], 'notepads to lend', { in: ['memory'], side: 'up' });
  const forms = ['as it is', 'gzip', 'zstd', 'br'].map((n, i) => m.tag('f' + i, [COLS[i], LANES[3] - 1.05, 0.5], n, { in: ['files'], side: 'up' }));
  const count = [0, 0, 0];
  const apps = APPS.map((y, i) => m.tag('a' + i, [16.9, y, 0.4], `app ${i + 1}`, { in: ['', 'lanes', 'proxy', 'limits'], side: 'right' }));
  const v = [m.tag('v1', [-2.65, 9.2, 0], '', { in: ['reload'], side: 'down' }), m.tag('v2', [0.05, 9.2, 0], '', { in: ['reload'], side: 'down' })];
  LANES.forEach((y, i) => m.tag('w' + i, [-7.2, y + 1, 1.3], `worker ${i + 1}`, { in: ['reload'], side: 'left' }));
  m.onversion = (n, text) => { v[n - 1].e.textContent = text; };
  const paint = () => {
    apps.forEach((t, i) => {
      const off = !m.up[i];
      const out = m.skipped(i);
      t.e.classList.toggle('bad', off);
      t.e.textContent = `app ${i + 1}` + (now === 'proxy' ? (out ? ' left out' : off ? ' broken' : `, ${count[i]}`) : '');
    });
    forms.forEach((t, i) => { t.e.style.opacity = m.made[i] ? 1 : 0.6; });
  };
  m.served = k => { count[k]++; paint(); };
  m.onskip = () => { paint(); setTimeout(paint, 10100); };

  /* ---------- buttons ---------- */
  const QUIET = [
    ['gate', 'A visitor knocks and then says nothing.', 'After 10 seconds nginr hangs up.'],
    ['loop', 'A visitor stops in the middle of a sentence. An old trick to keep a server busy.', 'After 30 seconds nginr hangs up, even if a letter trickles in now and then.'],
    ['loop', 'A visitor sends a file and stops halfway.', 'After 60 seconds without progress nginr hangs up. Slow is fine, silent is not.'],
    ['app', 'The app took the question and says nothing.', 'After 5 minutes of silence nginr tells the visitor that the app did not answer.', true],
    ['client', 'The answer is there, but the visitor does not take it.', 'After 30 seconds nginr hangs up.'],
    ['loop', 'Everything is answered and nobody asks for more.', 'After 2 minutes nginr closes the line. Browsers open a new one when they need it.'],
  ];
  let now = 'map';
  let busy = false;
  let turn = 0;
  const acts = {
    file: () => m.file({ say: true, w: m.focus >= 0 ? m.focus : undefined }),
    proxy: () => m.proxy({ say: true, w: m.focus >= 0 ? m.focus : undefined }),
    full: () => m.full(),
    burst: () => {
      m.say('Forty visitors at once. Each worker takes a share and none waits for another.');
      for (let i = 0; i < 40; i++) setTimeout(() => { if (now === 'map') (i % 3 ? m.file : m.proxy)({ w: i % 4, c: i % 5 }); }, i * 35);
      return m.wait(1800);
    },
    dozen: () => {
      m.say('Twelve visitors, shared between the apps that work.');
      for (let i = 0; i < 12; i++) setTimeout(() => { if (now === 'proxy') m.proxy({ w: 1, c: i % 5 }); }, i * 160);
      return m.wait(2400);
    },
    ask: () => m.ask({ say: true, w: m.focus >= 0 ? m.focus : undefined }),
    wake: () => m.wake(),
    wake3: () => { [0, 500, 1000].forEach(t => setTimeout(() => { if (now === 'memory') m.wake(); }, t)); return m.wait(4500); },
    reload: () => m.reload(false),
    bad: () => m.reload(true),
  };
  [0, 1, 2, 3].forEach(i => { acts['f' + i] = async () => { await m.form(i); paint(); }; });
  QUIET.forEach((q, i) => { acts['s' + i] = () => m.stall(...q); });
  const downs = document.querySelector('[data-act="down"]');
  const stopped = off => {
    m.up[1] = !off;
    downs.setAttribute('aria-pressed', String(off));
    downs.textContent = off ? 'Repair app 2' : 'Break app 2';
    paint();
  };
  const hush = document.querySelector('[data-act="hush"]');
  const asleep = off => {
    m.awake[0] = !off;
    hush.setAttribute('aria-pressed', String(off));
    hush.textContent = off ? 'Wake Claude up' : 'Take Claude down';
    minds[0].e.classList.toggle('bad', off);
  };
  document.querySelectorAll('[data-act]').forEach(b => b.addEventListener('click', async () => {
    const what = b.dataset.act;
    const scene = b.closest('[data-step]').id;
    if (scene !== now) enter(scene);
    if (what === 'hush') {
      asleep(m.awake[0]);
      m.say(m.awake[0] ? 'Claude is back. nginr asks it again once its 10 seconds are over.' : 'Claude is down. Ask something and see who answers.');
      return;
    }
    if (what !== 'down') b.parentElement.querySelectorAll('.btn').forEach(o => o.classList.toggle('plain', o !== b));
    if (what === 'down') {
      stopped(m.up[1]);
      m.say(m.up[1] ? 'App 2 works again. nginr tries it once its 10 seconds outside are over.' : 'App 2 is broken. nginr does not know yet. Send a visitor or two and watch.');
      return;
    }
    // a new choice may cut a wait short, everything else ends first
    if (busy && scene !== 'limits') return;
    if (scene === 'limits') show(scene);
    busy = true;
    const mine = ++turn;
    await acts[what]();
    if (mine === turn) busy = false;
  }));

  /* ---------- chapters ---------- */
  const steps = [...document.querySelectorAll('[data-step]')];
  const links = [...document.querySelectorAll('.dots a')];
  function show(id) {
    const s = SCENES[id];
    m.view = fit(s.view);
    m.set(s.set);
    m.say(s.say);
  }
  function enter(id) {
    now = id;
    busy = false;
    turn++;
    show(id);
    stopped(false);
    asleep(false);
    count.fill(0);
    paint();
    links.forEach(a => a.toggleAttribute('aria-current', a.hash === '#' + id));
    if (id === 'reload') { const version = m.version(); m.onversion(version, 'in use'); m.onversion(3 - version, 'new file'); }
  }
  const seen = () => {
    const mark = small.matches ? innerHeight * 0.78 : innerHeight * 0.5;
    let id = steps[0].id;
    steps.forEach(s => { if (s.getBoundingClientRect().top < mark) id = s.id; });
    if (id !== now) enter(id);
  };
  let due = 0;
  addEventListener('scroll', () => { if (!due) due = requestAnimationFrame(() => { due = 0; seen(); }); }, { passive: true });
  small.addEventListener('change', () => show(now));
  document.querySelector('[data-home]').addEventListener('click', () => m.home());
  enter('map');
  seen();

  /* ---------- more to know: one question at a time ---------- */
  document.querySelectorAll('.facts').forEach(dl => {
    const box = document.createElement('p');
    box.className = 'fact';
    box.setAttribute('aria-live', 'polite');
    const row = document.createElement('div');
    row.className = 'chips';
    [...dl.children].forEach(d => {
      const b = document.createElement('button');
      b.type = 'button';
      b.innerHTML = d.querySelector('dt').innerHTML;
      b.setAttribute('aria-pressed', 'false');
      b.addEventListener('click', () => {
        const on = b.getAttribute('aria-pressed') !== 'true';
        row.querySelectorAll('button').forEach(o => o.setAttribute('aria-pressed', 'false'));
        b.setAttribute('aria-pressed', String(on));
        box.innerHTML = on ? d.querySelector('dd').innerHTML : '';
      });
      row.append(b);
    });
    // four at a time, the rest on request
    const rest = [...row.children].slice(4);
    if (rest.length > 1) {
      rest.forEach(e => { e.hidden = true; });
      const all = document.createElement('button');
      all.type = 'button';
      all.textContent = `${rest.length} more`;
      all.addEventListener('click', () => { rest.forEach(e => { e.hidden = false; }); all.remove(); });
      row.append(all);
    }
    dl.replaceWith(row, box);
  });

  /* ---------- nginx and nginr side by side ---------- */
  const SIDE = {
    'You change the settings': ['Starts new workers. The old ones finish their visitors and leave.', 'Keeps its workers and hands them the new settings.', ''],
    'A visitor arrives': ['The workers share one door, or get one each if you ask for it.', 'Each worker has a door of its own, on the core where the data arrives.', ''],
    'An easy request comes in': ['Takes the same way as every other request.', 'Takes a short way made for files and apps.', ''],
    'Something crashes': ['A supervisor starts a new worker. The other workers go on.', 'All of nginr stops, and systemd or Docker has to start it again.', 'nginx'],
  };
  const pickRow = document.querySelector('[data-side]');
  const [a, b] = document.querySelectorAll('[data-who]');
  Object.entries(SIDE).forEach(([name, t], i) => {
    const e = document.createElement('button');
    e.type = 'button';
    e.textContent = name;
    const show = () => {
      pickRow.querySelectorAll('button').forEach(o => o.setAttribute('aria-pressed', String(o === e)));
      a.querySelector('p').textContent = t[0];
      b.querySelector('p').textContent = t[1];
      a.classList.toggle('best', t[2] === 'nginx');
      a.querySelector('span').textContent = t[2] === 'nginx' ? 'does this better' : '';
    };
    e.addEventListener('click', show);
    pickRow.append(e);
    if (!i) show();
  });
  document.querySelectorAll('[data-glyph]').forEach(e => window.Iso.glyph(e, e.dataset.glyph));
})();
