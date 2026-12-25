// The AI part of the home page: one app, nginr and three models that can break.
(() => {
  const $ = (s, e = document) => e.querySelector(s);
  const $$ = (s, e = document) => [...e.querySelectorAll(s)];
  const calm = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const rest = ms => new Promise(r => setTimeout(r, calm ? Math.min(ms, 250) : ms));

  /* ---------- the desk ---------- */
  const desk = $('[data-desk]');
  const svg = $('.pic', desk);
  // what each of them speaks, as in docs/ai.md
  const MINDS = [
    { name: 'Claude', speaks: ['Anthropic'], up: true },
    { name: 'GPT', speaks: ['OpenAI'], up: true },
    { name: 'your own model', speaks: ['OpenAI', 'Anthropic'], up: true },
  ];
  const trail = $('[data-trail]', desk);
  const ask = $('[data-ask]', desk);
  let lang = 'OpenAI';
  let s;
  let front;
  let mid;
  const YS = [-4, 1, 6];
  const HUB = [0.6, 2, 0.3];
  const road = i => [HUB, [5, 2, 0.3], [5, YS[i] + 1, 0.3], [9, YS[i] + 1, 0.3]];
  const draw = () => {
    s = window.Iso(svg, 20);
    s.path([[-8.6, 2, 0], [0, 2, 0]]);
    YS.forEach((y, i) => { MINDS[i].way = s.path(road(i).map(q => [q[0], q[1], 0])); });
    YS.forEach((y, i) => {
      const m = MINDS[i];
      m.g = s.group('mind push');
      s.block(9, y, 0, 2.4, 2.2, 1, '', m.g);
      const core = s.group('core');
      m.g.append(core);
      s.block(9.6, y + 0.5, 1, 1.2, 1.2, 0.8, '', core);
      m.tag = s.tag([11.6, y + 1.1, 1.2], m.name, 'start', 0);
      const flip = () => {
        m.up = !m.up;
        paint();
        told([[m.up ? `${m.name} is back` : `${m.name} is down`, m.up ? 'It is asked again when its turn comes.' : 'Now ask something and see who answers.']]);
      };
      m.g.setAttribute('role', 'button');
      m.g.setAttribute('tabindex', '0');
      m.g.addEventListener('click', flip);
      m.g.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); flip(); } });
    });
    mid = s.group();
    const hub = s.group('hub');
    s.block(-1, 0.4, 0, 3.2, 3.2, 1.9, 'lit', hub);
    s.sign(hub, -1.02, 1.15, 0.25, 1.4, './assets/logo-sign.svg');
    s.tag([0.6, 3.6, 0], 'nginr', 'middle', 26);
    s.hub = hub;
    front = s.group();
    s.laptop(-10.4, 0.7, front);
    s.tag([-9.6, 3.4, 0], 'your app', 'middle', 26);
    s.fit(6);
    paint();
  };
  function paint() {
    MINDS.forEach(m => {
      m.g.setAttribute('class', `mind push ${m.up ? '' : 'off'}`);
      m.g.setAttribute('aria-label', `${m.up ? 'Break' : 'Repair'} ${m.name}`);
      m.tag.words.textContent = m.up ? m.name : `${m.name.replace('your own', 'own')}, down`;
      m.way.classList.toggle('off-way', !m.up);
    });
  }
  const START = [
    ['The key is checked', 'Without one nobody gets in.'],
    ['A model is picked', 'In the order you wrote down.'],
    ['Translated if needed', 'So any app can use any model.'],
    ['The answer comes', 'Word by word.'],
  ];
  // the steps so far, the last one is the one that happens now
  function told(list) {
    const all = [...list, ...START.slice(list.length)].slice(-Math.max(4, list.length));
    trail.replaceChildren(...all.map(([b, t, bad], i) => {
      const li = document.createElement('li');
      const h = document.createElement('b');
      h.textContent = b;
      li.append(h, t);
      li.className = `${i < list.length - 1 ? 'was' : i === list.length - 1 ? 'on' : ''} ${bad ? 'bad' : ''}`;
      return li;
    }));
  }
  const run = async () => {
    const list = [];
    const say = (...t) => { list.push(t); told(list.length > 4 ? list.slice(-4) : list); };
    await s.parcel([[-8.4, 2, 0.1], [-1.1, 2, 0.1]], { v: 8, tone: 'open', layer: () => [front] });
    s.flash(s.hub, 'on', 500);
    say('The key is checked', 'This app may ask. The real key goes in now.');
    await rest(1200);
    const down = [];
    const m = MINDS.find(x => { if (!x.up) down.push(x); return x.up; });
    for (const d of down) {
      const i = MINDS.indexOf(d);
      await s.parcel(road(i), { v: 11, tone: 'frost', layer: () => [mid] });
      await s.run(road(i).reverse(), { v: 13, tone: 'evil', under: s.hub });
      say(`No answer from ${d.name}`, 'Left alone for 10 seconds, the next one is asked.', true);
      await rest(1000);
    }
    if (!m) {
      say('Nobody is left', 'Your app gets an error. Click a model to repair it.', true);
      await s.run([HUB, [-8.6, 2, 0]], { v: 13, tone: 'evil' });
      return;
    }
    const i = MINDS.indexOf(m);
    const same = m.speaks.includes(lang);
    say(`${m.name[0].toUpperCase()}${m.name.slice(1)} is asked`, down.length ? 'Your app noticed nothing.' : 'It is the first on your list.');
    await s.parcel(road(i), { v: 9, tone: same ? 'open' : 'frost', layer: () => [mid] });
    s.flash(m.g, 'on', 1800);
    say(same ? 'No translation needed' : `${lang} to ${m.speaks[0]}`, same ? 'Both speak the same, so it goes through as it is.' : 'They speak differently, so nginr translates both ways.');
    await rest(500);
    const word = async n => {
      await rest(n * 170);
      await s.run(road(i).reverse(), { v: 13, tone: 'ans', under: s.hub });
      if (!n) say('The answer comes', 'Word by word, straight to your app.');
      await s.run([HUB, [-8.6, 2, 0]], { v: 13, tone: 'ans', under: s.hub });
    };
    await Promise.all(Array.from({ length: calm ? 1 : 7 }, (_, n) => word(n)));
  };
  ask.addEventListener('click', async () => {
    if (ask.disabled) return;
    ask.disabled = true;
    ask.textContent = 'Asking';
    told([]);
    await run();
    ask.disabled = false;
    ask.textContent = 'Ask again';
  });
  $$('[data-lang]', desk).forEach(b => b.addEventListener('click', () => {
    lang = b.dataset.lang;
    $$('[data-lang]', desk).forEach(o => o.setAttribute('aria-pressed', String(o === b)));
  }));
  draw();
  told([]);
  // the first question asks itself
  if (!calm) {
    const io = new IntersectionObserver(es => { if (es.some(e => e.isIntersecting)) { io.disconnect(); ask.click(); } }, { threshold: 0.7 });
    io.observe(svg);
  }

  /* ---------- the key ---------- */
  {
    const c = $('[data-swap]');
    const p = $('[data-lines]', c);
    const b = $('.btn', c);
    const SENT = [['to ', 'ai.example.com'], ['key ', 'nginr-7f3a…', 'mark'], ['cookie ', 'session=81c…'], ['ask ', 'What is a proxy?']];
    const GOT = [['to ', 'api.anthropic.com'], ['key ', 'the real one', 'mark'], ['ask ', 'What is a proxy?']];
    let out = false;
    const show = () => {
      p.replaceChildren(...(out ? GOT : SENT).map(([k, v, tag]) => {
        const l = document.createElement('span');
        l.append(k);
        const e = document.createElement(tag || 'b');
        if (tag && out) e.className = 'real';
        e.textContent = v;
        l.append(e);
        return l;
      }));
      b.textContent = out ? 'See what your app sends' : 'See what Claude gets';
    };
    b.addEventListener('click', () => { out = !out; show(); });
    show();
  }

  /* ---------- the limit ---------- */
  {
    const c = $('[data-tank]');
    const tank = $('.tank', c);
    const used = $('[data-used]', c);
    const b = $('.btn', c);
    const cells = Array.from({ length: 10 }, () => tank.appendChild(document.createElement('i')));
    let n = 0;
    const show = () => {
      cells.forEach((e, i) => e.classList.toggle('full', i < n));
      tank.classList.toggle('over', n > 10);
      used.textContent = n > 10 ? 'Stopped until midnight UTC. Other apps go on.' : `${n === 10 ? '1M' : n ? `${n}00k` : '0'} of 1M tokens today`;
      b.textContent = n > 10 ? 'Next day' : 'Ask a long question';
    };
    b.addEventListener('click', () => { n = n > 10 ? 0 : n >= 10 ? 11 : Math.min(10, n + 2); show(); });
    show();
  }
})();
