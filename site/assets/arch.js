(() => {
  const calm = matchMedia('(prefers-reduced-motion: reduce)').matches;

  // looping figures only run while they are on screen
  const cores = document.querySelector('.cores');
  if (cores && 'IntersectionObserver' in window) {
    new IntersectionObserver(es => es.forEach(e => cores.classList.toggle('run', e.isIntersecting)))
      .observe(cores);
  } else if (cores) {
    cores.classList.add('run');
  }

  // life of a request
  const CASES = {
    file: {
      lane: 'fast',
      steps: ['accept', 'tls', 'parse', 'route', 'work', 'write'],
      text: {
        route: 'The Host header picks the site. Its plan was made when the config loaded: this site only serves files, so it runs on the fast lane.',
        workTitle: 'File cache',
        work: 'This worker keeps the file with its headers already written out as bytes, and its gzip, zstd or brotli form once a client has asked for one. The file on disk is checked at most once a second.',
        chain: 'Not used for this request.',
        write: 'Headers and body leave in one write. If the client sent several requests at once, their answers leave together.',
      },
      done: 'Answered on the fast lane without leaving the worker.',
    },
    proxy: {
      lane: 'fast',
      steps: ['accept', 'tls', 'parse', 'route', 'work', 'write'],
      text: {
        route: 'The Host header picks the site. Its plan says: pass everything to a backend, so it runs on the fast lane. A load balancing policy picks which backend.',
        workTitle: 'Upstream pool',
        work: 'The worker takes an idle connection to that backend from its own pool, or opens one. The request goes out with correct X-Forwarded headers. The backend\'s answer is parsed strictly: one length, or it is refused.',
        chain: 'Not used for this request.',
        write: 'The answer is relayed to the client as it arrives. The backend connection goes back to the pool for the next request.',
      },
      done: 'Proxied on the fast lane. The backend connection is back in the pool.',
    },
    odd: {
      lane: 'full',
      steps: ['accept', 'tls', 'parse', 'route', 'chain', 'write'],
      text: {
        route: 'Say this is a WebSocket upgrade, a Range request, or a site with rewrites and auth. The fast lane does not guess. It steps aside before writing anything.',
        workTitle: 'File cache or upstream pool',
        work: 'Skipped. The bytes already read are handed over as they are.',
        chain: 'The full pipeline, built on the hyper library, takes the same connection. The request runs through the site\'s handlers in order: matchers, rewrites, auth, rate limits, cache, then the file server or proxy.',
        write: 'The answer is streamed to the client. An HTTP/1.1 connection stays with the full pipeline from here on. On HTTP/2 only this request took the detour.',
      },
      done: 'Handed to the full pipeline on the same connection. The client can not tell.',
    },
  };

  const player = document.querySelector('[data-player]');
  if (player) {
    const route = player.querySelector('.route');
    const pkt = route.querySelector('.pkt');
    const status = player.querySelector('[data-status]');
    const node = name => route.querySelector(`[data-step="${name}"]`);
    const all = [...route.querySelectorAll('[data-step]')];
    let timer = 0;

    const fill = c => {
      route.dataset.lane = c.lane;
      node('route').querySelector('p').textContent = c.text.route;
      node('work').querySelector('b').textContent = c.text.workTitle;
      node('work').querySelector('p').textContent = c.text.work;
      node('chain').querySelector('p').textContent = c.text.chain;
      node('write').querySelector('p').textContent = c.text.write;
    };
    const rest = () => {
      clearTimeout(timer);
      route.classList.remove('playing');
      all.forEach(li => li.classList.remove('here', 'done', 'ahead'));
    };
    const moveTo = li => {
      const a = route.getBoundingClientRect();
      const b = li.getBoundingClientRect();
      pkt.style.setProperty('--x', `${b.left - a.left - 0.5}px`);
      pkt.style.setProperty('--y', `${b.top - a.top + 2}px`);
    };
    const play = key => {
      const c = CASES[key];
      rest();
      fill(c);
      status.textContent = '';
      if (calm) {
        // no travel: mark the path that is taken and say where it ends
        c.steps.forEach(s => node(s).classList.add('done'));
        status.textContent = c.done;
        return;
      }
      route.classList.add('playing');
      all.forEach(li => li.classList.add('ahead'));
      let i = 0;
      const tick = () => {
        if (i > 0) {
          const prev = node(c.steps[i - 1]);
          prev.classList.remove('here');
          prev.classList.add('done');
        }
        if (i === c.steps.length) {
          route.classList.remove('playing');
          all.forEach(li => li.classList.remove('ahead'));
          status.textContent = c.done;
          return;
        }
        const li = node(c.steps[i]);
        li.classList.remove('ahead');
        li.classList.add('here');
        moveTo(li);
        i += 1;
        timer = setTimeout(tick, 1500);
      };
      tick();
    };

    let current = 'file';
    player.querySelector('.pick').addEventListener('click', e => {
      const b = e.target.closest('button[data-case]');
      if (!b) return;
      current = b.dataset.case;
      player.querySelectorAll('.pick button').forEach(x => {
        x.classList.toggle('on', x === b);
        x.setAttribute('aria-pressed', String(x === b));
      });
      play(current);
    });
    player.querySelector('[data-replay]').addEventListener('click', () => play(current));
    // the first run starts when the reader gets here
    if (!calm && 'IntersectionObserver' in window) {
      const once = new IntersectionObserver(es => {
        if (es.some(e => e.isIntersecting)) { once.disconnect(); play(current); }
      }, { threshold: 0.35 });
      once.observe(route);
    }
  }

  // reload
  const swap = document.querySelector('[data-swap]');
  if (swap) {
    const [v1, v2] = swap.querySelectorAll('.cfg');
    const workers = [...swap.querySelectorAll('.wk li')];
    const status = swap.querySelector('[data-status]');
    const buttons = [...swap.querySelectorAll('[data-run]')];
    const wait = ms => new Promise(r => setTimeout(r, calm ? 0 : ms));
    const label = (el, t) => { el.querySelector('span').textContent = t; };
    let gen = 1;
    const reset = () => {
      [v1, v2].forEach(c => c.classList.remove('live', 'check', 'bad'));
      v1.classList.add('live');
      v1.querySelector('b').textContent = `Nginrfile v${gen}`;
      v2.querySelector('b').textContent = `Nginrfile v${gen + 1}`;
      label(v1, 'in use');
      label(v2, 'on disk');
      workers.forEach(w => { w.classList.remove('new'); w.querySelector('em').textContent = `v${gen}`; });
    };
    reset();
    const run = async kind => {
      buttons.forEach(b => { b.disabled = true; });
      reset();
      v2.classList.add('check');
      label(v2, 'being checked');
      status.textContent = `Reading and checking v${gen + 1}. Nothing has changed yet.`;
      await wait(1500);
      v2.classList.remove('check');
      if (kind === 'bad') {
        v2.classList.add('bad');
        label(v2, 'rejected');
        status.textContent = `v${gen + 1} has an error on line 12. It is rejected. v${gen} keeps serving and no connection was touched.`;
        buttons.forEach(b => { b.disabled = false; });
        return;
      }
      v1.classList.remove('live');
      v2.classList.add('live');
      label(v1, 'retired when its last request ends');
      label(v2, 'in use');
      status.textContent = 'The check passed. One pointer now points at the new config.';
      await wait(1300);
      for (const w of workers) {
        w.classList.add('new');
        w.querySelector('em').textContent = `v${gen + 1}`;
        await wait(260);
      }
      status.textContent = `Each worker picked up v${gen + 1} on its next request. No socket was closed and no process was started.`;
      gen += 1;
      buttons.forEach(b => { b.disabled = false; });
    };
    swap.addEventListener('click', e => {
      const b = e.target.closest('[data-run]');
      if (b && !b.disabled) run(b.dataset.run);
    });
  }
})();
