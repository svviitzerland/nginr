(() => {
  const calm = matchMedia('(prefers-reduced-motion: reduce)').matches;

  // looping diagrams only run while they are on screen
  document.querySelectorAll('[data-loop] svg').forEach(svg => {
    if (calm || !svg.pauseAnimations || !('IntersectionObserver' in window)) return;
    svg.pauseAnimations();
    new IntersectionObserver(es => es.forEach(e => {
      if (e.isIntersecting) svg.unpauseAnimations(); else svg.pauseAnimations();
    })).observe(svg);
  });

  // two lanes: follow one request
  const CASES = {
    file: {
      route: 'The Host header picks the site. Its plan was made when the config loaded. This site only serves files, so it runs on the fast lane.',
      midTitle: 'File cache',
      mid: 'The worker holds the file with its headers already written out as bytes, in every compressed form a client has asked for.',
      end: 'Headers and body leave in one write. If the client sent several requests at once, their answers leave together.',
    },
    proxy: {
      route: 'The Host header picks the site. Its plan says to pass everything to a backend, so it runs on the fast lane.',
      midTitle: 'Upstream pool',
      mid: 'A policy picks the backend. The worker takes an idle connection to it from its own pool, or opens one, and sends the request with correct forwarding headers.',
      end: 'The answer is relayed as it arrives. The backend connection goes back to the pool for the next request.',
    },
    odd: {
      route: 'Say this is a WebSocket upgrade, a Range request, or a site with rewrites and auth. The fast lane does not guess. It steps aside before it writes anything.',
      midTitle: 'Handler chain',
      mid: 'The full pipeline takes the same connection. The request runs through the handlers of the site in order: matchers, rewrites, auth, rate limits, cache, then the file server or the proxy.',
      end: 'The answer is streamed to the client. An HTTP/1.1 connection stays with the full pipeline from here on.',
    },
  };

  const route = document.querySelector('[data-route]');
  if (route) {
    const svg = route.querySelector('svg');
    const runner = svg.querySelector('.runner');
    const buttons = [...route.querySelectorAll('[data-case]')].filter(b => b.tagName === 'BUTTON');
    const slot = name => route.querySelector(`[data-t="${name}"]`);
    let frame = 0;

    const run = name => {
      cancelAnimationFrame(frame);
      runner.classList.remove('go');
      if (calm) return;
      const path = svg.querySelector('.r-' + name);
      const len = path.getTotalLength();
      const t0 = performance.now();
      const dur = 1500;
      runner.classList.add('go');
      const step = now => {
        const k = Math.min(1, (now - t0) / dur);
        // ease in and out, so the dot slows at both ends
        const e = k < 0.5 ? 2 * k * k : 1 - Math.pow(-2 * k + 2, 2) / 2;
        const p = path.getPointAtLength(len * e);
        runner.setAttribute('cx', p.x);
        runner.setAttribute('cy', p.y);
        if (k < 1) frame = requestAnimationFrame(step); else runner.classList.remove('go');
      };
      frame = requestAnimationFrame(step);
    };

    const show = name => {
      const c = CASES[name];
      svg.dataset.case = name;
      buttons.forEach(b => b.setAttribute('aria-pressed', String(b.dataset.case === name)));
      Object.keys(c).forEach(k => { slot(k).textContent = c[k]; });
      run(name);
    };
    buttons.forEach(b => b.addEventListener('click', () => show(b.dataset.case)));

    // play the first one when the diagram comes into view
    if ('IntersectionObserver' in window) {
      const seen = new IntersectionObserver(es => {
        if (es.some(e => e.isIntersecting)) { run(svg.dataset.case); seen.disconnect(); }
      }, { threshold: 0.5 });
      seen.observe(svg);
    }
  }

  // reload: one pointer moves, nothing else does
  const swap = document.querySelector('[data-swap]');
  if (swap) {
    const svg = swap.querySelector('svg');
    const status = swap.querySelector('[data-status]');
    const buttons = [...swap.querySelectorAll('[data-run]')];
    const workers = [...svg.querySelectorAll('.w')];
    const st = n => svg.querySelector(`.c${n} .st`);
    const wait = ms => new Promise(r => setTimeout(r, calm ? 0 : ms));
    let on = 1;
    let busy = false;

    const reset = () => {
      on = 1;
      svg.dataset.on = '1';
      st(1).textContent = 'in use';
      st(2).textContent = 'on disk';
      workers.forEach(w => { w.classList.remove('new'); w.querySelector('.tag').textContent = 'v1'; });
    };

    const go = async kind => {
      if (busy) return;
      busy = true;
      buttons.forEach(b => { b.disabled = true; });
      if (on === 2) { reset(); await wait(250); }
      status.textContent = 'Reading v2 and checking it. v1 keeps serving.';
      st(2).textContent = 'being checked';
      await wait(1100);
      if (kind === 'bad') {
        svg.classList.add('bad');
        st(2).textContent = 'rejected: line 14';
        status.textContent = 'v2 has an error on line 14. Nothing changed. v1 keeps serving.';
        await wait(2200);
        svg.classList.remove('bad');
        st(2).textContent = 'on disk';
      } else {
        on = 2;
        svg.dataset.on = '2';
        st(1).textContent = 'finishing its requests';
        st(2).textContent = 'in use';
        status.textContent = 'The pointer moved. Each worker picks up v2 at its next request.';
        for (const w of workers) {
          await wait(260);
          w.classList.add('new');
          w.querySelector('.tag').textContent = 'v2';
        }
        await wait(500);
        status.textContent = 'Serving with v2. No connection was closed.';
      }
      buttons.forEach(b => { b.disabled = false; });
      busy = false;
    };
    buttons.forEach(b => b.addEventListener('click', () => go(b.dataset.run)));
  }
})();
