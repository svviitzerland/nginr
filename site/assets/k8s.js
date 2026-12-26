// The page about Kubernetes.
(() => {
  const $ = (q, of = document) => of.querySelector(q);
  const make = (tag, cls, text) => {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  };
  const wait = ms => new Promise(r => setTimeout(r, ms));
  const calm = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const HOST = 'app.example.com';

  // YAML with quiet names and loud values that matter
  const paint = (code, text, hot = []) => {
    code.textContent = '';
    text.split('\n').forEach((l, i) => {
      if (i) code.append('\n');
      const loud = hot.some(h => l.trim().startsWith(h));
      code.append(loud ? make('span', 'k', l) : l.trim().startsWith('#') ? make('span', 'c', l) : l);
    });
  };
  const show = (paper, { file, text, why, hot }) => {
    $('header b', paper).textContent = file;
    paint($('code', paper), text, hot);
    $('.why', paper).textContent = why;
  };
  // the button sits in the header here, not beside the code
  document.querySelectorAll('.paper .copy').forEach(b => b.addEventListener('click', e => {
    e.stopPropagation();
    navigator.clipboard?.writeText($('code', b.closest('.file')).textContent).then(() => {
      b.textContent = 'Copied';
      b.classList.add('done');
      setTimeout(() => { b.textContent = 'Copy'; b.classList.remove('done'); }, 1400);
    });
  }));
  const press = (all, one) => all.forEach(b => b.setAttribute('aria-pressed', String(b === one)));

  const quote = v => (/^(true|false|on|off|yes|no|[\d.]+)$/.test(v) || /[:,{}*#$]/.test(v) ? JSON.stringify(v) : v);
  const lines = notes => Object.entries(notes).map(([k, v]) => `    ${k}: ${quote(v)}`).join('\n');
  const service = notes => `apiVersion: v1
kind: Service
metadata:
  name: my-app
  annotations:
${lines({ 'nginr/host': HOST, ...notes })}
spec:
  selector:
    app: my-app
  ports:
    - port: 80
      targetPort: 3000`;
  const ingress = ({ notes, hosts = [HOST], path = '/', secret, title = 'my-app' }) => {
    // on an Ingress these are fields and not annotations
    const left = Object.fromEntries(Object.entries(notes).filter(([k]) => !['nginr/host', 'nginr/path', 'nginr/tls-secret'].includes(k)));
    const rules = hosts.map(h => `    - host: ${h}
      http:
        paths:
          - path: ${path}
            pathType: Prefix
            backend:
              service:
                name: ${title}
                port: { number: 80 }`).join('\n');
    return `apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: ${title}
${Object.keys(left).length ? `  annotations:\n${lines(left)}\n` : ''}spec:
  ingressClassName: nginr
  tls:
    - hosts: [${hosts.join(', ')}]${secret ? `\n      secretName: ${secret}` : ''}
  rules:
${rules}`;
  };

  // what somebody has
  const START = [
    ['Only a Service', 'The shortest way', { file: 'Terminal', text: `kubectl annotate service my-app \\\n  nginr/host=${HOST}`, why: 'That is all. In a few seconds the app is online with a certificate. Remove the annotation and it is gone again.' }],
    ['An Ingress', 'The usual way', { file: 'ingress.yaml', text: ingress({ notes: {} }), hot: ['ingressClassName'], why: 'Without a secretName nginr orders the certificate itself. With one it uses that Secret.' }],
    ['An Ingress for ingress-nginx', 'Leave it as it is', { file: 'Terminal', text: `helm upgrade --install nginr \\\n  oci://ghcr.io/svviitzerland/charts/nginr \\\n  -n nginr --create-namespace \\\n  --set "ingressClass.names={nginr,nginx}"`, hot: ['--set'], why: 'nginr serves your Ingresses beside ingress-nginx, and nothing about them changes. Further down you can check yours.' }],
    ['The Gateway API', 'For teams that share', { file: 'gateway.yaml', text: `# install with --set gatewayApi.createClass=true
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: web
spec:
  gatewayClassName: nginr
  listeners:
    - name: https
      port: 443
      protocol: HTTPS
      tls:
        options:
          svviitzerland.github.io/certificate: auto
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: my-app
spec:
  parentRefs: [{ name: web }]
  hostnames: [${HOST}]
  rules:
    - backendRefs: [{ name: my-app, port: 80 }]`, hot: ['svviitzerland'], why: 'With this option every host name of a route gets its own certificate. Elsewhere you need a listener for each name.' }],
  ];
  const start = $('[data-start]');
  const menu = $('.menu', start);
  START.forEach(([name, about, doc], i) => {
    const b = make('button', '', name);
    b.type = 'button';
    b.append(make('small', '', about));
    b.addEventListener('click', () => { press(menu.childNodes, b); show($('.paper', start), doc); });
    menu.append(b);
    if (!i) b.click();
  });

  // what somebody wants
  const wants = $('[data-wants]');
  const paper = $('.paper', wants);
  const as = [...paper.querySelectorAll('[data-as]')];
  const view = { as: 'service', one: null };
  const draw = () => {
    const r = view.one;
    const only = r.yaml ? 'chart' : r.only;
    $('.tabs', paper).hidden = !!only;
    $('.tabs', paper).style.display = only ? 'none' : '';
    const hot = Object.keys(r.notes || {}).concat(r.yaml ? [] : r.secret ? ['secretName'] : [], r.path ? ['- path'] : []);
    if (r.yaml) return show(paper, { file: r.file, text: r.yaml, why: r.why });
    const it = r.only || view.as;
    show(paper, { file: `${it}.yaml`, text: it === 'service' ? service(r.notes) : ingress(r), why: r.why, hot: hot.length ? hot : ['nginr/host', 'ingressClassName'] });
  };
  as.forEach(b => b.addEventListener('click', () => { view.as = b.dataset.as; press(as, b); draw(); }));
  const chips = [];
  Object.entries(window.K8S_RECIPES).forEach(([group, all]) => {
    $('.wants', wants).append(make('h3', '', group));
    all.forEach(r => {
      const b = make('button', '', r.name);
      b.type = 'button';
      b.addEventListener('click', () => { view.one = r; press(chips, b); draw(); });
      chips.push(b);
      $('.wants', wants).append(b);
    });
  });
  chips[0].click();

  // what becomes of an old Ingress
  const NGINX = 'nginx.ingress.kubernetes.io/';
  const known = new Map(window.K8S_NOTES.map(([k, state, , about]) => [k.replace('nginr/', ''), [state, about]]));
  window.K8S_SKIP.forEach(k => known.set(k, ['skip', 'Left out. nginr has its own way for this, or it changes little']));
  const WORD = { works: 'Works', skip: 'Left out', stop: '503', not: 'Unknown' };
  const read = text => {
    const out = new Map();
    text.split('\n').forEach(l => {
      const m = /^\s*(?:- )?["']?(nginx\.ingress\.kubernetes\.io|nginr)\/([\w-]+)["']?\s*[:=]\s*(.*)$/.exec(l);
      if (!m) return;
      const v = m[3].replace(/^["']|["'],?$/g, '').trim();
      let [state, about] = known.get(m[2]) || ['not', 'nginr does not know it. The path is served, and the log mentions it'];
      if (state === 'stop' && (v === 'false' || v === '' || (m[2] === 'satisfy' && v !== 'any'))) [state, about] = ['works', 'Nothing to do'];
      if (m[2] === 'auth-type' && v && v !== 'basic') [state, about] = ['stop', `nginr can not do ${v}`];
      if (m[2] === 'backend-protocol' && !/^(|http|auto_http|h2c|grpc|https|grpcs)$/i.test(v)) [state, about] = ['stop', `nginr can not do ${v}`];
      const had = out.get(m[2]);
      if (!had || state === 'stop') out.set(m[2], [state, about]);
    });
    return out;
  };
  const found = $('[data-found]');
  const paste = $('[data-paste]');
  const SAMPLE = `apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: shop
  annotations:
    ${NGINX}proxy-body-size: 50m
    ${NGINX}limit-rps: "20"
    ${NGINX}affinity: cookie
    ${NGINX}proxy-buffer-size: 16k
    ${NGINX}configuration-snippet: |
      more_set_headers "X-Shop: yes";
spec:
  ingressClassName: nginx`;
  const judge = () => {
    const all = read(paste.value);
    found.textContent = '';
    if (!all.size) {
      const some = paste.value.trim();
      found.append(make('h3', '', some ? 'Nothing special in here' : 'Paste your Ingress'));
      found.append(make('p', '', some ? 'There is no annotation of ingress-nginx in it. It works with nginr as it is.' : 'One, or all of them at once. You see what works and what needs your attention.'));
      if (!some) {
        const b = make('button', 'btn plain', 'Show me one');
        b.type = 'button';
        b.style.marginTop = '18px';
        b.addEventListener('click', () => { paste.value = SAMPLE; judge(); });
        found.append(b);
      }
      return;
    }
    const order = ['stop', 'not', 'works', 'skip'];
    const list = [...all].sort((a, b) => order.indexOf(a[1][0]) - order.indexOf(b[1][0]));
    const bad = list.filter(([, [s]]) => s === 'stop').length;
    const odd = list.filter(([, [s]]) => s === 'not').length;
    const title = bad ? `${bad} of ${list.length} ${bad === 1 ? 'needs' : 'need'} your attention` : odd ? 'Almost everything is known' : 'This works as it is';
    found.append(make('h3', '', title));
    found.append(make('p', '', bad ? 'A path with one of these answers 503 until you change it, so that nothing is open by accident.' : 'You can point your DNS at nginr after a test.'));
    const ul = make('ul');
    list.forEach(([k, [s, about]]) => {
      const li = make('li', s === 'stop' ? 'bad' : '');
      li.append(make('span', `state ${s === 'skip' ? 'out' : s}`, WORD[s]), make('code', '', k), make('span', '', about));
      ul.append(li);
    });
    found.append(ul);
  };
  paste.addEventListener('input', judge);
  judge();

  // the list of all
  const GATEWAY = window.K8S_GATEWAY;
  const list = $('[data-list]');
  const search = $('[data-search]');
  const tabs = [...document.querySelectorAll('[data-show]')];
  let which = 'ingress';
  const fill = () => {
    const t = search.value.trim().toLowerCase();
    const skip = window.K8S_SKIP.map(k => [k, 'skip', 'Left out', 'nginr has its own way, or it changes little']);
    const all = which === 'gateway' ? GATEWAY : window.K8S_NOTES.concat(skip);
    const rows = all.filter(r => r.join(' ').toLowerCase().includes(t));
    list.textContent = '';
    list.scrollTop = 0;
    new Set(rows.map(r => r[2])).forEach(group => {
      list.append(make('h3', '', group));
      rows.filter(r => r[2] === group).forEach(([k, s, , about]) => {
        const row = make('div', 'row');
        row.append(make('span', `state ${s === 'skip' ? 'out' : s}`, s === 'not' ? 'Not yet' : WORD[s]), make('code', '', k), make('span', '', about));
        list.append(row);
      });
    });
    if (!rows.length) list.append(make('p', 'none', 'Nothing found with that name.'));
  };
  tabs.forEach(b => b.addEventListener('click', () => { which = b.dataset.show; press(tabs, b); fill(); }));
  search.addEventListener('input', fill);
  fill();

  // the cluster
  const svg = $('[data-scene]');
  const says = $('[data-says]');
  const s = window.Iso(svg, 19);
  s.block(-1.4, -2.6, -0.5, 13.2, 14.2, 0.5, 'ground');
  const D = [0.2, 3.8, 7.4];
  const P = [[8.2, -1.6, 0], [8.2, 1.2, 0], [8.2, 5.2, 1], [8.2, 8, 1]];
  D.forEach(y => s.path([[1.8, y + 1, 0], [5.6, y + 1, 0]], 'wire'));
  s.path([[5.6, D[0] - 0.8, 0], [5.6, 9, 0]], 'wire');
  P.forEach(([x, y]) => s.path([[5.6, y + 1, 0], [x, y + 1, 0]], 'wire'));
  s.path([[-6, 4.8, 0], [-2.6, 4.8, 0]], 'wire');
  s.path([[-2.6, D[0] + 1, 0], [-2.6, D[2] + 1, 0]], 'wire');
  D.forEach(y => s.path([[-2.6, y + 1, 0], [0, y + 1, 0]], 'wire'));
  const pods = P.map(([x, y, app]) => {
    const g = s.group('pod');
    s.block(x, y, 0, 2, 2, 1.6, app ? 'open' : 'warm', g);
    return { g, y, app, up: !app };
  });
  pods.forEach(p => p.g.classList.toggle('gone', !p.up));
  s.tag([10.4, -1.9, 1.4], 'shop', 'middle', -12);
  const blog = s.tag([9.2, 11, 0], 'blog', 'middle', 4);
  blog.style.opacity = 0;
  blog.style.transition = 'opacity 0.4s';
  const mid = s.group();
  const desks = D.map(y => {
    const g = s.group('desk');
    s.block(0, y, 0, 2, 2, 2.2, 'lit', g);
    s.sign(g, -0.02, y + 0.25, 0.3, 1.5, '../../assets/logo-dark.svg');
    return { g, y, up: true };
  });
  s.laptop(-7.6, 3.5);
  s.fit(10);
  let seen = false;
  new IntersectionObserver(e => { seen = e[0].isIntersecting; }).observe(svg);
  let turn = 0;
  const visit = async () => {
    const d = desks.filter(q => q.up);
    const on = pods.filter(q => q.up);
    turn += 1;
    const [a, b] = [d[turn % d.length], on[(turn * 7 + (turn >> 2)) % on.length]];
    await s.run([[-6, 4.8, 0], [-2.6, 4.8, 0], [-2.6, a.y + 1, 0], [0, a.y + 1, 0]], { v: 10 });
    await s.run([[2, a.y + 1, 0], [5.6, a.y + 1, 0], [5.6, b.y + 1, 0], [8.2, b.y + 1, 0]], { v: 10, under: mid });
  };
  if (!calm) setInterval(() => { if (seen && !document.hidden) visit(); }, 420);
  const deeds = {
    add: async () => {
      const on = !pods[2].up;
      if (on) {
        says.textContent = 'You put nginr/host on the Service of your blog. nginr orders a certificate for it.';
        await wait(1500);
      }
      pods.slice(2).forEach(p => { p.up = on; p.g.classList.toggle('gone', !on); });
      blog.style.opacity = on ? 1 : 0;
      says.textContent = on ? 'All three replicas have the certificate, and visitors reach the blog. Nothing was restarted.' : 'You took the annotation off, and the blog is not public anymore.';
      $('[data-do="add"]').textContent = on ? 'Take it off' : 'Add an app';
    },
    lose: async () => {
      const p = pods[1];
      p.up = false;
      p.g.classList.add('gone');
      says.textContent = 'A pod is gone. nginr hears of it from the cluster, and visitors go to the other one.';
      await wait(3200);
      p.g.classList.remove('gone');
      await wait(500);
      p.up = true;
      says.textContent = 'Kubernetes has started a new one, and it gets visitors as soon as it is ready.';
    },
    roll: async () => {
      for (const [i, d] of desks.entries()) {
        d.up = false;
        says.textContent = `Replica ${i + 1} of 3 finishes what it has begun and gets no new visitors.`;
        await wait(700);
        d.g.classList.add('rest');
        await wait(1100);
        d.g.classList.remove('rest');
        d.up = true;
        await wait(300);
      }
      says.textContent = 'nginr is new, and nobody saw an error. In our test 70,837 of 70,837 requests were answered during two updates.';
    },
  };
  const all = [...document.querySelectorAll('[data-do]')];
  all.forEach(b => b.addEventListener('click', async () => {
    all.forEach(x => { x.disabled = true; });
    try { await deeds[b.dataset.do](); } finally { all.forEach(x => { x.disabled = false; }); }
    b.focus({ preventScroll: true });
  }));
  if (calm) visit();
})();
