// The page about the places where apps run.
(() => {
  const $ = (q, of = document) => of.querySelector(q);
  const all = (q, of = document) => [...of.querySelectorAll(q)];
  const make = (tag, cls, text) => {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  };
  const wait = ms => new Promise(r => setTimeout(r, ms));
  const calm = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const HOST = 'app.example.com';
  const RAW = 'https://raw.githubusercontent.com/svviitzerland/nginr/main/docker/';

  // quiet comments and loud lines that matter
  const paint = (code, text, hot = []) => {
    code.textContent = '';
    text.split('\n').forEach((l, i) => {
      if (i) code.append('\n');
      const loud = hot.some(h => l.includes(h));
      code.append(loud ? make('span', 'k', l) : l.trim().startsWith('#') ? make('span', 'c', l) : l);
    });
  };
  const show = (paper, { file, text, why, hot }) => {
    $('header b', paper).textContent = file;
    paint($('code', paper), text, hot);
    $('.why', paper).textContent = why;
  };
  // the button sits in the header here, not beside the code
  all('.paper .copy').forEach(b => b.addEventListener('click', e => {
    e.stopPropagation();
    navigator.clipboard?.writeText($('code', b.closest('.file')).textContent).then(() => {
      b.textContent = 'Copied';
      b.classList.add('done');
      setTimeout(() => { b.textContent = 'Copy'; b.classList.remove('done'); }, 1400);
    });
  }));
  const press = (list, one) => list.forEach(b => b.setAttribute('aria-pressed', String(b === one)));

  const quote = v => (/^(true|false|on|off|yes|no|[\d.]+)$/.test(v) || /[:,{}*#$]/.test(v) ? JSON.stringify(v) : v);
  const indent = (text, by) => text.split('\n').map(l => (l ? by + l : l)).join('\n');
  // the same options, as each place writes them
  const labels = (notes, by) => Object.entries(notes).map(([k, v]) => `${by}nginr${k === 'host' ? '' : `.${k}`}: ${quote(v)}`).join('\n');
  const compose = (title, notes) => `services:
  ${title}:
    image: my/app
    labels:
${labels(notes, '      ')}`;
  const swarm = (title, notes) => `services:
  ${title}:
    image: my/app
    networks: [apps]
    deploy:
      replicas: 3
      labels:
${labels(notes, '        ')}
networks:
  apps: { external: true }`;
  const nomad = (title, notes) => `service {
  provider = "nomad"
  name     = "${title}"
  port     = "http"
  tags = [
${Object.entries(notes).filter(([k]) => k !== 'port').map(([k, v]) => `    ${JSON.stringify(`nginr${k === 'host' ? '' : `.${k}`}=${v}`)},`).join('\n')}
  ]
}`;
  const service = (title, notes) => `apiVersion: v1
kind: Service
metadata:
  name: ${title}
  annotations:
${Object.entries(notes).filter(([k]) => k !== 'port').map(([k, v]) => `    nginr/${k}: ${quote(v)}`).join('\n')}
spec:
  selector:
    app: ${title}
  ports:
    - port: 80
      targetPort: 3000`;

  const PLACES = {
    compose: {
      name: 'Docker Compose', file: 'compose.yaml', app: compose, net: n => n,
      set: { file: 'Terminal', text: `mkdir config
cat > config/Nginrfile <<'EOF'
{
	email you@example.com
	docker tcp://docker:2375
}
EOF
curl -fsSLO ${RAW}compose.labels.yaml
docker compose -f compose.labels.yaml up -d`, why: 'The file starts nginr and a small helper that lets it read which containers run, and nothing else. Podman works too.' },
      first: 'Add the label and run docker compose up. A few seconds later the app is online with a certificate. When the container stops, the site is gone.',
    },
    swarm: {
      name: 'Docker Swarm', file: 'stack.yaml', app: swarm, net: n => n,
      set: { file: 'Terminal', text: `cat > Nginrfile <<'EOF'
{
	email you@example.com
	docker tcp://docker:2375
}
EOF
curl -fsSLO ${RAW}swarm.yaml
docker stack deploy -c swarm.yaml nginr`, why: 'Run it on a manager, since only managers know all services. The file makes a network with the name apps that nginr and your services share.' },
      first: 'The labels go below deploy. nginr sends visitors to the tasks themselves, on whichever machine they run, and only to those that are healthy.',
    },
    nomad: {
      name: 'Nomad', file: 'my-app.nomad.hcl', app: nomad, net: () => '10.0.0.9',
      set: { file: 'Terminal', text: `curl -fsSLO ${RAW}nginr.nomad.hcl
# only if your cluster uses ACLs
echo 'namespace "*" { policy = "read" }' |
  nomad acl policy apply -job nginr nginr -
nomad job run nginr.nomad.hcl`, why: 'You need no Consul. Put your email into the file first. nginr asks Nomad through the socket that every job has.' },
      first: 'nginr waits until Nomad says that a new instance is healthy. Until then the old ones get the visitors.',
    },
    kubernetes: {
      name: 'Kubernetes', file: 'service.yaml', app: service, net: n => `${n}.default.svc.cluster.local`,
      set: { file: 'Terminal', text: `helm install nginr \\
  oci://ghcr.io/svviitzerland/charts/nginr \\
  -n nginr --create-namespace \\
  --set-string config.global="email you@example.com"`, why: 'You need no cert-manager and no shared disk. Two replicas start, and they share the certificates.' },
      first: 'That is all. nginr follows the pods as they come and go. Remove the annotation and the app is gone from the web.',
    },
  };
  const GATE = { file: 'gateway.yaml', text: `# install with --set gatewayApi.createClass=true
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
    - backendRefs: [{ name: my-app, port: 80 }]`, hot: ['svviitzerland'], why: 'For teams that share a cluster. With this option every host name of a route gets its own certificate. The options of nginr work on a route too.' };

  // everything below follows the place that is chosen
  const view = { place: 'compose', want: null, way: 'service' };
  const follow = [];
  const kube = () => view.place === 'kubernetes';

  const one = $('[data-first]');
  const ways = all('[data-way]');
  follow.push(p => {
    show($('[data-set]'), p.set);
    $('.tabs', one).hidden = !kube();
    if (!kube()) show(one, { file: p.file, text: p.app('my-app', { host: HOST, port: '3000' }), hot: ['nginr'], why: p.first });
    else if (view.way === 'gateway') show(one, GATE);
    else show(one, { file: 'Terminal', text: `kubectl annotate service my-app \\\n  nginr/host=${HOST}`, hot: ['nginr/'], why: p.first });
  });
  ways.forEach(b => b.addEventListener('click', () => { view.way = b.dataset.way; press(ways, b); tell(); }));

  const wants = $('[data-wants]');
  const chart = r => `# values.yaml of the chart
config:
  sites: |
${indent(r.sites || r.snippet, '    ')}${r.ports ? `
service:
  extraPorts:
${r.ports.map(([n, p, u]) => `    - { name: ${n}, port: ${p}${u ? `, protocol: ${u}` : ''} }`).join('\n')}` : ''}`;
  follow.push(p => {
    const r = kube() && view.want.kube ? { ...view.want, snippet: '', ...view.want.kube } : view.want;
    const paper = $('.paper', wants);
    if (r.sites) {
      const sites = { ...r, sites: r.sites.replace('HOST', p.net('my-database')) };
      const open = `# in the Nginrfile, and open port ${r.ports[0][1]}${r.ports[0][2] ? '/udp' : ''} of nginr\n`;
      return show(paper, { file: kube() ? 'values.yaml' : 'Nginrfile', text: kube() ? chart(sites) : open + sites.sites, why: r.why });
    }
    const notes = Object.fromEntries(Object.entries(r.notes).map(([k, v]) => [k, v.replace(/@([\w-]+)/, (_, n) => p.net(n))]));
    const text = p.app(r.title || 'my-app', { host: HOST, port: '3000', ...notes });
    const more = r.snippet ? (kube() ? `---\n${chart(r)}` : `\n# in the Nginrfile\n${r.snippet}`) : '';
    const keys = Object.keys(r.notes).filter(k => k !== 'host');
    const hot = keys.length ? keys.map(k => (kube() ? `nginr/${k}:` : `nginr.${k}`)) : ['nginr:', 'nginr=', 'nginr/host'];
    show(paper, { file: p.file, text: more ? `${text}\n${more}` : text, hot, why: r.why });
  });
  const chips = [];
  Object.entries(window.RECIPES).forEach(([group, list]) => {
    $('.wants', wants).append(make('h3', '', group));
    list.forEach(r => {
      const b = make('button', '', r.name);
      b.type = 'button';
      b.addEventListener('click', () => { view.want = r; press(chips, b); tell(); });
      chips.push(b);
      $('.wants', wants).append(b);
    });
  });
  view.want = window.RECIPES['Who gets in'][0];
  press(chips, chips.find(c => c.textContent === view.want.name));

  // the list of all
  const list = $('[data-list]');
  const search = $('[data-search]');
  const tabs = all('[data-show]');
  const WORD = { works: 'Works', skip: 'Not needed', stop: '503', not: 'Not yet' };
  let which = 'options';
  follow.push(() => {
    $('.tools .tabs').hidden = !kube();
    if (!kube() && which === 'gateway') { which = 'options'; press(tabs, tabs[0]); }
    const t = search.value.trim().toLowerCase();
    const only = kube() ? window.BOX_ONLY : window.KUBE_ONLY.concat('ignore');
    const own = window.OPTIONS.filter(([k, s]) => (kube() || s === 'works') && !only.includes(k.replace('nginr/', '')));
    const rows = (which === 'gateway' ? window.GATEWAY : own).filter(r => r.join(' ').toLowerCase().includes(t));
    $('[data-form]').textContent = { compose: 'nginr.waf: "on"', swarm: 'nginr.waf: "on"', nomad: 'nginr.waf=on', kubernetes: 'nginr/waf: "on"' }[view.place];
    list.textContent = '';
    list.scrollTop = 0;
    new Set(rows.map(r => r[2])).forEach(group => {
      list.append(make('h3', '', group));
      rows.filter(r => r[2] === group).forEach(([k, s, , about]) => {
        const row = make('div', `row${s === 'works' ? '' : ' odd'}`);
        row.append(make('code', '', k.replace(/^nginr\/(?=\w)/, '')), make('span', '', about));
        if (s !== 'works') row.append(make('b', `state ${s}`, WORD[s]));
        list.append(row);
      });
    });
    if (!rows.length) list.append(make('p', 'none', 'Nothing found with that name.'));
  });
  tabs.forEach(b => b.addEventListener('click', () => { which = b.dataset.show; press(tabs, b); tell(); }));
  search.addEventListener('input', () => tell());

  // what becomes of what somebody has now
  const NGINX = 'nginx.ingress.kubernetes.io/';
  const known = new Map(window.OPTIONS.map(([k, state, , about]) => [k.replace('nginr/', ''), [state, about]]));
  window.NOT_NEEDED.forEach(([, why, names]) => names.forEach(k => known.set(k, ['skip', why])));
  const nginx = text => {
    const out = new Map();
    text.split('\n').forEach(l => {
      const m = /^\s*(?:- )?["']?(nginx\.ingress\.kubernetes\.io|nginr)\/([\w-]+)["']?\s*[:=]\s*(.*)$/.exec(l);
      if (!m) return;
      const v = m[3].replace(/^["']|["'],?$/g, '').trim();
      let [state, about] = known.get(m[2]) || ['not', 'nginr does not know it. The site is served, and the log mentions it'];
      if (state === 'stop' && (v === 'false' || v === '')) [state, about] = ['works', 'Nothing to do'];
      if (m[2] === 'auth-type' && v && v !== 'basic') [state, about] = ['stop', `nginr can not do ${v}`];
      if (m[2] === 'backend-protocol' && !/^(|http|auto_http|h2c|grpc|https|grpcs)$/i.test(v)) [state, about] = ['stop', `nginr can not do ${v}`];
      const had = out.get(m[2]);
      if (!had || state === 'stop') out.set(m[2], [state, about]);
    });
    return { rows: [...out] };
  };

  // Traefik names its parts, and a router says which middlewares it uses
  const MIDDLE = [
    [/^ratelimit\.average$/, 'limit-rps'], [/^inflightreq\.amount$/, 'limit-connections'],
    [/^ip(allow|white)list\.sourcerange$/, 'allowlist-source-range'], [/^basicauth\.users$/, 'auth-users'],
    [/^forwardauth\.address$/, 'auth-url'], [/^forwardauth\.authresponseheaders$/, 'auth-response-headers'],
    [/^buffering\.maxrequestbodybytes$/, 'proxy-body-size'], [/^retry\.attempts$/, 'proxy-next-upstream-tries'],
  ];
  const traefik = text => {
    const rows = [];
    const say = (k, s, about) => rows.push([k, [s, about]]);
    const kv = [];
    text.split('\n').forEach(l => {
      const m = /^[\s\-"']*traefik\.([^=:\s"']+)["']?\s*[=:]\s*(.*?)["',\s]*$/i.exec(l);
      if (m) kv.push([m[1].toLowerCase(), m[2].replace(/^["']/, ''), m[1]]);
    });
    const sites = new Map();
    const middle = new Map();
    let ports = [];
    const everywhere = {};
    kv.forEach(([k, v, name]) => {
      let m;
      if ((m = /^http\.routers\.([^.]+)\.(.+)$/.exec(k))) {
        const site = sites.get(m[1]) || { notes: {}, use: [] };
        sites.set(m[1], site);
        if (m[2] === 'rule') {
          const hosts = [...v.matchAll(/Host\(([^)]*)\)/g)].flatMap(h => h[1].match(/[^`"',\s]+/g) || []);
          const path = /Path(?:Prefix)?\(\s*[`"']([^`"']+)/.exec(v);
          const rest = v.replace(/(Host|PathPrefix|Path)\([^)]*\)|[&|()\s]/g, '');
          if (hosts.length) site.notes.host = hosts.join(', ');
          if (path && path[1] !== '/') site.notes.path = path[1];
          say(name, hosts.length && !rest ? 'works' : 'stop', hosts.length && !rest ? 'The host and the path' : 'nginr takes a host and a path. Write a site in the Nginrfile for the rest');
        } else if (m[2] === 'middlewares') site.use = v.split(',').map(x => x.trim().split('@')[0].toLowerCase());
        else say(name, 'skip', m[2].startsWith('tls') || m[2] === 'entrypoints' ? 'HTTPS is the default' : 'nginr finds out by itself');
      } else if ((m = /^http\.middlewares\.([^.]+)\.(.+)$/.exec(k))) {
        const to = MIDDLE.find(([r]) => r.test(m[2]));
        const own = middle.get(m[1]) || {};
        middle.set(m[1], own);
        if (to) { own[to[1]] = v; say(name, 'works', `Becomes ${to[1]}`); }
        else if (/^stripprefix\.prefixes/.test(m[2])) { own['strip-path'] = 'true'; say(name, 'works', 'Becomes strip-path'); }
        else if (/^compress/.test(m[2])) { own.compress = 'true'; say(name, 'works', 'Becomes compress'); }
        else if (/^redirectscheme/.test(m[2])) say(name, 'skip', 'HTTP leads to HTTPS by default');
        else if (/^(ratelimit|retry|forwardauth|basicauth|buffering|inflightreq)\./.test(m[2])) say(name, 'skip', 'nginr has a sensible value for this');
        else say(name, 'stop', 'Write it as a snippet in the Nginrfile and use import');
      } else if ((m = /^http\.services\.[^.]+\.loadbalancer\.(.+)$/.exec(k))) {
        if (m[1] === 'server.port') { ports.push(v); say(name, 'works', 'Becomes port'); }
        else if (m[1] === 'server.scheme') { if (v !== 'http') everywhere['backend-protocol'] = v === 'h2c' ? 'H2C' : 'HTTPS'; say(name, 'works', 'Becomes backend-protocol'); }
        else if (/^sticky/.test(m[1])) { everywhere.affinity = 'cookie'; if (/cookie\.name$/.test(m[1])) everywhere['session-cookie-name'] = v; say(name, 'works', 'Becomes affinity'); }
        else if (/^healthcheck/.test(m[1])) say(name, 'skip', 'nginr goes by the health check of the app itself');
        else say(name, 'skip', 'nginr finds out by itself');
      } else if (/(^|\.)network$/.test(k)) { everywhere.network = v; say(name, 'works', 'Becomes network'); }
      else if (/^(tcp|udp)\./.test(k)) say(name, 'stop', 'Write a tcp/ or udp/ site in the Nginrfile');
      else say(name, 'skip', 'An app without a label of nginr is not public');
    });
    ports = [...new Set(ports)];
    const made = [...sites.values()].filter(s => s.notes.host).map(s => {
      const used = Object.assign({}, ...s.use.map(u => middle.get(u) || {}));
      return { ...s.notes, ...(ports.length === 1 ? { port: ports[0] } : {}), ...everywhere, ...used };
    });
    const lines = made.flatMap((n, i) => Object.entries(n).map(([k, v]) => {
      const key = `nginr${i ? `.${i + 1}` : ''}${k === 'host' ? '' : `.${k}`}`;
      return view.place === 'nomad' ? `${JSON.stringify(`${key}=${v}`)},` : `${key}: ${quote(v)}`;
    }));
    return { rows, made: lines.join('\n') };
  };

  const found = $('[data-found]');
  const paste = $('[data-paste]');
  const froms = all('[data-from]');
  const FROM = {
    nginx: {
      say: 'ingress-nginx is retired, and nginr reads its annotations. Your Ingresses can stay as they are.',
      read: nginx, ask: 'Paste your Ingress', hint: 'kubectl get ingress -A -o yaml', none: 'There is no annotation of ingress-nginx in it. It works with nginr as it is.',
      sample: `apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: shop
  annotations:
    ${NGINX}proxy-body-size: 50m
    ${NGINX}limit-rps: "20"
    ${NGINX}affinity: cookie
    ${NGINX}proxy-buffer-size: 16k
    ${NGINX}server-snippet: |
      location /old { return 410; }
spec:
  ingressClassName: nginx`,
      steps: [
        ['Install nginr beside it', ' with ', '--set "ingressClass.names={nginr,nginx}"', '. Both serve the same Ingresses now.'],
        ['Try your sites', ' with ', 'curl --resolve', ' and the address of nginr.'],
        ['Read the log', ' of nginr. Lines with ', 'kubernetes:', ' name what it can not do.'],
        ['Point your DNS', ' at nginr, wait, and remove ingress-nginx.'],
      ],
    },
    traefik: {
      say: 'Paste the labels or tags of an app, and you get those for nginr. It is the same for Compose, Swarm and Nomad.',
      read: traefik, ask: 'Paste your labels', hint: 'labels:\n  - traefik.http.routers.shop.rule=Host(`shop.example.com`)', none: 'There is no label of Traefik in it.',
      sample: 'labels:\n  - traefik.enable=true\n  - traefik.http.routers.shop.rule=Host(`shop.example.com`)\n  - traefik.http.routers.shop.tls.certresolver=le\n  - traefik.http.routers.shop.middlewares=slow,office\n  - traefik.http.middlewares.slow.ratelimit.average=20\n  - traefik.http.middlewares.office.ipallowlist.sourcerange=203.0.113.0/24\n  - traefik.http.services.shop.loadbalancer.server.port=3000',
      steps: [
        ['Set up nginr', ' on other ports, such as 8080 and 8443, beside Traefik.'],
        ['Add the new labels', ' to your apps. Traefik does not mind them.'],
        ['Try your sites', ' with ', 'curl --resolve', ' and those ports.'],
        ['Stop Traefik', ', give nginr the ports 80 and 443, and remove the old labels.'],
      ],
    },
  };
  let from = 'nginx';
  const judge = () => {
    const f = FROM[from];
    const { rows, made } = f.read(paste.value);
    found.textContent = '';
    if (!rows.length) {
      const some = paste.value.trim();
      found.append(make('h3', '', some ? 'Nothing special in here' : f.ask));
      found.append(make('p', '', some ? f.none : 'You see what works and what needs your attention. It stays in your browser.'));
      if (!some) {
        const b = make('button', 'btn plain', 'Show me one');
        b.type = 'button';
        b.addEventListener('click', () => { paste.value = f.sample; judge(); });
        found.append(b);
      }
      return;
    }
    const order = ['stop', 'not', 'works', 'skip'];
    const sorted = rows.sort((a, b) => order.indexOf(a[1][0]) - order.indexOf(b[1][0]));
    const bad = sorted.filter(([, [s]]) => s === 'stop').length;
    found.append(make('h3', '', bad ? `${bad} of ${sorted.length} ${bad === 1 ? 'needs' : 'need'} your attention` : made ? 'Here are your new ones' : 'This works as it is'));
    if (made) {
      const pre = make('pre', 'made');
      pre.append(make('code', '', made));
      found.append(pre);
    } else found.append(make('p', '', bad ? 'A site with one of these answers 503 until you change it, so that nothing is open by accident.' : 'You can point your DNS at nginr after a test.'));
    const ul = make('ul');
    sorted.forEach(([k, [s, about]]) => {
      const li = make('li', s === 'stop' ? 'bad' : '');
      li.append(make('code', '', k), make('span', `state ${s}`, s === 'stop' && made !== undefined ? 'By hand' : WORD[s]), make('span', 'about', about));
      ul.append(li);
    });
    found.append(ul);
  };
  const choose = name => {
    if (from !== name) paste.value = '';
    from = name;
    press(froms, froms.find(b => b.dataset.from === name));
    $('[data-from-say]').textContent = FROM[name].say;
    paste.placeholder = FROM[name].hint;
    $('.steps4').replaceChildren(...FROM[name].steps.map(([b, a, code, end]) => {
      const li = make('li');
      li.append(make('b', '', b), a);
      if (code) li.append(make('code', '', code), end);
      return li;
    }));
    $('[data-unneeded]').hidden = name !== 'nginx';
    judge();
  };
  froms.forEach(b => b.addEventListener('click', () => choose(b.dataset.from)));
  paste.addEventListener('input', judge);
  window.NOT_NEEDED.forEach(([group, why, names]) => {
    const d = make('div');
    d.append(make('h3', '', group), make('p', '', why), make('p', 'names', names.join(', ')));
    $('[data-unneeded] > div').append(d);
  });

  // the switch itself
  const switches = all('[data-place]');
  const tell = () => follow.forEach(f => f(PLACES[view.place]));
  const move = (name, keep) => {
    view.place = name;
    switches.forEach(b => b.setAttribute('aria-pressed', String(b.dataset.place === name)));
    all('[data-only]').forEach(e => { e.hidden = (e.dataset.only === 'kubernetes') !== kube(); });
    all('[data-name]').forEach(e => { e.textContent = PLACES[name].name; });
    $('[data-new]').hidden = name === 'compose';
    choose(kube() ? 'nginx' : 'traefik');
    tell();
    if (keep) history.replaceState(null, '', `?on=${name}${location.hash}`);
  };
  switches.forEach(b => b.addEventListener('click', () => move(b.dataset.place, true)));
  const asked = new URLSearchParams(location.search).get('on');
  move(PLACES[asked] ? asked : 'compose');

  // apps come and go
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
        says.textContent = 'You put a host name on your blog. nginr orders a certificate for it.';
        await wait(1500);
      }
      pods.slice(2).forEach(p => { p.up = on; p.g.classList.toggle('gone', !on); });
      blog.style.opacity = on ? 1 : 0;
      says.textContent = on ? 'Visitors reach the blog. Nothing was restarted.' : 'You took the host name off, and the blog is not public anymore.';
      $('[data-do="add"]').textContent = on ? 'Take it off' : 'Add an app';
    },
    lose: async () => {
      const p = pods[1];
      p.up = false;
      p.g.classList.add('gone');
      says.textContent = 'One copy is gone. nginr hears of it, and visitors go to the other one.';
      await wait(3200);
      p.g.classList.remove('gone');
      await wait(500);
      p.up = true;
      says.textContent = 'There is a new one, and it gets visitors as soon as it is ready.';
    },
    roll: async () => {
      for (const [i, d] of desks.entries()) {
        d.up = false;
        says.textContent = `nginr ${i + 1} of 3 finishes what it has begun and gets no new visitors.`;
        await wait(700);
        d.g.classList.add('rest');
        await wait(1100);
        d.g.classList.remove('rest');
        d.up = true;
        await wait(300);
      }
      says.textContent = 'nginr is new, and nobody saw an error. In our test in Kubernetes 70,837 of 70,837 requests were answered during two updates.';
    },
  };
  const buttons = all('[data-do]');
  buttons.forEach(b => b.addEventListener('click', async () => {
    buttons.forEach(x => { x.disabled = true; });
    try { await deeds[b.dataset.do](); } finally { buttons.forEach(x => { x.disabled = false; }); }
    b.focus({ preventScroll: true });
  }));
  if (calm) visit();
})();
