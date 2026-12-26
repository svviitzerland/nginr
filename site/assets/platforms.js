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

  all('[data-logo]').forEach(l => {
    const d = document.createElementNS('http://www.w3.org/2000/svg', 'path');
    d.setAttribute('d', window.LOGOS[l.dataset.logo]);
    l.append(d);
  });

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
    networks: [apps]
    labels:
${labels(notes, '      ')}
networks:
  apps: { external: true }`;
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
docker compose -f compose.labels.yaml up -d`, why: 'The file starts nginr, a network with the name apps, and a small helper that lets nginr see which containers run and nothing else. Podman works too.' },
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
  nomad acl policy apply -namespace default -job nginr nginr -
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
  const view = { place: 'kubernetes', want: null, way: 'service' };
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

  // all there is, by the name it has in this place
  const WORD = { works: 'Works', skip: 'Not needed', stop: 'By hand', not: 'Not yet' };
  const list = $('[data-list]');
  const search = $('[data-search]');
  const tabs = all('[data-show]');
  const unneeded = window.NOT_NEEDED.flatMap(([group, why, names]) => names.map(k => [k, 'skip', group, why]));
  let which = 'options';
  const rowsOf = () => {
    if (which === 'gateway') return window.GATEWAY;
    const only = kube() ? window.BOX_ONLY : window.KUBE_ONLY.concat('ignore');
    const own = window.OPTIONS.filter(([k, s]) => (kube() || s === 'works') && !only.includes(k.replace('nginr/', '')));
    return kube() ? own.concat(unneeded) : own;
  };
  const called = k => {
    if (which === 'gateway') return k;
    const name = k.replace('nginr/', '');
    return kube() ? `nginr/${name}` : name === 'host' ? 'nginr' : `nginr.${name}`;
  };
  const look = fresh => {
    $('.tools .tabs').hidden = !kube();
    if (!kube()) which = 'options';
    press(tabs, tabs.find(b => b.dataset.show === which));
    const words = search.value.toLowerCase().split(/\s+/).filter(Boolean);
    const every = rowsOf();
    const rows = every.filter(([k, , group, about]) => { const t = `${called(k)} ${group} ${about}`.toLowerCase(); return words.every(w => t.includes(w) || k.includes(w.replace(/^.*[./](?=.)/, ''))); });
    list.replaceChildren();
    if (fresh) list.scrollTop = 0;
    // what works comes first in each group, and what nobody needs is only found
    const shown = words.length ? rows : rows.filter(([, s]) => s !== 'skip');
    new Set(shown.map(r => r[2])).forEach(group => {
      list.append(make('h3', '', group));
      shown.filter(r => r[2] === group).forEach(([k, s, , about]) => {
        const row = make('div', 'row');
        row.append(make('code', '', called(k)), make('span', '', about), make('b', `state ${s}`, WORD[s]));
        list.append(row);
      });
    });
    if (!shown.length) list.append(make('p', 'none', 'Nothing found. Try another word, or write it as a snippet and use import.'));
    const skipped = every.filter(([, s]) => s === 'skip').length;
    $('[data-count]').textContent = words.length ? `${shown.length} found` : `${every.filter(([, s]) => s === 'works').length} work${skipped ? `, and ${skipped} settings of ingress-nginx are not needed anymore` : ''}.`;
  };
  follow.push(() => look(true));
  tabs.forEach(b => b.addEventListener('click', () => { which = b.dataset.show; look(true); }));
  search.addEventListener('input', () => look(true));

  // what becomes of what somebody has now
  const NGINX = 'nginx.ingress.kubernetes.io/';
  const known = new Map(window.OPTIONS.map(([k, state, , about]) => [k.replace('nginr/', ''), [state, about]]));
  window.NOT_NEEDED.forEach(([, why, names]) => names.forEach(k => known.set(k, ['skip', why])));
  const nginx = text => {
    const out = new Map();
    const values = new Map();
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
      if (v && !/^[|>]/.test(v)) values.set(m[2], v);
    });
    // one app behind one host fits on its Service, anything else stays an Ingress
    const all = re => [...new Set([...text.matchAll(re)].map(m => m[1]))];
    const hosts = all(/^\s*-\s*host:\s*["']?([^"'\s]+)/gm);
    const apps = all(/^\s*service:\s*\n\s*name:\s*["']?([^"'\s]+)/gm);
    const paths = all(/^\s*(?:-\s*)?path:\s*["']?([^"'\s]+)/gm);
    const plain = hosts.length && apps.length === 1 && paths.length < 2 && !/[*$()\\]/.test(paths[0] || '') && !out.has('rewrite-target') && !out.has('use-regex');
    if (!plain) return { rows: [...out] };
    const lines = [`nginr/host: ${hosts.join(', ')}`];
    if (paths[0] && paths[0] !== '/') lines.push(`nginr/path: ${paths[0]}`);
    out.forEach(([state], k) => { if (state === 'works' && values.has(k) && !(/ssl-redirect$/.test(k) && values.get(k) === 'true')) lines.push(`nginr/${k}: ${quote(values.get(k))}`); });
    return { rows: [...out], made: `# on the Service ${apps[0]}\nannotations:\n${lines.map(l => `  ${l}`).join('\n')}` };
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
      read: nginx, hint: 'Paste an Ingress', none: 'There is no annotation of ingress-nginx in it, so it works with nginr as it is.',
      keep: 'You can also keep your Ingress. nginr reads it as it is.',
      sample: `apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: shop
  annotations:
    cert-manager.io/cluster-issuer: letsencrypt
    ${NGINX}ssl-redirect: "true"
    ${NGINX}proxy-body-size: 50m
    ${NGINX}proxy-buffer-size: 16k
    ${NGINX}limit-rps: "20"
spec:
  ingressClassName: nginx
  tls:
    - hosts: [shop.example.com]
      secretName: shop-tls
  rules:
    - host: shop.example.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: shop
                port:
                  number: 80`,
      steps: ['Install nginr beside it', 'Try your sites', 'Read the log', 'Point your DNS at nginr'],
      guide: 'platforms/kubernetes.md#coming-from-ingress-nginx',
    },
    traefik: {
      read: traefik, hint: 'Paste the labels of an app', none: 'There is no label of Traefik in it.',
      sample: 'labels:\n  - traefik.enable=true\n  - traefik.http.routers.shop.rule=Host(`shop.example.com`)\n  - traefik.http.routers.shop.entrypoints=websecure\n  - traefik.http.routers.shop.tls.certresolver=le\n  - traefik.http.routers.shop.middlewares=slow,office\n  - traefik.http.middlewares.slow.ratelimit.average=20\n  - traefik.http.middlewares.office.ipallowlist.sourcerange=203.0.113.0/24\n  - traefik.http.services.shop.loadbalancer.server.port=3000',
      steps: ['Start nginr on other ports', 'Add the new labels', 'Try your sites', 'Swap the ports'],
      guide: 'migrate/traefik.md',
    },
  };
  const count = text => text.split('\n').filter(l => l.trim() && !l.trim().startsWith('#')).length;
  let from = '';
  const judge = () => {
    const f = FROM[from];
    const text = paste.value.trim();
    const { rows, made } = f.read(text);
    found.replaceChildren();
    if (!text) {
      found.append(make('h3', '', 'Paste yours on the left'), make('p', '', 'It stays in your browser.'));
      return;
    }
    if (!rows.length && !made) {
      found.append(make('h3', '', 'Nothing to change'), make('p', '', f.none));
      return;
    }
    const byHand = rows.filter(([, [s]]) => s === 'stop');
    const [a, b] = [count(text), made ? count(made) : 0];
    found.append(make('h3', '', made && b < a ? `${a} lines become ${b}` : byHand.length ? 'Almost there' : 'This works as it is'));
    if (made) {
      const file = make('div', 'made');
      const copy = make('button', 'copy', 'Copy');
      copy.type = 'button';
      const pre = make('pre');
      pre.append(make('code', '', made));
      file.append(copy, pre);
      found.append(file);
      if (f.keep && !byHand.length) found.append(make('p', '', f.keep));
    } else if (!byHand.length) found.append(make('p', '', 'Point your DNS at nginr and you are done.'));
    const list = (all, to) => {
      const ul = make('ul');
      all.forEach(([k, [s, about]]) => {
        const li = make('li', s === 'stop' ? 'bad' : '');
        li.append(make('code', '', k), make('span', `state ${s}`, WORD[s]), make('span', 'about', about));
        ul.append(li);
      });
      to.append(ul);
    };
    if (byHand.length) {
      found.append(make('h4', '', `${byHand.length} to do by hand`));
      if (from === 'nginx') found.append(make('p', '', 'Its site answers 503 until then, so nothing is open by accident.'));
      list(byHand, found);
    }
    const rest = rows.filter(r => !byHand.includes(r));
    if (rest.length) {
      const more = make('details');
      more.append(make('summary', '', 'What happened to each line'));
      list(rest, more);
      found.append(more);
    }
  };
  const choose = name => {
    if (from !== name) paste.value = FROM[name].sample;
    from = name;
    press(froms, froms.find(b => b.dataset.from === name));
    paste.placeholder = FROM[name].hint;
    $('.steps4').replaceChildren(...FROM[name].steps.map(t => make('li', '', t)));
    $('[data-guide]').href = `https://github.com/svviitzerland/nginr/blob/main/docs/${FROM[name].guide}`;
    judge();
  };
  $('[data-clear]').addEventListener('click', () => { paste.value = ''; judge(); paste.focus(); });
  froms.forEach(b => b.addEventListener('click', () => choose(b.dataset.from)));
  paste.addEventListener('input', judge);

  // The same apps, drawn where they run: machines on one floor, nginr on the middle one, which
  // needs no name. The shop is there from the start, the blog comes with a click.
  const ENV = {
    kubernetes: { names: ['node 1', '', 'node 3'], says: 'nginr shares the visitors between your pods.', copy: 'pod', back: 'Kubernetes starts a new one' },
    compose: { names: ['your server'], box: true, says: 'nginr shares the visitors between your containers.', copy: 'container', back: 'Docker starts it again' },
    swarm: { names: ['worker 1', '', 'worker 2'], box: true, says: 'nginr runs on a manager and finds your containers on every server.', copy: 'container', back: 'Swarm starts a new one' },
    nomad: { names: ['client 1', '', 'client 3'], says: 'nginr finds your jobs on every server.', copy: 'instance', back: 'Nomad starts a new one' },
  };
  const svg = $('[data-scene]');
  const says = $('[data-says]');
  const buttons = all('[data-do]');
  let now = null;
  const stage = name => {
    const env = ENV[name];
    const s = window.Iso(svg, 19);
    const me = { env, s, turn: 0, apps: [] };
    const rows = [0, 1, 2];
    const one = env.names.length === 1;
    const Y = i => 1.35 + i * 3;
    const top = 0.8;
    const lane = 2.9;
    s.block(-5.6, -0.7, -0.35, 13.3, 10.1, 0.35, 'ground');
    env.names.forEach((words, i) => {
      const g = s.group('server');
      s.block(0, i * 3, 0, 7, one ? 8.7 : 2.7, top, '', g);
      if (words) s.paint(g, 0, i * 3 + 0.22, 0.26, 0.5, words);
    });
    const wire = pts => s.path(pts, 'wire');
    // from the visitor to the front of the machine and up to nginr
    const come = [[-3.4, Y(1), 0], [0, Y(1), 0], [0, Y(1), top], [0.5, Y(1), top]];
    wire(come);
    wire([[2.2, Y(1), top], [lane, Y(1), top]]);
    wire([[lane, Y(0), top], [lane, Y(2), top]]);
    rows.forEach(i => wire([[lane, Y(i), top], [3.5, Y(i), top]]));
    const place = (kind, i, x, y, w, d, h) => {
      const g = s.group('pod');
      s.block(x, y - d / 2, top, w, d, h, kind === 's' ? 'warm' : 'open', g);
      if (env.box) for (let k = 0.24; k < w - 0.2; k += 0.36) s.face(g, 'rib', [[x + k, y + d / 2, top + h - 0.14], [x + k + 0.14, y + d / 2, top + h - 0.14], [x + k + 0.14, y + d / 2, top + 0.14], [x + k, y + d / 2, top + 0.14]]);
      const q = { kind, g, up: kind === 's', to: [[lane, Y(i), top], [x, Y(i), top]] };
      g.classList.toggle('gone', !q.up);
      me.apps.push(q);
    };
    rows.forEach(i => {
      const size = env.box ? [1.75, 1.2, 1.2] : [1.5, 1.5, 1.4];
      place('b', i, 3.5 + size[0] + 0.08, Y(i), ...size);
      place('s', i, 3.5, Y(i), ...size);
    });
    me.mid = s.group();
    const g = s.group('desk');
    s.block(0.5, Y(1) - 0.85, top, 1.7, 1.7, 1.75, 'lit', g);
    s.sign(g, 0.48, Y(1) - 0.63, top + 0.25, 1.25, '../assets/logo-dark.svg');
    s.laptop(-5, Y(1) - 1.3);
    // the sign of the place
    const post = s.group('post');
    s.block(-5.3, 8.5, 0, 2.4, 0.25, 2.4, '', post);
    s.flat(post, -5, 8.77, 0.3, 1.8, window.LOGOS[name]);
    s.fit(6);
    svg.getAnimations().forEach(a => a.cancel());
    if (!calm && now) svg.animate([{ opacity: 0, transform: 'translateY(14px)' }, { opacity: 1, transform: 'none' }], { duration: 420, easing: 'cubic-bezier(0.16, 1, 0.3, 1)' });
    now = me;
    says.textContent = env.says;
    buttons.forEach(b => { b.disabled = false; });
    $('[data-do="add"]').textContent = 'Add an app';
    $('[data-do="roll"]').hidden = name === 'compose';
    me.visit = async () => {
      const up = me.apps.filter(q => q.up);
      me.turn += 1;
      const q = up[me.turn % up.length];
      await s.run(come, { v: 9 });
      if (now !== me) return;
      await s.run([[1.4, Y(1), top], [lane, Y(1), top], ...q.to], { v: 9, under: me.mid });
    };
  };
  let seen = false;
  new IntersectionObserver(e => { seen = e[0].isIntersecting; }).observe(svg);
  if (!calm) setInterval(() => { if (seen && !document.hidden) now.visit(); }, 1000);
  const put = (q, up) => { q.up = up; q.g.classList.toggle('gone', !up); };
  // each step ends early if somebody has moved on to another place
  const deeds = {
    add: async (me, say) => {
      const blog = me.apps.filter(q => q.kind === 'b');
      const on = !blog[0].up;
      if (on) {
        say('You put one line on your blog. nginr gets a certificate for it.');
        await wait(1400);
      }
      blog.forEach(q => put(q, on));
      say(on ? 'Visitors reach the blog. Nothing was restarted.' : 'You took the line off, and the blog is not public anymore.');
      if (now === me) $('[data-do="add"]').textContent = on ? 'Take it off' : 'Add an app';
    },
    lose: async (me, say) => {
      const q = me.apps.filter(a => a.kind === 's')[1];
      put(q, false);
      say(`A ${me.env.copy} is gone. nginr hears of it, and visitors go to the others.`);
      await wait(2800);
      put(q, true);
      say(`${me.env.back}, and it gets visitors as soon as it is ready.`);
    },
    roll: async (me, say) => {
      say(`One ${me.env.copy} after the other is replaced. The others have all visitors meanwhile.`);
      for (const q of me.apps.filter(a => a.kind === 's')) {
        put(q, false);
        await wait(900);
        q.g.classList.add('fresh');
        put(q, true);
        await wait(500);
      }
      say('The new version is online, and nobody had to wait.');
    },
  };
  buttons.forEach(b => b.addEventListener('click', async () => {
    const me = now;
    buttons.forEach(x => { x.disabled = true; });
    await deeds[b.dataset.do](me, words => { if (now === me) says.textContent = words; });
    if (now === me) { buttons.forEach(x => { x.disabled = false; }); b.focus({ preventScroll: true }); }
  }));

  // the switch itself
  const switches = all('[data-place]');
  const tell = () => follow.forEach(f => f(PLACES[view.place]));
  const move = (name, keep) => {
    view.place = name;
    switches.forEach(b => b.setAttribute('aria-pressed', String(b.dataset.place === name)));
    all('[data-only]').forEach(e => { e.hidden = (e.dataset.only === 'kubernetes') !== kube(); });
    stage(name);
    all('[data-name]').forEach(e => { e.textContent = PLACES[name].name; });
    $('[data-new]').hidden = name === 'compose';
    choose(kube() ? 'nginx' : 'traefik');
    tell();
    if (keep) history.replaceState(null, '', `?on=${name}${location.hash}`);
  };
  switches.forEach(b => b.addEventListener('click', () => move(b.dataset.place, true)));
  const asked = new URLSearchParams(location.search).get('on');
  move(PLACES[asked] ? asked : 'kubernetes');
  if (calm) now.visit();
})();
