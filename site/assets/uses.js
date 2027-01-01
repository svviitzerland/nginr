// The pages about what nginr is for: a picture that plays it, and the steps to set it up.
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
  const page = $('[data-use]');

  const INSTALL = ['Install nginr', [['Terminal', 'curl -fsSL https://raw.githubusercontent.com/svviitzerland/nginr/main/install.sh | sh']]];
  const dns = (...names) => ['Point the name at your server', [['DNS', names.map(n => `${n.padEnd(18)}A   203.0.113.7`).join('\n')]]];
  const RUN = ['Start it', [['Terminal', 'nginr run']]];
  const site = (text, hot = 'reverse_proxy') => ['Write the Nginrfile', [['Nginrfile', text, [hot]]]];

  // The same thing can be said in several ways. Each has steps of its own, and which one is
  // meant is asked above them.
  const START = ['Install nginr and start it', [['Terminal', `${INSTALL[1][0][1]}\n\nnginr run`]]];
  const add = (title, text) => [title, [['Terminal', `# in another terminal\n${text}`, ['nginr']]]];
  const either = (names, title, command, file, hot) => ({
    Command: [START, dns(...names), add(title, command)],
    Nginrfile: [INSTALL, dns(...names), site(file, hot), RUN],
  });
  // the same choice in the places it can be written
  const share = (way, line, label, value, hot) => ({
    ...either(['app.example.com'], 'Add your copies', `nginr site add app.example.com \\\n  app1:3000 app2:3000 app3:3000 \\\n  --balance ${way} --health /health`,
      `app.example.com {\n\treverse_proxy app1:3000 app2:3000 app3:3000 {\n\t\tlb_policy ${line}\n\t\thealth_uri /health\n\t}\n}`, 'lb_policy'),
    Compose: [['Say how to share', [['compose.yaml', `services:\n  app:\n    image: my/app\n    deploy:\n      replicas: 3\n    labels:\n      nginr: app.example.com\n      nginr.port: "3000"\n      nginr.${label}: ${value}`, [hot]]]], ['Turn it on', [['Terminal', 'docker compose up -d']]]],
    Kubernetes: [['Say how to share', [['service.yaml', `apiVersion: v1\nkind: Service\nmetadata:\n  name: app\n  annotations:\n    nginr/host: app.example.com\n    nginr/${label}: ${value}\nspec:\n  selector:\n    app: app\n  ports:\n    - port: 80\n      targetPort: 3000`, [hot]]]], ['Turn it on', [['Terminal', 'kubectl apply -f service.yaml']]]],
  });

  const withAi = (...rest) => ({
    Command: [START, dns('ai.example.com'), add('Open an address for AI', 'nginr ai open ai.example.com'), ...rest],
    Nginrfile: [INSTALL, dns('ai.example.com'), site('ai.example.com {\n\tai\n}', 'ai'), RUN, ...rest],
  });
  const app = model => ['Tell your app', [
    ['Terminal', `export OPENAI_BASE_URL=https://ai.example.com/v1\nexport OPENAI_API_KEY=<your AI key>\n\n# the model to ask for\n${model}`],
    ['Terminal', `export ANTHROPIC_BASE_URL=https://ai.example.com\nexport ANTHROPIC_API_KEY=<your AI key>\n\n# the model to ask for\n${model}`],
  ], ['OpenAI SDK', 'Anthropic SDK']];

  // the last word of each says on which machine it is done
  const [FRONT, APPS, SERVER, HOME, BOTH] = ['nginr server', 'each app server', 'your server', 'your machine', 'both'];

  // `cmd` makes the key and the line for home, `block` is the same in the file
  const tunnel = (names, cmd, to, block, own, at) => {
    const home = (title, to) => [title, [['Terminal', `export NGINR_TUNNEL_KEY=<your tunnel key>\nnginr tunnel ${at} ${to}`, ['nginr tunnel']]], null, HOME];
    return {
      Command: [
        [...INSTALL, null, BOTH],
        [...dns(...names), null, SERVER],
        [...RUN, null, SERVER],
        [...add('Add the tunnel', cmd), null, SERVER],
        home('Run it where the app is', to),
      ],
      Nginrfile: [
        [...INSTALL, null, BOTH],
        [...dns(...names), null, SERVER],
        ['Make a key', [['Terminal', 'openssl rand -hex 32']], null, SERVER],
        ['Write the Nginrfile', [['Nginrfile', `{\n\ttunnel app <your tunnel key>\n}\n\n${block}`, ['tunnel', 'reverse_proxy', 'proxy']]], null, SERVER],
        [...RUN, null, SERVER],
        home('Connect your app', `--name app ${own}`),
      ],
    };
  };

  // `pick` says which one gets the next visitor, `v` is who asks
  const least = all => all.reduce((a, b) => ((b.open + 1) * b.ms < (a.open + 1) * a.ms ? b : a));
  const USES = {
    // `files` says what lies on each row, `asks` what is asked for and which row has it
    'web-server': {
      static: {
        lede: 'Put your files in a folder. nginr shows them to the world, with HTTPS.',
        names: ['pages', 'styles', 'images'], files: true, deeds: ['again', 'missing'],
        asks: [['/', 0], ['/style.css', 1], ['/cat.jpg', 2]],
        says: 'Pages and styles get smaller on the way. Images are small already.',
        how: either(['example.com'], 'Show your folder', 'nginr site add example.com /srv/www', 'example.com {\n\troot * /srv/www\n\tencode\n\tfile_server\n}', 'file_server'),
      },
      app: {
        lede: 'For React, Vue and the like. Every address of the app leads to the same page.',
        names: ['page', 'scripts', 'images'], files: true, deeds: ['again', 'hidden'],
        asks: [['/', 0], ['/about', 0], ['/cart', 0], ['/app.js', 1], ['/about', 0], ['/logo.png', 2]],
        says: 'There is no file for /about or /cart, so index.html answers. The app does the rest.',
        how: either(['example.com'], 'Show your app', 'nginr site add example.com /srv/app --spa', 'example.com {\n\troot * /srv/app\n\tencode\n\ttry_files {path} /index.html\n\tfile_server\n}', 'try_files'),
      },
      php: {
        lede: 'For WordPress, Laravel and your own scripts. PHP makes the pages, nginr does the rest.',
        names: ['PHP', null, 'images'], files: true, deeds: ['hidden'],
        asks: [['/', 0], ['/blog', 0], ['/cat.jpg', 2]],
        says: 'Pages go through PHP. Images come straight from the disk.',
        how: either(['example.com'], 'Show your folder', 'nginr site add example.com /var/www/html --php', 'example.com {\n\troot * /var/www/html\n\tencode\n\tphp_fastcgi unix//run/php/php-fpm.sock\n\tfile_server\n}', 'php_fastcgi'),
      },
    },
    'load-balancer': {
      smart: {
        lede: 'The copy that answers soonest gets the next visitor. A slow one gets fewer, and one that fails gets none.',
        names: ['copy 1', 'copy 2', 'copy 3'], deeds: ['slow', 'lose'],
        says: 'nginr counts what is open and how long answers take.',
        slow: 'Copy 2 got slow. The visitors go to the other two.',
        pick: up => {
          const best = least(up);
          // one that nobody asks is tried again now and then
          const idle = up.find(c => c !== best && !c.open && c.passed > 7);
          up.forEach(c => { c.passed += 1; });
          (idle || best).passed = 0;
          return idle || best;
        },
        how: share('smart', 'smart', 'load-balance', 'smart', 'load-balance'),
      },
      turns: {
        lede: 'Every copy gets its turn, one after the other. This is the default, and good if all of them are the same.',
        names: ['copy 1', 'copy 2', 'copy 3'], deeds: ['slow', 'lose'],
        says: 'One, two, three, and again from the start.',
        slow: 'Copy 2 got slow, and still gets every third visitor. They have to wait.',
        pick: (up, v, me) => up[(me.turn += 1) % up.length],
        how: share('round_robin', 'round_robin', 'load-balance', 'round_robin', 'load-balance'),
      },
      stay: {
        lede: 'A visitor always comes back to the same copy. For apps that keep a login or a cart in memory.',
        names: ['copy 1', 'copy 2', 'copy 3'], deeds: ['lose'], own: true,
        says: 'A cookie remembers where each visitor belongs.',
        pick: (up, v, me) => {
          const at = me.home[v];
          if (!up.includes(at)) me.home[v] = up[(v * 2 + 1) % up.length];
          return me.home[v];
        },
        how: share('sticky', 'sticky', 'affinity', 'cookie', 'affinity'),
      },
    },
    'reverse-proxy': {
      one: {
        lede: 'nginr stands in front of your app. Visitors get HTTPS, and your app stays as it is.',
        names: [null, 'app', null], deeds: ['plain', 'chat'],
        says: 'The certificate comes by itself and renews itself.',
        pick: up => up[0],
        how: either(['app.example.com'], 'Add your app', 'nginr site add app.example.com localhost:3000', 'app.example.com {\n\treverse_proxy localhost:3000\n}'),
      },
      more: {
        lede: 'Any number of apps on one server. Each has its own name and its own certificate.',
        names: ['app', 'blog', 'wiki'], deeds: ['plain', 'chat'], paint: true,
        says: 'The name in the address says which app it is.',
        pick: (up, v, me) => up[(me.turn += 1) % up.length],
        how: either(['app.example.com', 'blog.example.com', 'wiki.example.com'], 'Add your apps', 'nginr site add app.example.com localhost:3000\nnginr site add blog.example.com localhost:4000\nnginr site add wiki.example.com localhost:5000', 'app.example.com {\n\treverse_proxy localhost:3000\n}\n\nblog.example.com {\n\treverse_proxy localhost:4000\n}\n\nwiki.example.com {\n\treverse_proxy localhost:5000\n}'),
      },
      path: {
        lede: 'One name for everything. What comes after the slash decides which app answers.',
        names: ['/', '/api', '/docs'], deeds: ['plain', 'chat'], paint: true,
        says: 'The path in the address says which app it is.',
        pick: (up, v, me) => up[(me.turn += 1) % up.length],
        how: either(['example.com'], 'Add your apps', 'nginr site add example.com localhost:3000 \\\n  --path /api localhost:4000 \\\n  --path /docs localhost:5000', 'example.com {\n\thandle_path /api/* {\n\t\treverse_proxy localhost:4000\n\t}\n\thandle_path /docs/* {\n\t\treverse_proxy localhost:5000\n\t}\n\thandle {\n\t\treverse_proxy localhost:3000\n\t}\n}', 'reverse_proxy'),
      },
      function: {
        lede: 'Code that only runs while somebody visits. fire starts it in a virtual machine, and nginr gives it a name and HTTPS.',
        names: [null, 'hello.py', null], deeds: ['plain'],
        says: 'The first visitor wakes the function. Without visitors it goes back to sleep.',
        pick: up => up[0],
        how: {
          Command: [
            ['Install fire', [['Terminal', 'git clone https://github.com/svviitzerland/fire\ncd fire && ./build.sh install']]],
            dns('api.example.com'),
            ['Write a function', [['hello.py', 'def handler(event):\n    return {"hello": "world"}']]],
            ['Put it online', [['Terminal', 'fire deploy hello.py --domain api.example.com', ['--domain']]]],
          ],
        },
      },
    },
    tunnel: {
      site: {
        lede: 'For an app behind a router. Visitors reach it through your server, and you open no port.',
        names: [], deeds: ['knock', 'cut'], home: true, docs: 'tunnel',
        says: 'Your machine connects to the server. Visitors come in through that line.',
        how: tunnel(['app.example.com'], 'nginr tunnel add app.example.com', '--to localhost:3000', 'app.example.com {\n\treverse_proxy tunnel/app\n}', '--to localhost:3000', 'app.example.com'),
      },
      ports: {
        lede: 'For SSH, databases and games. They get a port of your server, and the app stays where it is.',
        names: [], deeds: ['knock', 'cut'], home: true, docs: 'tunnel', app: 'ssh',
        says: 'Whoever connects to port 2222 of the server reaches SSH on your machine.',
        how: tunnel(['cloud.example.com'], 'nginr tunnel add cloud.example.com tcp/:2222', '--to localhost:8080 \\\n  --to 2222=localhost:22',
          'cloud.example.com {\n\treverse_proxy tunnel/app\n}\n\ntcp/:2222 {\n\tproxy tunnel/app/ssh\n}', '--to localhost:8080 \\\n  --to ssh=localhost:22', 'cloud.example.com'),
      },
      many: {
        lede: 'One line is enough for all apps of a machine. Each has its own name and its own certificate.',
        names: [], deeds: ['knock', 'cut'], home: true, docs: 'tunnel', app: 'apps',
        says: 'All of them share one line. The name in the address says which app it is.',
        how: tunnel(['cloud.example.com', 'blog.example.com'], 'nginr tunnel add cloud.example.com\nnginr tunnel add blog.example.com --name cloud', '--to localhost:8080 \\\n  --to blog=localhost:3000',
          'cloud.example.com {\n\treverse_proxy tunnel/app\n}\n\nblog.example.com {\n\treverse_proxy tunnel/app/blog\n}', '--to localhost:8080 \\\n  --to blog=localhost:3000', 'cloud.example.com'),
      },
    },
    'mail-proxy': {
      one: {
        lede: 'One address for reading and sending mail. nginr gets the certificate and passes on who may log in.',
        names: [null, 'mail', null], deeds: ['early', 'guess'], docs: 'mail',
        says: 'The mail server decides if a password is right. There are no users to set up in nginr.',
        pick: up => up[0],
        how: either(['mail.example.com'], 'Add your mail server', 'nginr site add mail/mail.example.com 10.0.0.5', 'mail/mail.example.com {\n\tproxy 10.0.0.5\n}', 'proxy'),
      },
      more: {
        lede: 'Everybody uses the same address. The name they log in with decides which server has their mail.',
        names: ['shop', 'team', 'club'], deeds: ['early', 'guess'], docs: 'mail', paint: true, own: true,
        says: 'me@shop.example goes to the first server, me@team.example to the second.',
        pick: (up, v) => up[v % up.length],
        how: { Nginrfile: [INSTALL, dns('mail.example.com'), site('mail/mail.example.com {\n\tuser *@shop.example {\n\t\tproxy 10.0.0.6\n\t}\n\tuser *@team.example {\n\t\tproxy 10.0.0.7\n\t}\n\tproxy 10.0.0.5\n}', 'user'), RUN] },
      },
      auth: {
        lede: 'A service of yours says who gets in and where their mail is. One made for nginx works as it is.',
        names: ['mail 1', 'login', 'mail 2'], deeds: ['early', 'guess'], docs: 'mail', service: true,
        says: 'nginr asks your service first, and then goes to the server it names.',
        pick: (up, v, me) => up[(me.turn += 1) % 2 ? 2 : 0],
        how: { Nginrfile: [INSTALL, dns('mail.example.com'), site('mail/mail.example.com {\n\tauth http://127.0.0.1:9000/auth\n}', 'auth'), RUN] },
      },
    },
    'ai-gateway': {
      any: {
        lede: 'One address for all your models. Your apps never see the real keys.',
        names: ['Claude', 'GPT', 'Gemini'], deeds: [],
        says: 'Your app names a model, and nginr knows where it is.',
        pick: (up, v, me) => up[(me.turn += 1) % up.length],
        how: withAi(['Add your providers', [['Terminal', 'nginr ai add anthropic\nnginr ai add openai\nnginr ai add gemini']]], ['Make a key for your app', [['Terminal', 'nginr ai key web --limit 1M/day']]], app('anthropic/claude-opus-5-6')),
      },
      next: {
        lede: 'If a provider is down or refuses, the next one answers.',
        names: ['Claude', 'GPT', 'local'], deeds: ['lose'], first: true,
        says: 'All go to the first one, as long as it answers.',
        lost: 'The first one is down. The next one answers.', back: 'It is back, and gets all requests again.',
        pick: up => up[0],
        how: withAi(['Add your providers', [['Terminal', 'nginr ai add anthropic\nnginr ai add openai\nnginr ai add ollama']]], ['Give them one name', [['Terminal', 'nginr ai model smart \\\n  anthropic/claude-opus-5-6 \\\n  openai/gpt-4o \\\n  ollama/qwen3\n\nnginr ai key web --models smart']]], app('smart')),
      },
      own: {
        lede: 'Your own machines and the big providers behind one address.',
        names: ['gpu 1', 'gpu 2', 'Claude'], deeds: ['lose'],
        says: 'The machine that has the least to do gets the next request.',
        pick: (up, v, me) => ((me.turn += 1) % 4 ? least(up.filter(c => c.i < 2)) : up[up.length - 1]),
        how: withAi(['Add your machines', [['Terminal', 'nginr ai add gpu \\\n  http://10.0.0.5:8000 \\\n  http://10.0.0.6:8000\n\nnginr ai add anthropic']]], ['Make a key for your app', [['Terminal', 'nginr ai key web']]], app('gpu/qwen3')),
      },
    },
  };
  const FOLDER = [
    ['Go to a folder and show it', [['Terminal', 'nginr file-server --root . --browse']]],
    ['Open it', [['Browser', 'http://localhost:8080']]],
  ];
  const MOMENT = [
    ['Put it in front of your app', [['Terminal', 'nginr reverse-proxy --to localhost:3000']]],
    ['Open it', [['Browser', 'http://localhost:8080']]],
    ['Or with a name and HTTPS', [['Terminal', 'nginr reverse-proxy \\\n  --from app.example.com \\\n  --to localhost:3000']]],
  ];
  const AGENT = [
    ['Make a key', [['Terminal', 'openssl rand -hex 32']], null, FRONT],
    ['Install nginr, start the agent', [['Terminal', `${INSTALL[1][0][1]}\n\nNGINR_AGENT_KEY=<your agent key> nginr agent`, ['NGINR_AGENT_KEY=<your agent key>']]], null, APPS],
    ['Write the key into the Nginrfile', [['Nginrfile', 'app.example.com {\n\treverse_proxy 10.0.0.11:3000 10.0.0.12:3000 {\n\t\tlb_policy smart {\n\t\t\tagent <your agent key>\n\t\t}\n\t}\n}', ['agent']]], null, FRONT],
    ['Let only nginr ask the agent', [['Terminal', '# 10.0.0.2 is the nginr server\nsudo ufw allow from 10.0.0.2 \\\n  to any port 7401 proto udp']], null, APPS],
  ];

  const paint = (code, text, hot = []) => {
    code.textContent = '';
    text.split('\n').forEach((l, i) => {
      if (i) code.append('\n');
      code.append(hot.some(h => `${l.trim()} `.startsWith(`${h} `) || l.includes(`nginr.${h}`) || l.includes(`nginr/${h}`)) ? make('span', 'k', l) : l.startsWith('#') ? make('span', 'c', l) : l);
    });
  };
  const cards = (to, steps, moved, how) => {
    const before = [...to.children].map(b => b.textContent);
    to.replaceChildren();
    steps.forEach(([title, files, names, where], i) => {
      const box = make('div');
      const h = make('h3');
      h.append(make('b', '', String(i + 1)), title);
      if (where) h.append(make('span', where === APPS || where === HOME ? 'at far' : 'at', where));
      const paper = make('div', 'paper');
      const file = make('div', 'file');
      const top = make('header');
      const copy = make('button', 'copy', 'Copy');
      copy.type = 'button';
      const code = make('code');
      const pre = make('pre');
      pre.append(code);
      const name = make('b');
      top.append(name, copy);
      file.append(top, pre);
      copy.addEventListener('click', e => {
        e.stopPropagation();
        navigator.clipboard?.writeText(code.textContent).then(() => window.copied(copy, code));
      });
      const put = n => {
        const [f, text, hot] = files[n];
        name.textContent = f;
        paint(code, text, hot);
        $('.whence', file)?.remove();
        const from = window.secrets(code, how);
        if (from) file.append(from);
      };
      paper.append(file);
      if (names) {
        const tabs = make('div', 'tabs');
        tabs.setAttribute('role', 'group');
        tabs.setAttribute('aria-label', title);
        const all = names.map((n, k) => {
          const b = make('button', '', n);
          b.type = 'button';
          b.addEventListener('click', () => { press(all, b); put(k); });
          return b;
        });
        tabs.append(...all);
        paper.append(tabs);
        press(all, all[0]);
      }
      box.append(h, paper);
      to.append(box);
      put(0);
      // only what is another step now comes in anew
      if (moved && !calm && before[i] !== box.textContent) {
        box.animate([{ opacity: 0, transform: 'translateY(18px)' }, { opacity: 1, transform: 'none' }], { duration: 420, delay: i * 55, easing: 'cubic-bezier(0.16, 1, 0.3, 1)', fill: 'backwards' });
      }
    });
  };
  const press = (list, one) => list.forEach(b => b.setAttribute('aria-pressed', String(b === one)));

  // Visitors on the left, nginr in the middle, and who answers on the right. What waits at one
  // of them lies on its roof.
  const svg = $('[data-scene]');
  const says = $('[data-says]');
  const ice = page.dataset.use === 'ai-gateway';
  const [Y, top] = [i => 1.35 + i * 3, 0.8];
  const [IN, OUT, X] = [-2.6, 2.4, 4.4];
  let now = null;
  const enter = me => {
    me.s.fit(6);
    svg.getAnimations().forEach(a => a.cancel());
    if (!calm && now) svg.animate([{ opacity: 0, transform: 'translateY(14px)' }, { opacity: 1, transform: 'none' }], { duration: 420, easing: 'cubic-bezier(0.16, 1, 0.3, 1)' });
    now = me;
  };
  const stack = (s, to, x, y, z) => [0, 1, 2, 3].map(k => {
    const c = s.group('wait');
    to.append(c);
    s.block(x + 0.8 - Math.floor(k / 2) * 0.62, y - 0.6 + (k % 2) * 0.68, z, 0.44, 0.44, 0.44, 'open', c);
    return c;
  });

  // Two places with nothing between them but one line, and a wall around the second.
  const house = use => {
    const s = window.Iso(svg, 19);
    const me = { use, s, up: false, here: 0 };
    const [mid, side, edge, wall] = [Y(1), -3.1, 0.9, 3.9];
    s.block(wall, 0.6, -0.35, 6.9, 7.5, 0.35, 'ground');
    s.path([[6.4, mid, 0], [8.2, mid, 0]], 'wire');
    const app = s.group('pod');
    s.block(8.1, mid - 0.95, 0, 1.9, 1.9, 1.6, 'warm', app);
    s.paint(app, 8.1, mid, 0.7, 0.56, use.app || 'app').firstChild.setAttribute('text-anchor', 'middle');
    const cubes = stack(s, app, 8.25, mid, 1.6);
    me.inside = s.group();
    const desk = s.group('desk');
    s.block(5, mid - 0.75, 0, 1.5, 1.5, 1.65, 'lit', desk);
    s.sign(desk, 4.98, mid - 0.5, 0.5, 1, '../assets/logo-dark.svg');
    me.wall = s.group('server');
    s.block(wall, 0.6, 0, 0.3, 7.5, 0.9, '', me.wall);
    s.paint(me.wall, wall, 2.05, 0.24, 0.52, 'router').firstChild.setAttribute('text-anchor', 'middle');
    s.block(-6.5, -0.7, -0.35, 8.1, 10.1, 0.35, 'ground');
    [0, 1, 2].forEach(i => s.path([[-4, Y(i), 0], [side, Y(i), 0], [side, mid, 0]], 'wire'));
    s.path([[side, mid, 0], [-1.8, mid, 0]], 'wire');
    me.far = s.group('tube');
    s.block(edge, mid - 0.32, 0, wall - edge, 0.64, 0.62, '', me.far);
    const box = s.group('server');
    s.block(-1.9, mid - 1.45, 0, 2.8, 2.9, top, '', box);
    s.paint(box, -1.9, mid, 0.2, 0.52, 'server').firstChild.setAttribute('text-anchor', 'middle');
    const front = s.group('desk');
    s.block(-1.35, mid - 0.95, top, 1.8, 1.9, 1.9, 'lit', front);
    s.sign(front, -1.37, mid - 0.68, top + 0.28, 1.36, '../assets/logo-dark.svg');
    me.front = s.group();
    [0, 1, 2].forEach(i => s.laptop(-6, Y(i) - 1.3, s.group()));
    enter(me);

    me.come = v => [[-4.2, Y(v), 0], [side, Y(v), 0], [side, mid, 0], [-1.9, mid, 0]];
    const z = 0.3;
    me.line = on => { me.up = on; me.far.classList.toggle('on', on); };
    // home is the one that calls, so this goes from right to left
    me.call = async () => {
      await go(me, [[5, mid, z], [wall, mid, z]], { v: 7, under: me.wall });
      await go(me, [[wall, mid, z], [edge, mid, z]], { v: 7, under: me.far });
      if (now === me) me.line(true);
    };
    let v = 0;
    me.visit = async () => {
      if (me.held || (!me.up && !me.lost)) return;
      const who = (v += 1) % 3;
      await go(me, me.come(who), { v: 8, under: me.front });
      if (now !== me) return;
      if (!me.up) { await go(me, [...me.come(who)].reverse(), { v: 7, tone: 'evil', under: me.front }); return; }
      await go(me, [[edge, mid, z], [wall, mid, z]], { v: 9, under: me.far });
      await go(me, [[wall, mid, z], [5, mid, z]], { v: 9, under: me.wall });
      await go(me, [[6.5, mid, 0], [8.1, mid, 0]], { v: 9, under: me.inside });
      if (now !== me) return;
      me.here = Math.min(4, me.here + 1);
      cubes.forEach((c, k) => c.classList.toggle('on', k < me.here));
      await wait(900);
      me.here -= 1;
      cubes.forEach((c, k) => c.classList.toggle('on', k < me.here));
    };
    if (calm) me.line(true);
    else wait(500).then(me.call);
    return me;
  };
  const stage = use => {
    if (use.home) return house(use);
    const s = window.Iso(svg, 19);
    const me = { use, s, turn: -1, home: [], all: [], asks: [] };
    s.block(-6.5, -0.7, -0.35, 14.3, 10.1, 0.35, 'ground');
    use.names.forEach((n, i) => {
      if (!n) return;
      const g = s.group('server');
      s.block(3.6, i * 3, 0, 3.6, 2.7, top, '', g);
      s.paint(g, 3.6, Y(i), 0.26, 0.46, n).firstChild.setAttribute('text-anchor', 'middle');
    });
    const wire = (pts, cls = 'wire') => s.path(pts, cls);
    [0, 1, 2].forEach(i => wire([[-4, Y(i), 0], [IN, Y(i), 0], [IN, Y(1), 0]]));
    wire([[IN, Y(1), 0], [-0.8, Y(1), 0]]);
    wire([[1, Y(1), 0], [OUT, Y(1), 0]]);
    use.names.forEach((n, i) => {
      if (!n) return;
      wire([[OUT, Y(1), 0], [OUT, Y(i), 0], [3.6, Y(i), 0]]);
    });
    use.names.forEach((n, i) => {
      if (!n) return;
      const g = s.group(`pod${use.paint ? ` c${i}` : ''}`);
      const pile = use.files && n !== 'PHP';
      if (pile) [0, 1, 2, 3].forEach(k => s.block(X + (k % 2) * 0.12, Y(i) - 0.85 + (k % 2) * 0.1, top + k * 0.3, 1.9, 1.6, 0.17, k === 3 ? 'open' : 'warm', g));
      else s.block(X, Y(i) - 0.85, top, 2, 1.7, 1.35, ice ? 'frost' : 'warm', g);
      const cubes = pile ? [] : [0, 1, 2, 3, 4, 5].map(k => {
        const c = s.group('wait');
        g.append(c);
        s.block(X + 1.3 - Math.floor(k / 2) * 0.58, Y(i) - 0.6 + (k % 2) * 0.68, top + 1.35, 0.44, 0.44, 0.44, 'open', c);
        return c;
      });
      const c = { i, g, cubes, up: true, open: 0, here: 0, ms: 900, passed: 0, pile, busy: false, to: [[1, Y(1), 0], [OUT, Y(1), 0], [OUT, Y(i), 0], [3.6, Y(i), 0]] };
      me.all.push(c);
    });
    me.mid = s.group();
    const g = s.group('desk');
    s.block(-0.8, Y(1) - 0.95, 0, 1.9, 1.9, 2.1, 'lit', g);
    s.sign(g, -0.82, Y(1) - 0.7, 0.36, 1.4, '../assets/logo-dark.svg');
    if (use.files) {
      me.kept = s.group('wait');
      s.block(-0.35, Y(1) - 0.5, 2.1, 1, 1, 0.17, 'open', me.kept);
    }
    me.front = s.group();
    [0, 1, 2].forEach(i => {
      const l = s.group(use.own ? `c${i}` : '');
      if (ice) {
        s.block(-6, Y(i) - 0.8, 0, 1.6, 1.6, 1.2, 'open', l);
        s.paint(l, -6, Y(i), 0.42, 0.5, 'app').firstChild.setAttribute('text-anchor', 'middle');
      } else s.laptop(-6, Y(i) - 1.3, l);
      // what it asks for stands on its screen
      if (use.files) me.asks.push(s.paint(l, -4.52, Y(i) - 1.02, 0.95, 0.44, use.asks[i][0]).firstChild);
    });
    enter(me);
    me.show = c => c.cubes.forEach((q, k) => q.classList.toggle('on', c.up && k < c.here));
    me.come = v => [[-4.2, Y(v), 0], [IN, Y(v), 0], [IN, Y(1), 0], [-0.8, Y(1), 0]];
    // one after the other, as an app with one worker
    const work = async c => {
      if (c.busy) return;
      c.busy = true;
      while (c.here > 0 && now === me) {
        await wait(c.ms);
        c.here = Math.max(0, c.here - 1);
        c.open = Math.max(0, c.open - 1);
        me.show(c);
      }
      c.busy = false;
    };
    let v = 0;
    const ask = async () => {
      const who = v % 3;
      const [path, row] = use.asks[(v += 1, v - 1) % use.asks.length];
      if (me.held) return;
      me.asks[who].textContent = path;
      await go(me, me.come(who), { v: 9, under: me.front });
      const c = me.all.find(q => q.i === row);
      await go(me, c.to, { v: 10, under: me.mid });
      if (now !== me) return;
      if (!c.pile) {
        c.here += 1;
        me.show(c);
        await wait(700);
        c.here -= 1;
        me.show(c);
      }
      await sheet(me, c, who, use.names[row] !== 'images');
    };
    me.visit = use.files ? ask : async () => {
      const who = (v += 1) % 3;
      const tone = `${ice ? 'ice ' : ''}${use.own ? `c${who}` : ''}`;
      await s.run(me.come(who), { v: 8, tone, under: me.front });
      if (use.service && now === me) {
        await s.run(me.all[1].to, { v: 12, tone, under: me.mid });
        await go(me, [...me.all[1].to].reverse(), { v: 12, tone, under: me.mid });
      }
      const up = me.all.filter(c => c.up);
      if (now !== me || !up.length) return;
      const c = use.pick(up, who, me);
      c.open += 1;
      await s.run(c.to, { v: 9, tone: use.paint ? `c${c.i}` : tone, under: me.mid });
      if (now !== me) return;
      if (!c.up) { c.open = 0; return; }
      c.here = Math.min(6, c.here + 1);
      me.show(c);
      work(c);
    };
    return me;
  };

  // a file on its way back, `c` is where from, or nothing if nginr still has it
  const sheet = (me, c, who, pack) => {
    if (now !== me) return null;
    const home = [...me.come(who)].reverse();
    return me.s.parcel(c ? [...c.to].reverse().concat(home) : home, {
      v: 9, tone: 'open', shape: [0.95, 0.95, 0.16], size: c || !pack ? 1 : 0.5,
      // out of sight once another picture is up
      layer: x => (now === me ? [me.s.svg, x > 0 ? me.mid : me.front] : [me.mid]),
      at: pack ? [[0, g => { g.size = 0.5; }]] : [],
    });
  };
  // nobody else asks while one is shown
  const alone = async (me, path) => {
    me.held = true;
    me.asks[1].textContent = path;
    await go(me, me.come(1), { v: 8, under: me.front });
  };
  const no = async (me, say, text) => {
    say(text);
    await go(me, [...me.come(1)].reverse(), { v: 7, tone: 'evil', under: me.front });
    await wait(1600);
    me.held = false;
  };
  const go = (me, pts, at) => (now === me ? me.s.run(pts, at) : null);
  // each ends early if somebody has moved on to another picture
  const DEEDS = {
    early: ['Log in unencrypted', async (me, say) => {
      say('A mail program wants to log in without encryption.');
      const to = me.come(1);
      await go(me, to, { v: 7, tone: 'evil', under: me.front });
      if (now !== me) return;
      say('nginr says no before the password is sent. It wants encryption first.');
      await go(me, [...to].reverse(), { v: 7, tone: 'evil', under: me.front });
      await wait(1600);
    }],
    guess: ['Guess a password', async (me, say) => {
      say('Somebody tries one password after the other.');
      const to = me.come(2);
      for (let k = 0; k < 4 && now === me; k++) await go(me, to, { v: 13, tone: 'evil', under: me.front });
      if (now !== me) return;
      me.s.burst([-0.8, Y(1), 1], 'evil');
      say('After 20 wrong ones nginr shuts the address out for ten minutes.');
      await wait(2800);
    }],
    knock: ['Try the router', async (me, say) => {
      say('Somebody tries to get in past your server.');
      me.held = true;
      await go(me, [[-4.2, Y(2), 0], [3.9, Y(2), 0]], { v: 7, tone: 'evil', under: me.front });
      if (now !== me) return;
      me.s.burst([3.9, Y(2), 0.5], 'evil');
      say('Your router lets nobody in, as before. Only your machine can start the line.');
      me.held = false;
      await wait(2600);
    }],
    cut: ['Cut the line', async (me, say) => {
      me.lost = true;
      me.line(false);
      say('The line is gone, so visitors get an error for a moment.');
      await wait(3000);
      if (now !== me) return;
      say('Your machine connects again by itself.');
      await me.call();
      if (now !== me) return;
      me.lost = false;
      say('It is back. You did nothing.');
      await wait(1800);
    }],
    again: ['Ask again', async (me, say) => {
      say('The first time, the page comes from the disk.');
      await alone(me, '/');
      await go(me, me.all[0].to, { v: 9, under: me.mid });
      if (now !== me) return;
      me.kept.classList.add('on');
      await sheet(me, me.all[0], 1, true);
      await wait(500);
      if (now !== me) return;
      say('Now nginr has it in memory, and answers right away.');
      for (let k = 0; k < 3 && now === me; k++) {
        await go(me, me.come(1), { v: 11, under: me.front });
        await sheet(me, null, 1, true);
      }
      await wait(1200);
      me.kept.classList.remove('on');
      me.held = false;
    }],
    missing: ['Ask for a missing page', async (me, say) => {
      say('Somebody asks for a page that is not there.');
      await alone(me, '/old');
      await no(me, say, 'There is no such file, so nginr answers 404.');
    }],
    hidden: ['Ask for a hidden file', async (me, say) => {
      say('Somebody asks for .env, where apps keep their passwords.');
      await alone(me, '/.env');
      await no(me, say, 'nginr answers 404, even if the file is there.');
    }],
    slow: ['Slow one down', async (me, say, b) => {
      const c = me.all[1];
      const slow = c.ms < 1000;
      c.ms = slow ? 3400 : 700;
      c.g.classList.toggle('slow', slow);
      b.textContent = slow ? 'Make it fast again' : 'Slow one down';
      say(slow ? me.use.slow : me.use.says);
    }],
    lose: [ice ? 'Lose one' : 'Lose a copy', async (me, say) => {
      const c = me.all[me.use.first ? 0 : 2];
      if (me.use.own) c.was = [...me.home];
      Object.assign(c, { up: false, open: 0, here: 0 });
      c.g.classList.add('gone');
      me.show(c);
      say(me.use.lost || (me.use.own ? 'A copy is gone. Its visitors move to another one and stay there.' : 'One is gone. The others have all visitors.'));
      await wait(5200);
      c.up = true;
      c.g.classList.remove('gone');
      say(me.use.back || 'It is back, and gets visitors again.');
      await wait(1600);
    }],
    plain: ['Visit without HTTPS', async (me, say) => {
      say('Somebody comes without HTTPS. nginr sends them back to the safe address.');
      const to = me.come(0);
      await go(me, to, { v: 7, tone: 'evil', under: me.front });
      await go(me, [...to].reverse(), { v: 7, tone: 'evil', under: me.front });
      if (now !== me) return;
      say('The browser comes again, this time encrypted.');
      await go(me, to, { v: 7, under: me.front });
      if (now === me) await go(me, me.all[0].to, { v: 8, under: me.mid, tone: me.use.paint ? 'c0' : '' });
    }],
    chat: ['Open a chat', async (me, say) => {
      const c = me.all[me.all.length > 1 ? 1 : 0];
      say('A WebSocket stays open both ways. There is nothing to set up.');
      const all = [me.come(1), c.to];
      const lines = all.map(q => { const l = me.s.path(q, 'wire live'); me.s.svg.insertBefore(l, me.mid); return l; });
      for (let k = 0; k < 4 && now === me; k++) {
        const back = k % 2 === 1;
        const [a, b] = back ? [[...c.to].reverse(), [...me.come(1)].reverse()] : all;
        await go(me, a, { v: 14, under: back ? me.mid : me.front });
        await go(me, b, { v: 14, under: back ? me.front : me.mid });
      }
      lines.forEach(l => l.remove());
    }],
  };
  const deeds = $('[data-deeds]');
  const buttons = me => {
    deeds.replaceChildren(...me.use.deeds.map(d => {
      const b = make('button', '', DEEDS[d][0]);
      b.type = 'button';
      b.addEventListener('click', async () => {
        const all = [...deeds.children];
        all.forEach(x => { x.disabled = true; });
        await DEEDS[d][1](me, t => { if (now === me) says.textContent = t; }, b);
        all.forEach(x => { x.disabled = false; });
        if (now === me && document.activeElement === document.body) b.focus({ preventScroll: true });
      });
      return b;
    }));
    deeds.hidden = !me.use.deeds.length;
  };

  // How to set it up. The choice stays when another tab is opened.
  const steps = $('[data-steps]');
  const title = $('#start h2');
  const row = make('div', 'ask');
  title.before(row);
  row.append(title);
  const choose = use => {
    const names = Object.keys(use.how);
    const pill = window.choice(names, 'How to set it up', n => {
      try { localStorage.setItem('nginr how', n); } catch { /* storage is off */ }
      cards(steps, use.how[n], true, n);
    });
    row.replaceChildren(title, ...(names.length > 1 ? [pill] : []));
    const now = window.chosen(names);
    pill.set(now);
    cards(steps, use.how[now], false, now);
  };

  const ways = [...document.querySelectorAll('[data-way]')];
  const all = USES[page.dataset.use];
  const move = (name, keep) => {
    press(ways, ways.find(b => b.dataset.way === name));
    const use = all[name];
    const me = stage(use);
    buttons(me);
    says.textContent = use.says;
    $('[data-lede]').textContent = use.lede;
    choose(use);
    document.querySelectorAll('[data-only]').forEach(e => { e.hidden = !e.dataset.only.split(' ').includes(name); });
    const docs = $('[data-docs]');
    if (docs) docs.href = `../docs/#${use.docs || page.dataset.use}`;
    if (keep) history.replaceState(null, '', `?with=${name}${location.hash}`);
  };
  if ($('[data-agent]')) cards($('[data-agent]'), AGENT);
  if ($('[data-moment]')) cards($('[data-moment]'), MOMENT);
  if ($('[data-folder]')) cards($('[data-folder]'), FOLDER);
  ways.forEach(b => b.addEventListener('click', () => move(b.dataset.way, true)));
  const asked = new URLSearchParams(location.search).get('with');
  // the tunnel has a page of its own now, and old links lead here
  if (asked === 'tunnel' && page.dataset.use === 'reverse-proxy') location.replace(`../tunnel/${location.hash}`);
  move(Object.hasOwn(all, asked || '') ? asked : Object.keys(all)[0]);
  let seen = false;
  new IntersectionObserver(e => { seen = e[e.length - 1].isIntersecting; }).observe(svg);
  if (calm) now.visit();
  else setInterval(() => { if (seen && !document.hidden) now.visit(); }, all[Object.keys(all)[0]].files ? 1300 : 800);
})();
