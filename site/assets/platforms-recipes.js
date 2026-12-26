// What people want, as something to copy. `notes` go on the app, `kube` replaces them where
// Kubernetes has something better, `snippet` goes into the Nginrfile beside it, and `sites` is
// for what is no website. HOST in it, and a name with @, stand for where an app is.
window.RECIPES = {
  'On the web': [
    { name: 'HTTPS', notes: {}, why: 'Nothing to add. nginr orders the certificate and renews it. Port 80 of the name has to lead to nginr.' },
    { name: 'My own certificate', notes: { import: 'mine' }, snippet: '(mine) {\n\ttls /data/app.pem /data/app.key\n}', why: 'Put the two files where nginr can read them. New files are used after nginr reload.', kube: { notes: { 'tls-secret': 'app-tls' }, why: 'The Secret can come from cert-manager or from you. A new version of it is used at once.' } },
    { name: 'Several names', notes: { host: 'app.example.com, www.example.com' }, why: 'Each name gets its own certificate.' },
    { name: 'Only one path', notes: { path: '/api', 'strip-path': 'true' }, why: 'The app sees /users when a visitor asks for /api/users. Leave strip-path out to keep the path.' },
    { name: 'WebSocket', notes: {}, why: 'Nothing to add. WebSocket, long answers and streams just work.' },
    { name: 'gRPC', notes: { 'backend-protocol': 'GRPC' }, why: 'Use GRPCS if your app speaks TLS itself.' },
    { name: 'Large uploads', notes: { 'proxy-body-size': '2g' }, why: 'Anything larger is refused before it reaches your app.' },
    { name: 'Faster pages', notes: { cache: '10m', compress: 'true' }, why: 'Many visitors at once cost your app one request. What the app says in Cache-Control comes first.' },
    { name: 'At home, not online', notes: { host: 'app.home.arpa', tls: 'internal' }, why: 'nginr signs the certificate itself. Your devices trust it after you have installed its authority once.' },
  ],
  'Who gets in': [
    { name: 'Firewall', notes: { waf: 'on' }, why: 'Blocks common attacks such as SQL injection. Start with detect to see in the log what it would block.' },
    { name: 'Rate limit', notes: { 'limit-rps': '10' }, why: 'Ten requests a second for each visitor, with room for a short burst.' },
    { name: 'Login page', notes: { 'auth-url': 'http://@authelia:9091/api/authz/auth-request', 'auth-signin': 'https://login.example.com', 'auth-response-headers': 'Remote-User' }, why: 'Works with Authelia, Authentik, oauth2-proxy and others. If that service is down, nobody gets in.' },
    { name: 'Password', notes: { 'auth-users': 'ana:HASH' }, why: 'Make the line with  htpasswd -nB ana  and put it in place of ana:HASH. In a compose file write each $ of it twice.', kube: { notes: { 'auth-type': 'basic', 'auth-secret': 'users' }, why: 'Make the Secret with  htpasswd -cB auth ana  and  kubectl create secret generic users --from-file=auth.' } },
    { name: 'Only my office', notes: { 'allowlist-source-range': '203.0.113.0/24' }, why: 'Everybody else gets 403. nginr has to see the address of the visitor, and the files above take care of that.' },
    { name: 'Client certificates', notes: { import: 'clients' }, snippet: '(clients) {\n\ttls {\n\t\tclient_auth {\n\t\t\ttrust_pool file /data/clients.pem\n\t\t}\n\t}\n}', why: 'The file holds the authority. Without a certificate from it the visitor gets no answer.', kube: { notes: { 'auth-tls-secret': 'clients' }, why: 'The Secret holds the authority as ca.crt. Without a certificate from it the visitor gets no answer.' } },
  ],
  'New versions': [
    { name: 'Try it on some', title: 'my-app-next', notes: { canary: 'true', 'canary-weight': '10' }, why: 'The new version runs beside the old one and has the same host. One in ten requests goes to it.' },
    { name: 'Try it on testers', title: 'my-app-next', notes: { canary: 'true', 'canary-by-header': 'X-Try', 'canary-by-header-value': 'next' }, why: 'Only requests with this header go to the new version. A cookie works as well, with canary-by-cookie.' },
    { name: 'Copy real traffic', notes: { 'mirror-target': 'http://@my-app-next:3000' }, why: 'The new version gets a copy of every request. Visitors only see the answers of the old one.' },
    { name: 'Stay at one copy', notes: { affinity: 'cookie' }, why: 'For apps that keep a session in memory. If that copy goes away, the visitor moves to another one.' },
  ],
  'Not only websites': [
    { name: 'A database', sites: 'tcp/:5432 {\n\tproxy HOST:5432\n\tallow 203.0.113.0/24\n\tdeny all\n}', ports: [['postgres', 5432]], why: 'Any TCP service works like this. Open it to as few networks as you can.' },
    { name: 'DNS or a game server', sites: 'udp/:53 {\n\tproxy HOST:53\n}', ports: [['dns', 53, 'UDP']], why: 'nginr remembers where each client went, so answers come back from the same copy.' },
    { name: 'An AI agent on a leash', sites: 'egress/:3128 {\n\tallow api.github.com *.npmjs.org\n\theader api.openai.com Authorization "Bearer {$OPENAI_KEY}"\n}', ports: [['egress', 3128]], why: 'Set HTTPS_PROXY to this port of nginr in the agent. It reaches only these names and never sees the key.' },
    { name: 'Everything else', notes: { import: 'careful' }, snippet: '(careful) {\n\theader X-Robots-Tag noindex\n\trespond /internal/* 404\n}', why: 'Whatever nginr can do fits into a snippet. An app can pick from yours and never bring its own.' },
  ],
};
