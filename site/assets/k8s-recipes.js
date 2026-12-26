// What people want, as something to copy. `notes` go on a Service or an Ingress,
// `yaml` is for what needs an object of its own, `values` go to the chart.
window.K8S_RECIPES = {
  'On the web': [
    { name: 'HTTPS', notes: {}, why: 'Nothing to add. nginr orders the certificate and renews it. Port 80 of the name has to lead to nginr.' },
    { name: 'My own certificate', notes: { 'nginr/tls-secret': 'app-tls' }, secret: 'app-tls', why: 'The Secret can come from cert-manager or from you. A new version of it is used at once.' },
    { name: 'Several names', notes: { 'nginr/host': 'app.example.com, www.example.com' }, hosts: ['app.example.com', 'www.example.com'], why: 'Each name gets its own certificate.' },
    { name: 'Only one path', notes: { 'nginr/path': '/api', 'nginr/strip-path': 'true' }, path: '/api', why: 'The app sees /users when a visitor asks for /api/users. Leave strip-path out to keep the path.' },
    { name: 'WebSocket', notes: {}, why: 'Nothing to add. WebSocket, long answers and streams just work.' },
    { name: 'gRPC', notes: { 'nginr/backend-protocol': 'GRPC' }, why: 'Use GRPCS if your app speaks TLS itself.' },
    { name: 'Large uploads', notes: { 'nginr/proxy-body-size': '2g' }, why: 'Anything larger is refused before it reaches your app.' },
    { name: 'Cache', notes: { 'nginr/cache': '10m' }, why: 'Many visitors at once cost your app one request. What the app says in Cache-Control comes first. Each replica has its own cache.' },
  ],
  'Who gets in': [
    { name: 'Firewall', notes: { 'nginr/waf': 'on' }, why: 'Blocks common attacks such as SQL injection. Start with detect to see in the log what it would block.' },
    { name: 'Rate limit', notes: { 'nginr/limit-rps': '10' }, why: 'Ten requests a second for each visitor, with room for a short burst. Each replica counts for itself.' },
    { name: 'Login page', notes: { 'nginr/auth-url': 'http://oauth2-proxy.auth.svc.cluster.local/oauth2/auth', 'nginr/auth-signin': 'https://login.example.com/oauth2/start', 'nginr/auth-response-headers': 'X-Auth-Request-Email' }, why: 'Works with oauth2-proxy, Authelia, Authentik and others. If that service is down, nobody gets in.' },
    { name: 'Password', notes: { 'nginr/auth-type': 'basic', 'nginr/auth-secret': 'users' }, why: 'Make the Secret with  htpasswd -cB auth ana  and  kubectl create secret generic users --from-file=auth.' },
    { name: 'Only my office', notes: { 'nginr/allowlist-source-range': '203.0.113.0/24' }, why: 'nginr has to see the address of the visitor. The chart sets externalTrafficPolicy: Local for that.' },
    { name: 'Client certificates', notes: { 'nginr/auth-tls-secret': 'clients' }, why: 'The Secret holds the authority as ca.crt. Without a certificate from it the visitor gets no answer.' },
  ],
  'New versions': [
    { name: 'Try it on some', only: 'ingress', notes: { 'nginr/canary': 'true', 'nginr/canary-weight': '10' }, title: 'my-app-next', why: 'A second Ingress for the same host. One in ten requests goes to the new version.' },
    { name: 'Try it on testers', only: 'ingress', notes: { 'nginr/canary': 'true', 'nginr/canary-by-header': 'X-Try', 'nginr/canary-by-header-value': 'next' }, title: 'my-app-next', why: 'Only requests with this header go to the new version. A cookie works as well, with canary-by-cookie.' },
    { name: 'Stay at one pod', notes: { 'nginr/affinity': 'cookie' }, why: 'For apps that keep a session in memory. If the pod goes away, the visitor moves to another one.' },
  ],
  'Not only websites': [
    { name: 'A database', yaml: `config:
  sites: |
    tcp/:5432 {
    	proxy postgres.data.svc.cluster.local:5432
    	allow 203.0.113.0/24
    	deny all
    }
service:
  extraPorts:
    - { name: postgres, port: 5432 }`, file: 'values.yaml', why: 'Any TCP service works like this. Open it to as few networks as you can.' },
    { name: 'DNS or a game server', yaml: `config:
  sites: |
    udp/:53 {
    	proxy dns.infra.svc.cluster.local:53
    }
service:
  extraPorts:
    - { name: dns, port: 53, protocol: UDP }`, file: 'values.yaml', why: 'nginr remembers where each client went, so answers come back from the same pod.' },
    { name: 'An AI agent on a leash', yaml: `config:
  sites: |
    egress/:3128 {
    	allow api.github.com *.npmjs.org
    	header api.openai.com Authorization "Bearer {$OPENAI_KEY}"
    }
env:
  - name: OPENAI_KEY
    valueFrom:
      secretKeyRef: { name: openai, key: key }
service:
  insidePorts:
    - { name: egress, port: 3128 }`, file: 'values.yaml', why: 'Set HTTPS_PROXY=http://nginr-inside.nginr:3128 in the pod of the agent. It reaches only these names and never sees the key. The guide about the way out shows how the pod trusts nginr.' },
    { name: 'Everything else', yaml: `config:
  sites: |
    (careful) {
    	header X-Robots-Tag noindex
    	respond /internal/* 404
    }`, file: 'values.yaml', why: 'Write a snippet as in any Nginrfile, then put  nginr/import: careful  on a Service or an Ingress.' },
  ],
};
