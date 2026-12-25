// Writes an Nginrfile from a few choices. Every combination is checked with `nginr validate`.
globalThis.nginrfile = o => {
  const name = o.domain || 'example.com';
  const app = o.app || 'localhost:3000';
  const root = o.root || '/srv/www';
  const on = k => o.extras.includes(k);
  const out = [];
  if (on('h3')) out.push('{', '\tservers {', '\t\tprotocols h1 h2 h3', '\t}', '}', '');
  out.push(`${name} {`);
  if (on('compress')) out.push('\tencode zstd br gzip');
  if (on('waf')) out.push('\twaf');
  if (on('ban')) out.push('\tban 10 in 1m for 1h');
  if (on('limit')) out.push('\trate_limit 100r/s burst 50');
  if (on('headers')) {
    out.push('\theader {', '\t\tStrict-Transport-Security max-age=31536000', '\t\tX-Content-Type-Options nosniff', '\t\tX-Frame-Options DENY', '\t}');
  }
  if (on('log')) out.push('\tlog');
  const proxy = (to, tab = '\t') => {
    const extra = [];
    if (o.kind === 'share') extra.push('lb_policy least_conn');
    if (on('health')) extra.push('health_uri /health');
    if (!extra.length) return [`${tab}reverse_proxy ${to}`];
    return [`${tab}reverse_proxy ${to} {`, ...extra.map(e => `${tab}\t${e}`), `${tab}}`];
  };
  if (o.kind === 'app') out.push(...proxy(app));
  if (o.kind === 'share') out.push(...proxy('app1:8080 app2:8080 app3:8080'));
  if (o.kind === 'ai') out.push('\tai');
  if (o.kind === 'files') out.push(`\troot * ${root}`, '\tfile_server');
  if (o.kind === 'both') {
    out.push('\thandle /api/* {', ...proxy(app, '\t\t'), '\t}', '\thandle {', `\t\troot * ${root}`, '\t\ttry_files {path} /index.html', '\t\tfile_server', '\t}');
  }
  out.push('}');
  if (on('www')) out.push('', `www.${name} {`, `\tredir https://${name}{uri} permanent`, '}');
  if (on('ui')) out.push('', `admin.${name} {`, '\tui', '}');
  return out.join('\n');
};
