#!/usr/bin/env node
// Self-hosted proxy browser. No dependencies, no third-party proxy services.
// Requires Node 18.14+.   Run: node proxy-browser.js   then open http://localhost:8080
const http = require('http');
const dns = require('dns').promises;
const net = require('net');
const crypto = require('crypto');
const { Readable } = require('stream');
const PASSWORD = process.env.PASSWORD || ''; // set this to host it publicly
const PORT = process.env.PORT || 8080;
const HOST = process.env.HOST || (PASSWORD ? '0.0.0.0' : '127.0.0.1');
if (!PASSWORD && !/^(127\.|localhost$|::1$)/.test(HOST)) {
  console.error('Refusing to listen on ' + HOST + ' without a password. Set the PASSWORD environment variable.');
  process.exit(1);
}
const sessions = {}; // session id -> host -> { cookie name: value } (in-memory cookie jars)

// ---------- URL, CSS and HTML rewriting ----------
const SKIP = /^(#|data:|blob:|javascript:|mailto:|tel:|about:)/i;
const rw = (u, base) => {
  u = (u || '').trim();
  if (!u || SKIP.test(u)) return u;
  try {
    const a = new URL(u.replace(/&amp;/g, '&'), base);
    return /^https?:$/.test(a.protocol) ? '/proxy/' + a.href : u;
  } catch { return u; }
};
const rwCss = (css, base) => css
  .replace(/url\(\s*(['"]?)(.*?)\1\s*\)/gi, (m, q, u) => 'url(' + q + rw(u, base) + q + ')')
  .replace(/@import\s+(['"])(.*?)\1/gi, (m, q, u) => '@import ' + q + rw(u, base) + q);

// Injected into every page: routes fetch/XHR/history/window.open through the proxy.
const INJECT = O => String.raw`<script>(function(){
var O=${JSON.stringify(O)};
var R=function(){return O+location.pathname+location.search+location.hash};
var V=function(u){try{var a=new URL(String(u),R());return a.origin===O?a.pathname+a.search+a.hash:u}catch(e){return u}};
var rs=history.replaceState.bind(history);
if(location.pathname.indexOf('/proxy/')===0)rs(history.state,'',(location.pathname.replace(/^\/proxy\/https?:\/\/[^\/]+/i,'')||'/')+location.search+location.hash);
window.__pbO=O;if(window.parent===window.top)document.cookie='pb_site='+encodeURIComponent(O)+'; path=/; SameSite=Lax';
var P=function(u){try{u=String(u);if(/^(data:|blob:|javascript:|#)/.test(u)||u.indexOf('/proxy/')===0)return u;var a=new URL(u,R());return /^https?:/.test(a.protocol)?'/proxy/'+a.href:u}catch(e){return u}};
var f=window.fetch;window.fetch=function(i,o){return f.call(this,(i instanceof Request)?new Request(P(i.url),i):P(i),o)};
var x=XMLHttpRequest.prototype.open;XMLHttpRequest.prototype.open=function(m,u){arguments[1]=P(u);return x.apply(this,arguments)};
['pushState','replaceState'].forEach(function(k){var o=history[k];history[k]=function(s,t,u){return o.call(this,s,t,u==null?u:V(u))}});
var w=window.open;window.open=function(u){arguments[0]=P(u||'');return w.apply(this,arguments)};
try{delete Navigator.prototype.serviceWorker}catch(e){}
})()</script>`;

// Links to the page's own site stay as written (the site's code expects those exact values);
// only other sites go through /proxy/.
const rwAttr = (u, base) => {
  try {
    const s = u.trim();
    if (!s || SKIP.test(s)) return u;
    const a = new URL(s.replace(/&amp;/g, '&'), base);
    if (a.origin !== new URL(base).origin) return rw(u, base);
    return /^(https?:)?\/\//i.test(s) ? a.pathname + a.search + a.hash : u;
  } catch { return u; }
};

const rwHtml = (h, base) => {
  h = h
    .replace(/<base\b[^>]*>/gi, '')
    .replace(/\s(?:integrity|nonce)=(["']).*?\1/gi, '')
    .replace(/(\s(?:href|src|action|poster|formaction|data-src)=)(["'])(.*?)\2/gi, (m, p, q, u) => p + q + rwAttr(u, base) + q)
    .replace(/(\ssrcset=)(["'])(.*?)\2/gi, (m, p, q, s) => p + q + s.split(',').map(x => {
      const [u, ...r] = x.trim().split(/\s+/);
      return [rwAttr(u, base), ...r].join(' ');
    }).join(', ') + q)
    .replace(/(<style\b[^>]*>)([\s\S]*?)(<\/style>)/gi, (m, a, c, b) => a + rwCss(c, base) + b);
  const I = INJECT(new URL(base).origin);
  return /<head\b/i.test(h) ? h.replace(/<head\b[^>]*>/i, m => m + I) : I + h;
};

// ---------- Access control (active only when PASSWORD is set) ----------
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const TOKEN = sha('pb:' + PASSWORD);
const same = (a, b) => a.length === b.length && crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
const cookiesOf = req => Object.fromEntries((req.headers.cookie || '').split(';')
  .map(c => c.trim().split(/=(.*)/s).slice(0, 2)).filter(p => p[0]));
const fails = {}; // ip -> timestamps of failed sign-ins

const LOGIN = msg => '<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Sign in</title><style>body{font:16px system-ui,sans-serif;display:grid;place-content:center;height:100vh;margin:0;background:#eceff5;color:#1b2236}form{display:grid;gap:10px;width:min(320px,90vw)}input,button{height:42px;border-radius:21px;border:1px solid #d3d9e6;padding:0 18px;font:inherit}button{background:#2c55e0;color:#fff;border:0;cursor:pointer}p{margin:0;color:#b3261e}</style><form method="post" action="/login"><h2 style="margin:0">Proxy Browser</h2><input type="password" name="password" placeholder="Password" autofocus required aria-label="Password"><button>Sign in</button><p>' + msg + '</p></form>';

// Stops the proxy being used to reach private networks or cloud metadata services.
const isPrivate = ip => {
  if (net.isIPv6(ip)) {
    const l = ip.toLowerCase();
    return l === '::1' || l === '::' || l.startsWith('::ffff:') || /^f[cd]/.test(l) || /^fe[89ab]/.test(l);
  }
  const [a, b] = ip.split('.').map(Number);
  return a === 0 || a === 10 || a === 127 || a >= 224 || (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127);
};
const blocked = async host => {
  host = host.replace(/^\[|\]$/g, '');
  const addrs = net.isIP(host) ? [{ address: host }] : await dns.lookup(host, { all: true });
  return addrs.some(x => isPrivate(x.address));
};

// ---------- Server ----------
const STRIP = /^(content-security-policy.*|x-frame-options|content-encoding|content-length|transfer-encoding|set-cookie|strict-transport-security|location|connection|keep-alive)$/i;

http.createServer(async (req, res) => {
  const url = req.url;
  let sid = 'local';
  if (PASSWORD) {
    const ip = (req.headers['x-forwarded-for'] || '').split(',').pop().trim() || req.socket.remoteAddress;
    if (url === '/login' && req.method === 'POST') {
      let data = ''; for await (const c of req) { data += c; if (data.length > 2000) break; }
      const recent = (fails[ip] || []).filter(t => Date.now() - t < 600000);
      if (recent.length >= 10) { res.writeHead(429, { 'content-type': 'text/html; charset=utf-8' }); return res.end(LOGIN('Too many attempts. Try again in 10 minutes.')); }
      if (!same(sha(new URLSearchParams(data).get('password') || ''), sha(PASSWORD))) {
        fails[ip] = [...recent, Date.now()];
        res.writeHead(401, { 'content-type': 'text/html; charset=utf-8' }); return res.end(LOGIN('Wrong password.'));
      }
      const flags = '; HttpOnly; SameSite=Lax; Path=/; Max-Age=2592000' + (req.headers['x-forwarded-proto'] === 'https' ? '; Secure' : '');
      res.writeHead(303, { location: '/', 'set-cookie': ['pb_auth=' + TOKEN + flags, 'pb_sid=' + crypto.randomBytes(16).toString('hex') + flags] });
      return res.end();
    }
    const ck0 = cookiesOf(req);
    if (!same(ck0.pb_auth || '', TOKEN)) {
      res.writeHead(url === '/' || url === '/login' ? 200 : 401, { 'content-type': 'text/html; charset=utf-8' });
      return res.end(LOGIN(''));
    }
    sid = ck0.pb_sid || 'x';
  }
  if (!url.startsWith('/proxy/')) {
    // Root-relative requests made by proxied pages: send them back to the right site.
    const m = (req.headers.referer || '').match(/\/proxy\/(https?:\/\/[^/?#]+)/);
    let site = m ? m[1] : '';
    try { site = site || decodeURIComponent(cookiesOf(req).pb_site || ''); } catch {}
    if (site && !(url === '/' && req.headers['sec-fetch-dest'] === 'document')) {
      res.writeHead(307, { location: '/proxy/' + site + url }); return res.end();
    }
    if (url === '/') { res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' }); return res.end(UI); }
    res.writeHead(404); return res.end('Not found');
  }
  let t;
  try {
    t = new URL(url.slice(7).replace(/^(https?:)\/(?!\/)/, '$1//'));
    if (!/^https?:$/.test(t.protocol)) throw 0;
  } catch { res.writeHead(400); return res.end('Bad URL'); }

  try {
    if (PASSWORD && await blocked(t.hostname)) {
      res.writeHead(403, { 'content-type': 'text/plain; charset=utf-8' });
      return res.end('This address is not allowed.');
    }
    const jar = (sessions[sid] ||= {}); // this login's own cookie jar
    let body;
    if (!['GET', 'HEAD'].includes(req.method)) {
      const chunks = []; for await (const c of req) chunks.push(c);
      body = Buffer.concat(chunks);
    }
    const h = {
      'user-agent': req.headers['user-agent'] || '',
      accept: req.headers.accept || '*/*',
      'accept-language': req.headers['accept-language'] || 'en-US,en;q=0.9',
      referer: t.origin + '/',
    };
    if (req.headers.range) h.range = req.headers.range;
    if (req.headers['content-type']) h['content-type'] = req.headers['content-type'];
    if (body) h.origin = t.origin;
    const ck = Object.entries(jar[t.host] || {}).map(([k, v]) => k + '=' + v).join('; ');
    if (ck) h.cookie = ck;

    const r = await fetch(t.href, { method: req.method, headers: h, body, redirect: 'manual', signal: AbortSignal.timeout(30000) });

    for (const c of r.headers.getSetCookie?.() || []) {
      const kv = c.split(';')[0], i = kv.indexOf('='), name = kv.slice(0, i).trim();
      if (/max-age=0|expires=[^;]*1970/i.test(c)) delete (jar[t.host] || {})[name];
      else (jar[t.host] ||= {})[name] = kv.slice(i + 1);
    }

    const out = {};
    r.headers.forEach((v, k) => { if (!STRIP.test(k)) out[k] = v; });
    const loc = r.headers.get('location');
    if (loc) out.location = rw(loc, t.href);

    const type = r.headers.get('content-type') || '';
    if (req.method !== 'HEAD' && /text\/html/i.test(type)) {
      out['content-type'] = 'text/html; charset=utf-8';
      if (/^(document|iframe)$/.test(req.headers['sec-fetch-dest'] || 'document'))
        out['set-cookie'] = 'pb_site=' + encodeURIComponent(t.origin) + '; Path=/; SameSite=Lax';
      res.writeHead(r.status, out);
      return res.end(rwHtml(await r.text(), t.href));
    }
    if (req.method !== 'HEAD' && /text\/css/i.test(type)) {
      out['content-type'] = 'text/css; charset=utf-8';
      res.writeHead(r.status, out);
      return res.end(rwCss(await r.text(), t.href));
    }
    res.writeHead(r.status, out);
    if (!r.body || req.method === 'HEAD') return res.end();
    const s = Readable.fromWeb(r.body);
    s.on('error', () => res.destroy());
    res.on('close', () => s.destroy());
    s.pipe(res);
  } catch (e) {
    const why = String((e.cause && e.cause.code) || e.message).replace(/</g, '&lt;');
    if (!res.headersSent) res.writeHead(502, { 'content-type': 'text/html; charset=utf-8' });
    res.end('<body style="font:16px system-ui;padding:2rem"><h2>This page could not be loaded</h2><p>' + why + '</p><p>Check the address and your connection, then try again.</p>');
  }
}).listen(PORT, HOST, () => console.log('Proxy browser running at http://localhost:' + PORT));

process.on('uncaughtException', e => console.error(e.message));

// ---------- Browser UI ----------
const UI = String.raw`<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Proxy Browser</title>
<style>
:root{--bg:#eceff5;--bar:#fff;--ink:#1b2236;--mute:#5d667c;--line:#d3d9e6;--acc:#2c55e0}
@media(prefers-color-scheme:dark){:root{--bg:#161a26;--bar:#20263a;--ink:#e8ebf4;--mute:#98a1b8;--line:#343c55;--acc:#7d9bff}}
*{box-sizing:border-box}html,body{height:100%;margin:0}
body{display:flex;flex-direction:column;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,sans-serif}
[hidden]{display:none!important}
header{display:flex;gap:4px;padding:8px;background:var(--bar);border-bottom:1px solid var(--line);align-items:center}
header button{border:0;background:none;color:var(--ink);width:36px;height:36px;border-radius:8px;font-size:18px;cursor:pointer}
header button:hover{background:var(--bg)}
button:focus-visible,input:focus-visible,a:focus-visible{outline:2px solid var(--acc);outline-offset:2px}
form{flex:1;display:flex}
input{flex:1;height:38px;border:1px solid var(--line);border-radius:19px;padding:0 18px;background:var(--bg);color:var(--ink);font:inherit}
input:focus{border-color:var(--acc)}
#bar{height:2px;width:0;background:var(--acc);transition:width .4s}
main{flex:1;position:relative}
iframe{position:absolute;inset:0;width:100%;height:100%;border:0;background:#fff}
#home{position:absolute;inset:0;display:grid;place-content:center;gap:14px;padding:24px;text-align:center}
#home h1{margin:0;font-size:2rem;letter-spacing:-.02em}
#home p{margin:0;color:var(--mute)}
#links{display:flex;gap:10px;justify-content:center;flex-wrap:wrap}
#links a{padding:8px 16px;border:1px solid var(--line);border-radius:999px;color:var(--ink);text-decoration:none;background:var(--bar)}
#links a:hover{border-color:var(--acc);color:var(--acc)}
</style>
<header>
<button id="back" title="Back" aria-label="Back">&#8592;</button>
<button id="fwd" title="Forward" aria-label="Forward">&#8594;</button>
<button id="reload" title="Reload" aria-label="Reload">&#10227;</button>
<button id="homeBtn" title="Start page" aria-label="Start page">&#8962;</button>
<form id="f"><input id="addr" type="text" placeholder="Search or enter a web address" autocomplete="off" spellcheck="false" aria-label="Address"></form>
</header>
<div id="bar"></div>
<main>
<iframe id="view" title="Page"></iframe>
<div id="home">
<h1>Proxy Browser</h1>
<p>Type a web address or a search above, or start with one of these.</p>
<div id="links"><a href="#" data-u="https://en.wikipedia.org">Wikipedia</a><a href="#" data-u="https://html.duckduckgo.com/html/">DuckDuckGo</a><a href="#" data-u="https://news.ycombinator.com">Hacker News</a></div>
</div>
</main>
<script>
var $=function(s){return document.querySelector(s)},v=$('#view'),a=$('#addr'),home=$('#home'),bar=$('#bar');
function norm(s){s=s.trim();if(!s)return'';var u;
if(/^https?:\/\//i.test(s))u=s;
else if(!/\s/.test(s)&&/^(localhost|[\w-]+(\.[\w-]+)+)(:\d+)?(\/|$|\?)/.test(s))u='https://'+s;
else u='https://html.duckduckgo.com/html/?q='+encodeURIComponent(s);
try{return new URL(u).href}catch(e){return u}}
function go(s){var u=norm(s);if(!u)return;home.hidden=true;bar.style.width='30%';a.value=u;v.src='/proxy/'+u}
function cur(){try{var w=v.contentWindow,l=w.location;if(w.__pbO)return w.__pbO+l.pathname+l.search+l.hash;return l.pathname.indexOf('/proxy/')===0?l.href.slice(l.origin.length+7):''}catch(e){return''}}
function sync(){var u=cur();if(u&&document.activeElement!==a)a.value=u;try{var t=v.contentDocument.title;document.title=(t?t+' - ':'')+'Proxy Browser'}catch(e){}}
$('#f').onsubmit=function(e){e.preventDefault();go(a.value)};
v.onload=function(){bar.style.width='100%';setTimeout(function(){bar.style.width='0'},300);sync()};
$('#back').onclick=function(){try{v.contentWindow.history.back()}catch(e){}};
$('#fwd').onclick=function(){try{v.contentWindow.history.forward()}catch(e){}};
$('#reload').onclick=function(){try{v.contentWindow.location.reload()}catch(e){}};
$('#homeBtn').onclick=function(){home.hidden=false;a.value='';v.src='about:blank';document.title='Proxy Browser'};
document.querySelectorAll('#links a').forEach(function(l){l.onclick=function(e){e.preventDefault();go(l.dataset.u)}});
setInterval(sync,700);a.focus();
</script>`;
