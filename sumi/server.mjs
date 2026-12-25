// Sumi: a personal web desktop where sites open inside its windows, through this server.
//
//   node server.mjs                      only this computer: http://localhost:8080
//   PASSWORD=something node server.mjs   reachable from other devices, password required
//
// Needs Node 20 or newer. No packages, no database. It keeps no record of what you open.
import http from "node:http";
import https from "node:https";
import dns from "node:dns";
import net from "node:net";
import zlib from "node:zlib";
import { randomBytes, createHash, createHmac, timingSafeEqual } from "node:crypto";
import { readFileSync } from "node:fs";

const PORT = Number(process.env.PORT) || 8080;
const PASSWORD = process.env.PASSWORD || "";
const HOST = PASSWORD ? "0.0.0.0" : "127.0.0.1";
const MAX_REWRITE = 20e6;
const PAGE = readFileSync(new URL("./page.html", import.meta.url), "utf8");

// ---------- Sign-in ----------
// Signed passes instead of stored sessions, so a restart or a sleeping server doesn't sign you out.
// Changing PASSWORD cancels every pass.
const digest = (s) => createHash("sha256").update(s).digest();
const KEY = PASSWORD ? digest("sumi key:" + PASSWORD) : randomBytes(32);
const sign = (kind, until) => createHmac("sha256", KEY).update(kind + ":" + until).digest("base64url");
const pass = (kind, hours) => { const until = (Date.now() + hours * 3600e3).toString(36); return until + "-" + sign(kind, until); };
function valid(kind, text = "") {
  const cut = text.indexOf("-"), until = text.slice(0, cut);
  return cut > 0 && parseInt(until, 36) > Date.now() && timingSafeEqual(digest(text.slice(cut + 1)), digest(sign(kind, until)));
}
const signedIn = (req) => !PASSWORD || valid("cookie", /(?:^|;\s*)sumi=([\w-]+)/.exec(req.headers.cookie || "")?.[1]);
let failures = [];

// ---------- Never let the proxy reach private networks ----------
// Two lists, because one mixed list matches every IPv4 address against the IPv6 "::ffff:" range.
const PRIVATE4 = new net.BlockList(), PRIVATE6 = new net.BlockList();
for (const [ip, bits] of [["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16],
  ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["224.0.0.0", 3]]) PRIVATE4.addSubnet(ip, bits, "ipv4");
for (const [ip, bits] of [["::", 96], ["::ffff:0:0", 96], ["64:ff9b::", 32], ["2002::", 16], ["fc00::", 7], ["fe80::", 10], ["ff00::", 8]])
  PRIVATE6.addSubnet(ip, bits, "ipv6");
function isPrivate(ip) { return net.isIPv6(ip) ? PRIVATE6.check(ip, "ipv6") : PRIVATE4.check(ip, "ipv4"); }
function lookup(host, options, done) {
  dns.lookup(host, { ...options, all: true }, (err, list) => {
    if (err) return done(err);
    if (list.some((a) => isPrivate(a.address))) return done(Object.assign(new Error("private"), { code: "PRIVATE" }));
    options.all ? done(null, list) : done(null, list[0].address, list[0].family);
  });
}

// ---------- Server ----------
const server = http.createServer((req, res) => {
  handle(req, res).catch((e) => {
    console.error("Error:", e.message);
    if (!res.headersSent) res.writeHead(500);
    res.end();
  });
});

async function handle(req, res) {
  const host = req.headers.host || "";
  // Without a password, only answer to this computer's own names (stops DNS rebinding).
  if (!PASSWORD && !/^(localhost|127\.0\.0\.1)(:\d+)?$/.test(host)) return send(res, 403, "Set PASSWORD to use this from another device.");

  const m = /^\/p\/([\w-]+)\/(https?)\/([^/?#@]+)(.*)$/.exec(req.url);
  if (m) {
    if (!valid("proxy", m[1])) return errorPage(res, 401, "You've been away a while", "Reload Sumi to keep browsing.");
    let target;
    try { target = new URL(m[2] + "://" + m[3] + (m[4].startsWith("/") ? m[4] : "/" + m[4])); }
    catch { return errorPage(res, 400, "That address doesn't look right", "Check the spelling and try again."); }
    return relay(req, res, target, "/p/" + m[1] + "/", host);
  }

  const path = req.url.split("?")[0];
  if (path === "/" && req.method === "GET") {
    return page(res, signedIn(req) ? desktopPage() : loginPage(""));
  }
  if (path === "/healthz") return send(res, 200, "ok");
  if (path === "/check") return check(res);
  if (path === "/api/search" && req.method === "POST") return search(req, res);
  if (path === "/login" && req.method === "POST" && PASSWORD) return login(req, res);

  // A page asked for "/file.js" directly: use the referring page to work out which site it meant.
  const ref = /\/p\/([\w-]+)\/(https?)\/([^/?#]+)/.exec(req.headers.referer || "");
  if (ref && valid("proxy", ref[1])) {
    res.writeHead(307, { location: `/p/${ref[1]}/${ref[2]}/${ref[3]}${req.url}`, ...cors(req) });
    return res.end();
  }
  send(res, 404, "Not found");
}

async function login(req, res) {
  failures = failures.filter((t) => Date.now() - t < 600e3);
  if (failures.length >= 20) return page(res, loginPage("Too many tries. Wait ten minutes."), 429);
  let body = "";
  for await (const chunk of req) { body += chunk; if (body.length > 2000) return send(res, 413, "Too long"); }
  const given = new URLSearchParams(body).get("password") || "";
  if (!timingSafeEqual(digest(given), digest(PASSWORD))) {
    failures.push(Date.now());
    return page(res, loginPage("That password isn't right."), 401);
  }
  const secure = req.headers["x-forwarded-proto"] === "https" ? "; Secure" : "";
  res.writeHead(303, { location: "/", "set-cookie": `sumi=${pass("cookie", 24 * 30)}; Max-Age=2592000; HttpOnly; SameSite=Lax; Path=/${secure}` });
  res.end();
}

// ---------- Proxy ----------
const PASS_UP = ["accept", "accept-language", "content-type", "content-length", "range", "user-agent", "x-requested-with", "authorization"];
const PASS_DOWN = ["content-type", "content-length", "content-encoding", "content-range", "accept-ranges", "cache-control", "last-modified", "content-disposition"];

function cors(req) {
  return {
    "access-control-allow-origin": req.headers.origin || "*",
    "access-control-allow-credentials": "true",
    "access-control-allow-headers": req.headers["access-control-request-headers"] || "*",
    "access-control-allow-methods": "GET,HEAD,POST,PUT,PATCH,DELETE",
    "access-control-expose-headers": "*",
  };
}
// Proxied pages run in a sealed sandbox: they can't touch the desktop, and can't contact anything except this proxy.
function guard(host) {
  const here = `http://${host} https://${host}`;
  return {
    "content-security-policy": `sandbox allow-scripts allow-forms allow-downloads; default-src ${here} data: blob: 'unsafe-inline' 'unsafe-eval'; form-action ${here}`,
    "referrer-policy": "unsafe-url",
    "x-content-type-options": "nosniff",
  };
}

function relay(req, res, target, prefix, host) {
  const base = { ...cors(req), ...guard(host) };
  if (req.method === "OPTIONS") { res.writeHead(204, base); return res.end(); }

  // A video, song or stream: tell the desktop, which opens the official player instead.
  if (req.method === "GET" && /^(document|iframe|frame)?$/.test(req.headers["sec-fetch-dest"] || "") && embedUrl(target.href, "x")) {
    res.writeHead(200, { ...base, "content-type": "text/html; charset=utf-8" });
    return res.end(`<!DOCTYPE html><title>Opening</title><body style="background:#0f1018"><script>parent.postMessage({ sumi: 1, url: ${JSON.stringify(target.href).replace(/</g, "\\u003c")}, title: "" }, "*")</script>`);
  }
  const name = target.hostname.replace(/^\[|\]$/g, "");
  if (net.isIP(name) && isPrivate(name)) return errorPage(res, 403, "Private address", "This proxy only opens public websites.", base);

  const headers = { "accept-encoding": "gzip" };
  for (const h of PASS_UP) if (req.headers[h]) headers[h] = req.headers[h];
  const ref = /\/p\/[\w-]+\/(https?)\/([^/?#]+)([^?#]*)/.exec(req.headers.referer || "");
  if (ref) {
    headers.referer = `${ref[1]}://${ref[2]}${ref[3] || "/"}`;
    if (req.method !== "GET" && req.method !== "HEAD") headers.origin = `${ref[1]}://${ref[2]}`;
  }

  return new Promise((finish) => {
    const lib = target.protocol === "https:" ? https : http;
    const up = lib.request(target, { method: req.method, headers, lookup }, (r) => {
      deliver(req, res, r, target, prefix, base).catch(() => { if (!res.headersSent) errorPage(res, 502, "That page couldn't be read", "It may be too large or damaged.", base); else res.destroy(); }).finally(finish);
    });
    up.setTimeout(20000, () => up.destroy(Object.assign(new Error("timeout"), { code: "TIMEOUT" })));
    up.on("error", (e) => {
      if (res.headersSent) res.destroy();
      else if (e.code === "PRIVATE") errorPage(res, 403, "Private address", "This proxy only opens public websites.", base);
      else if (e.code === "ENOTFOUND") errorPage(res, 502, "No site at that address", "Check the spelling of " + target.hostname + ".", base);
      else if (e.code === "TIMEOUT") errorPage(res, 504, "That site took too long", "Try reloading in a moment.", base);
      else errorPage(res, 502, "Couldn't connect", target.hostname + " refused the connection.", base);
      finish();
    });
    res.on("close", () => up.destroy());
    req.pipe(up);
  });
}

async function deliver(req, res, r, target, prefix, base) {
  const out = { ...base };
  for (const h of PASS_DOWN) if (r.headers[h]) out[h] = r.headers[h];
  if (r.headers.location) {
    try { out.location = wrap(r.headers.location, target, prefix); } catch {}
  }
  const type = r.headers["content-type"] || "";
  const dest = req.headers["sec-fetch-dest"];
  const isPage = /text\/html|application\/xhtml/i.test(type) && (!dest || /document|frame/.test(dest));
  const isCss = /text\/css/i.test(type);
  const isJs = /(java|ecma)script/i.test(type);

  if (req.method === "HEAD" || r.statusCode === 204 || r.statusCode === 304 || !(isPage || isCss || isJs)) {
    res.writeHead(r.statusCode, out);
    r.on("error", () => res.destroy());
    r.pipe(res);
    return;
  }
  const chunks = [];
  let size = 0;
  for await (const c of r) {
    size += c.length;
    if (size > MAX_REWRITE) throw new Error("too large");
    chunks.push(c);
  }
  let data = Buffer.concat(chunks);
  if (/gzip/i.test(r.headers["content-encoding"] || "")) data = zlib.gunzipSync(data, { maxOutputLength: MAX_REWRITE * 2 });
  const charset = /charset=["']?([\w-]+)/i.exec(type)?.[1] || (isPage && /<meta[^>]+charset=["']?([\w-]+)/i.exec(data.subarray(0, 2048).toString("latin1"))?.[1]) || "utf-8";
  let text;
  try { text = new TextDecoder(charset).decode(data); } catch { text = data.toString("utf8"); }
  data = Buffer.from(isPage ? rewriteHtml(text, target, prefix) : isJs ? rewriteJs(text) : rewriteCss(text, target, prefix));
  delete out["content-encoding"];
  out["content-length"] = data.length;
  out["content-type"] = (isPage ? "text/html" : isJs ? "text/javascript" : "text/css") + "; charset=utf-8";
  res.writeHead(r.statusCode, out);
  res.end(data);
}

// Turn a site address into a proxied one.
function wrap(raw, base, prefix) {
  const s = raw.trim();
  if (!s || /^(#|data:|blob:|javascript:|mailto:|tel:|about:)/i.test(s)) return raw;
  let u;
  try { u = new URL(s, base); } catch { return raw; }
  if (!/^https?:$/.test(u.protocol)) return raw;
  // DuckDuckGo wraps every result in a redirect link. Go straight to the result instead.
  if (u.hostname.endsWith("duckduckgo.com") && u.pathname === "/l/" && u.searchParams.get("uddg")) {
    try { u = new URL(u.searchParams.get("uddg")); } catch {}
  }
  return prefix + u.protocol.slice(0, -1) + "/" + u.host + u.pathname + u.search + u.hash;
}
function rewriteCss(css, base, prefix) {
  return css
    .replace(/url\(\s*("[^"]*"|'[^']*'|[^"')\s]+)\s*\)/gi, (all, v) => {
      const q = /^["']/.test(v) ? v[0] : "";
      return "url(" + q + wrap(q ? v.slice(1, -1) : v, base, prefix) + q + ")";
    })
    .replace(/(@import\s+)(["'])([^"']+)\2/gi, (all, a, q, v) => a + q + wrap(v, base, prefix) + q);
}
// Script redirects ("location.href = ...") can't be intercepted in the browser, so point them at the page hook.
function rewriteJs(js) {
  return js
    .replace(/(?<![\w$.])(?:(?:window|document|self|top|parent)\.)?location\.href(\s*=)(?![=>])/g, "window.__sumi.href$1")
    .replace(/(?<![\w$.])(?:window|document|self|top|parent)\.location(\s*=)(?![=>])/g, "window.__sumi.href$1")
    .replace(/(?<![\w$.])(?:(?:window|document|self|top|parent)\.)?location\.(assign|replace)(\s*\()/g, "window.__sumi.$1$2");
}
const unescapeAttr = (s) => s.replace(/&(amp|quot|#39|#x27|#x2f|#47|#38|lt|gt);/gi, (a, e) => ({ amp: "&", quot: '"', "#39": "'", "#x27": "'", "#x2f": "/", "#47": "/", "#38": "&", lt: "<", gt: ">" })[e.toLowerCase()]);
const escapeAttr = (s) => s.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;");
const srcset = (v, fn) => v.replace(/(^|,\s+|,(?=https?:|\/))\s*([^\s,][^\s]*)/g, (all, sep, u) => {
  const tail = u.endsWith(",") ? "," : "";
  return sep + fn(tail ? u.slice(0, -1) : u) + tail;
});

function rewriteHtml(html, target, prefix) {
  let base = target;
  const baseTag = /<base\b[^>]*\bhref\s*=\s*["']?([^"'\s>]+)/i.exec(html);
  if (baseTag) { try { base = new URL(unescapeAttr(baseTag[1]), target); } catch {} }

  const fixTag = (tag) => {
    if (/^<meta\b/i.test(tag) && /http-equiv\s*=\s*["']?content-security-policy/i.test(tag)) return "";
    const refresh = /^<meta\b/i.test(tag) && /http-equiv\s*=\s*["']?refresh/i.test(tag);
    return tag.replace(/(\s)([a-z:-]+)(\s*=\s*)("[^"]*"|'[^']*'|[^\s"'>]+)/gi, (all, sp, name, eq, v) => {
      const key = name.toLowerCase();
      const value = unescapeAttr(/^["']/.test(v) ? v.slice(1, -1) : v);
      let next;
      if (["href", "src", "action", "formaction", "poster", "data", "background", "xlink:href"].includes(key)) next = wrap(value, base, prefix);
      else if (key === "srcset" || key === "imagesrcset") next = srcset(value, (u) => wrap(u, base, prefix));
      else if (key === "style") next = rewriteCss(value, base, prefix);
      else if (key === "integrity" || key === "target") return "";
      else if (refresh && key === "content") next = value.replace(/(url\s*=\s*["']?)([^"']+)/i, (a, b, u) => b + wrap(u, base, prefix));
      else return all;
      return sp + name + '="' + escapeAttr(next) + '"';
    });
  };
  const out = html.replace(
    /(<script\b(?:"[^"]*"|'[^']*'|[^'">])*>)([\s\S]*?<\/script\s*>)|(<style\b[^>]*>)([\s\S]*?)(<\/style\s*>)|<!--[\s\S]*?-->|<[a-z](?:"[^"]*"|'[^']*'|[^'">])*>/gi,
    (all, script, code, style, css, end) => script ? fixTag(script) + rewriteJs(code) : style ? style + rewriteCss(css, base, prefix) + end : all.startsWith("<!--") ? all : fixTag(all),
  );
  const inject = `<script>(${pageHook})(${JSON.stringify(prefix)},${JSON.stringify(target.href).replace(/</g, "\\u003c")})</script>`;
  const at = /<head\b[^>]*>/i.exec(out) || /<html\b[^>]*>/i.exec(out) || /<!doctype[^>]*>/i.exec(out);
  const cut = at ? at.index + at[0].length : 0;
  return out.slice(0, cut) + inject + out.slice(cut);
}

// Runs inside each proxied page, so addresses its own scripts create also go through the proxy.
function pageHook(P, first) {
  const O = location.protocol + "//" + location.host;
  const unwrap = (u) => {
    u = String(u);
    if (u.startsWith(O)) u = u.slice(O.length);
    if (!u.startsWith(P)) return null;
    return u.slice(P.length).replace(/^(https?)\//, "$1://");
  };
  const real = () => unwrap(location.href) || first;
  const wrap = (u) => {
    const s = String(u).trim();
    if (!s || /^(#|data:|blob:|javascript:|mailto:|tel:|about:)/i.test(s)) return u;
    if (s.startsWith(P)) return O + s;
    let x;
    try { x = new URL(s, unwrap(document.baseURI) || real()); } catch { return u; }
    if (x.origin === O) {
      if (x.pathname.startsWith(P)) return x.href;
      x = new URL(x.pathname + x.search + x.hash, real());
    }
    if (!/^https?:$/.test(x.protocol)) return u;
    return O + P + x.protocol.slice(0, -1) + "/" + x.host + x.pathname + x.search + x.hash;
  };
  const wrapSet = (v) => String(v).split(/,\s+/).map((p) => p.trim().replace(/^\S+/, (u) => wrap(u))).join(", ");
  Object.defineProperty(window, "__sumi", { value: { get href() { return real(); }, set href(u) { location.href = wrap(u); }, assign: (u) => location.assign(wrap(u)), replace: (u) => location.replace(wrap(u)) } });
  const attempt = (fn) => { try { fn(); } catch {} };

  // Storage and cookies are blocked in the sandbox. Give pages a temporary stand-in so they don't crash.
  const store = () => {
    const m = new Map();
    return { getItem: (k) => m.has(String(k)) ? m.get(String(k)) : null, setItem: (k, v) => { m.set(String(k), String(v)); }, removeItem: (k) => { m.delete(String(k)); }, clear: () => m.clear(), key: (i) => [...m.keys()][i] ?? null, get length() { return m.size; } };
  };
  for (const n of ["localStorage", "sessionStorage"]) attempt(() => Object.defineProperty(window, n, { value: store(), configurable: true }));
  const jar = new Map();
  attempt(() => Object.defineProperty(document, "cookie", { configurable: true, get: () => [...jar].map((c) => c.join("=")).join("; "), set: (v) => { const [k, ...r] = String(v).split(";")[0].split("="); jar.set(k.trim(), r.join("=")); } }));
  for (const n of ["URL", "documentURI"]) attempt(() => Object.defineProperty(document, n, { configurable: true, get: real }));

  const setAttr = Element.prototype.setAttribute;
  const URLS = ["href", "src", "action", "formaction", "poster", "data"];
  Element.prototype.setAttribute = function (k, v) {
    const key = String(k).toLowerCase();
    if (key === "integrity" || key === "target") return;
    if (URLS.includes(key)) v = wrap(v);
    else if (key === "srcset") v = wrapSet(v);
    return setAttr.call(this, k, v);
  };
  const prop = (type, name, convert) => attempt(() => {
    const proto = window[type].prototype, d = Object.getOwnPropertyDescriptor(proto, name);
    Object.defineProperty(proto, name, { ...d, get() { const v = d.get.call(this); return convert === wrap ? unwrap(v) || v : v; }, set(v) { d.set.call(this, convert(v)); } });
  });
  for (const t of ["Image", "Script", "IFrame", "Media", "Source", "Embed", "Track", "Input"]) prop("HTML" + t + "Element", "src", wrap);
  for (const t of ["Anchor", "Link", "Area"]) prop("HTML" + t + "Element", "href", wrap);
  prop("HTMLFormElement", "action", wrap); prop("HTMLVideoElement", "poster", wrap); prop("HTMLObjectElement", "data", wrap);
  prop("HTMLImageElement", "srcset", wrapSet); prop("HTMLSourceElement", "srcset", wrapSet);
  for (const t of ["Script", "Link"]) attempt(() => Object.defineProperty(window["HTML" + t + "Element"].prototype, "integrity", { get: () => "", set() {} }));

  const _fetch = window.fetch;
  window.fetch = (input, init) => {
    if (init?.mode === "same-origin") init = { ...init, mode: "cors" };
    if (init?.integrity) init = { ...init, integrity: "" };
    return input instanceof Request ? _fetch(new Request(wrap(input.url), input), init) : _fetch(wrap(input), init);
  };
  const xhrOpen = XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open = function (m, u, ...rest) { return xhrOpen.call(this, m, wrap(u), ...rest); };
  const beacon = navigator.sendBeacon;
  if (beacon) navigator.sendBeacon = (u, d) => beacon.call(navigator, wrap(u), d);
  window.open = (u) => { if (u) location.href = wrap(u); return null; };
  for (const n of ["pushState", "replaceState"]) {
    const old = history[n];
    history[n] = function (s, t, u) { attempt(() => old.call(history, s, t, u == null ? u : wrap(u))); if (u != null) tell(unwrap(wrap(u))); };
  }

  // Catch anything added as raw HTML.
  const fix = (el) => {
    if (el.nodeType !== 1) return;
    for (const a of URLS) {
      const v = el.getAttribute(a);
      if (v && !v.startsWith(P) && !v.startsWith(O + P)) { const w = wrap(v); if (w !== v) setAttr.call(el, a, w); }
    }
    const set = el.getAttribute("srcset");
    if (set && !set.includes(P)) setAttr.call(el, "srcset", wrapSet(set));
    if (el.hasAttribute("target")) el.removeAttribute("target");
  };
  new MutationObserver((list) => {
    for (const m of list) for (const n of m.addedNodes) { fix(n); n.querySelectorAll?.("[href],[src],[action],[poster],[data],[srcset],[target]").forEach(fix); }
  }).observe(document, { childList: true, subtree: true });

  // Tell the desktop window which page this is, for its address bar and tab title.
  const tell = (url) => { if (window.parent !== window) parent.postMessage({ sumi: 1, url: url || real(), title: document.title }, "*"); };
  tell();
  addEventListener("DOMContentLoaded", () => tell());
  addEventListener("load", () => tell());
  addEventListener("hashchange", () => tell());
}

// ---------- Pages ----------
function send(res, status, text) { res.writeHead(status, { "content-type": "text/plain; charset=utf-8" }); res.end(text); }
function page(res, html, status = 200) {
  res.writeHead(status, {
    "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "x-frame-options": "DENY", "referrer-policy": "no-referrer",
    "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; frame-src 'self' https://www.youtube-nocookie.com https://open.spotify.com https://www.tiktok.com https://player.twitch.tv; connect-src 'self'; img-src data: blob:; media-src blob:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
  });
  res.end(html);
}
const FONT = `font-family:"Avenir Next",Avenir,"Segoe UI",system-ui,sans-serif`;
const esc = (s) => s.replace(/[&<>"]/g, (c) => "&#" + c.charCodeAt(0) + ";");
function errorPage(res, status, title, detail, headers = {}) {
  res.writeHead(status, { ...headers, "content-type": "text/html; charset=utf-8" });
  res.end(`<!DOCTYPE html><meta name="viewport" content="width=device-width"><title>${esc(title)}</title><body style="margin:0;min-height:100vh;display:grid;place-content:center;padding:24px;background:#0b0b0c;color:#f2f2f0;${FONT}"><h1 style="margin:0 0 8px;font-size:1.7rem">${esc(title)}</h1><p style="margin:0;color:#a9a9a6">${esc(detail)}</p>`);
}
function loginPage(error) {
  return `<!DOCTYPE html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Sumi</title>
<style>body{margin:0;min-height:100vh;display:grid;place-content:center;background:#060607;color:#f4f4f1;${FONT}}form{width:min(320px,86vw)}h1{font-size:3.4rem;letter-spacing:-.05em;margin:0 0 20px}label{display:block;margin-bottom:6px;color:#b5b5b1}input,button{box-sizing:border-box;width:100%;font:inherit;font-size:1.05rem;padding:12px 14px;border-radius:10px;border:1px solid #55555a}input{background:#151517;color:inherit}button{margin-top:10px;background:#f4f4f1;color:#0a0a0b;font-weight:700;cursor:pointer}p{color:#ff8d7d;min-height:1.5em}:focus-visible{outline:3px solid #ff5a3c;outline-offset:2px}</style>
<form method="post" action="/login"><h1>Sumi</h1><label for="p">Password</label><input id="p" name="password" type="password" autocomplete="current-password" required autofocus><button>Unlock</button><p role="alert">${esc(error)}</p></form></html>`;
}

// ---------- Self-test: opens a fixed list of public pages through this proxy and shows how each went ----------
const CHECKS = ["https://example.com/", "https://en.wikipedia.org/wiki/Duck", "https://html.duckduckgo.com/html/?q=duck", "https://lite.duckduckgo.com/lite/?q=duck", "https://www.bing.com/search?q=duck", "https://search.brave.com/search?q=duck", "https://www.mojeek.com/search?q=duck", "https://www.google.com/search?q=duck", "https://m.youtube.com/", "https://www.tiktok.com/", "https://www.roblox.com/", "https://old.reddit.com/", "https://www.reddit.com/", "https://discord.com/", "https://weather.gc.ca/", "https://news.ycombinator.com/", "https://www.cbc.ca/news", "https://www.gutenberg.org/"];
let checked = null;
async function check(res) {
  if (!checked || Date.now() - checked.at > 300e3) {
    const token = pass("proxy", 0.1), one = async (site) => {
      let url = `/p/${token}/${site.replace("://", "/")}`, hops = 0;
      try {
        for (;;) {
          const r = await fetch(`http://127.0.0.1:${PORT}${url}`, { redirect: "manual", signal: AbortSignal.timeout(25000), headers: { host: "localhost", "user-agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Mobile/15E148 Safari/604.1", accept: "text/html,application/xhtml+xml,*/*;q=0.8", "accept-language": "en-CA,en;q=0.9", "sec-fetch-dest": "iframe" } });
          const to = r.headers.get("location");
          if (to && hops++ < 6) { url = to; continue; }
          const t = await r.text(), at = url.split("/").slice(4, 6).join("/");
          return `${site} -> ${r.status}, ${t.length} characters, ${hops} redirects, ended at ${at}, title: ${(/<title[^>]*>([^<]*)/i.exec(t)?.[1] || "none").trim().slice(0, 70)}`;
        }
      } catch (e) { return `${site} -> failed: ${e.cause?.code || e.name}`; }
    };
    checked = { at: Date.now(), text: Promise.all(CHECKS.map(one)) };
  }
  send(res, 200, "Sumi self-test\n\n" + (await checked.text).join("\n"));
}

// ---------- Search: a small relay to DuckDuckGo's plain results page ----------
const FIELDS = ["q", "s", "nextParams", "v", "o", "dc", "api", "vqd", "kl", "df"];
async function search(req, res) {
  const json = (status, data) => { res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store" }); res.end(JSON.stringify(data)); };
  let origin = ""; try { origin = new URL(req.headers.origin).host; } catch {}
  if (origin !== req.headers.host) return json(403, { error: "origin" });
  if (!signedIn(req)) return json(401, { error: "session" });
  let raw = ""; for await (const c of req) { raw += c; if (raw.length > 8000) return json(413, { error: "input" }); }
  let input; try { input = JSON.parse(raw); } catch { return json(400, { error: "input" }); }
  const body = new URLSearchParams();
  for (const k of FIELDS) if (typeof input?.[k] === "string" && input[k].length <= 500) body.set(k, input[k]);
  if (!body.get("q")?.trim()) return json(400, { error: "input" });
  let r, html;
  try {
    r = await fetch("https://html.duckduckgo.com/html/", { method: "POST", headers: { "accept-language": "en" }, body, signal: AbortSignal.timeout(10000) });
    html = await r.text();
  } catch { return json(502, { error: "unreachable" }); }
  if ([202, 403, 429].includes(r.status) || html.includes("anomaly-modal")) return json(503, { error: "blocked" });
  if (!r.ok) return json(502, { error: "unreachable" });

  const plain = (s) => unescapeAttr(s.replace(/<[^>]*>/g, "")).replace(/&#(x[\da-f]+|\d+);/gi, (a, n) => { const c = /^x/i.test(n) ? parseInt(n.slice(1), 16) : +n; return c > 0 && c <= 0x10ffff ? String.fromCodePoint(c) : ""; }).replace(/&nbsp;/g, " ").replace(/\s+/g, " ").trim();
  const link = (block, cls) => new RegExp('<a\\b([^>]*class="' + cls + '"[^>]*)>([\\s\\S]*?)</a>').exec(block);
  const value = (tag, name) => { const m = new RegExp("\\b" + name + '="([^"]*)"').exec(tag); return m ? unescapeAttr(m[1]) : ""; };
  const results = [];
  for (const block of html.split(/<div class="result results_links/).slice(1)) {
    const a = link(block, "result__a"); if (!a) continue;
    try {
      let u = new URL(value(a[1], "href"), "https://duckduckgo.com");
      if (/(^|\.)duckduckgo\.com$/.test(u.hostname)) { if (u.pathname !== "/l/") continue; u = new URL(u.searchParams.get("uddg")); }
      if (/^https?:$/.test(u.protocol)) results.push({ title: plain(a[2]), url: u.href, snippet: plain(link(block, "result__snippet")?.[2] || "") });
    } catch {}
  }
  let next = null;
  for (const [form] of html.matchAll(/<form[\s\S]*?<\/form>/g)) if (/value="Next"/.test(form)) {
    next = {}; for (const [tag] of form.matchAll(/<input[^>]*>/g)) { const n = value(tag, "name"); if (FIELDS.includes(n)) next[n] = value(tag, "value"); }
  }
  json(200, { results, next });
}

// The official player for a video, song or stream, or null. Used here and in the page.
function embedUrl(address, parent) {
  let x; try { x = new URL(address); } catch { return null; }
  const h = x.hostname.replace(/^(www|m|music)\./, ""), p = x.pathname; let m;
  if (h === "youtube.com" || h === "youtu.be") {
    const id = h === "youtu.be" ? p.slice(1).split("/")[0] : x.searchParams.get("v") || (/^\/(?:shorts|live|embed)\/([\w-]+)/.exec(p) || [])[1], list = x.searchParams.get("list");
    if (id && /^[\w-]{6,20}$/.test(id)) return "https://www.youtube-nocookie.com/embed/" + id + "?autoplay=1&playsinline=1&rel=0";
    if (p === "/playlist" && /^[\w-]+$/.test(list || "")) return "https://www.youtube-nocookie.com/embed/videoseries?list=" + list;
  }
  if (h === "open.spotify.com" && (m = /^\/(?:intl-[\w-]+\/)?(track|album|playlist|artist|episode|show)\/(\w+)/.exec(p))) return "https://open.spotify.com/embed/" + m[1] + "/" + m[2];
  if (h === "tiktok.com" && (m = /\/video\/(\d+)/.exec(p))) return "https://www.tiktok.com/player/v1/" + m[1] + "?autoplay=1&loop=1&rel=0&music_info=1&description=1";
  if (h === "tiktok.com" && (m = /^\/@([\w.]{2,30})\/?$/.exec(p))) return "https://www.tiktok.com/embed/@" + m[1];
  if (h === "twitch.tv" && (m = /^\/videos\/(\d+)/.exec(p))) return "https://player.twitch.tv/?video=" + m[1] + "&parent=" + parent;
  if (h === "twitch.tv" && (m = /^\/(\w{3,25})\/?$/.exec(p)) && !/^(directory|search|settings|downloads|login|signup|jobs|store|turbo)$/.test(m[1])) return "https://player.twitch.tv/?channel=" + m[1] + "&parent=" + parent;
  return null;
}

const desktopPage = () => PAGE.replace("__TOKEN__", pass("proxy", 24)).replace("__EMBED__", () => embedUrl.toString());

server.listen(PORT, HOST, () => console.log(PASSWORD ? `Sumi is running on port ${PORT}. Password required.` : `Sumi is running at http://localhost:${PORT} (this computer only)`));
