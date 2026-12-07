"use strict";

const https = require("https");
const { Transform } = require("stream");

const TIMEOUT_MS = 20000;

const REWRITABLE_TYPES = new Set([
  "text/html",
  "application/xhtml+xml",
  "text/plain",
  "application/json",
  "text/json",
  "application/javascript",
  "text/javascript",
  "application/x-javascript",
  "application/xml",
  "text/xml",
  "text/css"
]);

const METHODS = new Set([
  "GET", "HEAD", "POST",
  "PUT", "PATCH", "DELETE", "OPTIONS"
]);

const HOP_HEADERS = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade"
]);

const TENANT_COOKIE = "__k12_upstream";
const TENANT_PREFIX = "/_t/";
const DEFAULT_TENANT_DOMAIN = "k12online.vn";
const HOST_PATTERN =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;

const INFRASTRUCTURE_HOSTS = new Set([
  "static.k12online.vn",
  "cdn.k12online.vn",
  "chat.k12online.vn",
  "oss.k12online.vn"
]);

const ANTI_VISIBILITY_SCRIPT = `<script data-proxy-anti-visibility="1">(function(){if(window.__PROXY_ANTI_VISIBILITY__)return;window.__PROXY_ANTI_VISIBILITY__=true;const BLOCKED_DOC_EVENTS=new Set(["visibilitychange","webkitvisibilitychange","mozvisibilitychange","msvisibilitychange"]);const BLOCKED_WIN_EVENTS=new Set(["blur","focusout","pagehide"]);function defineProp(obj,prop,getter){try{Object.defineProperty(obj,prop,{get:getter,configurable:true});}catch(_){}}defineProp(Document.prototype,"hidden",()=>false);defineProp(Document.prototype,"webkitHidden",()=>false);defineProp(Document.prototype,"visibilityState",()=>"visible");defineProp(Document.prototype,"webkitVisibilityState",()=>"visible");if(typeof document!=="undefined"){defineProp(document,"hidden",()=>false);defineProp(document,"webkitHidden",()=>false);defineProp(document,"visibilityState",()=>"visible");defineProp(document,"webkitVisibilityState",()=>"visible");}if(typeof Window!=="undefined"&&Window.prototype&&typeof Window.prototype.hasFocus==="function"){Window.prototype.hasFocus=()=>true;}if(typeof document!=="undefined"&&typeof document.hasFocus==="function"){document.hasFocus=()=>true;}const origDocAdd=EventTarget.prototype.addEventListener;const origWinAdd=window.addEventListener.bind(window);EventTarget.prototype.addEventListener=function(type,listener,options){if(this===document&&BLOCKED_DOC_EVENTS.has(type))return;if((this===window||this===document)&&BLOCKED_WIN_EVENTS.has(type))return;return origDocAdd.call(this,type,listener,options);};window.addEventListener=function(type,listener,options){if(BLOCKED_WIN_EVENTS.has(type)||BLOCKED_DOC_EVENTS.has(type))return;return origWinAdd(type,listener,options);};window.addEventListener("visibilitychange",e=>{e.stopImmediatePropagation();},true);window.addEventListener("blur",e=>{e.stopImmediatePropagation();},true);document.addEventListener("visibilitychange",e=>{e.stopImmediatePropagation();},true);document.addEventListener("blur",e=>{e.stopImmediatePropagation();},true);for(const prop of ["onvisibilitychange","onwebkitvisibilitychange","onblur","onfocusout","onpagehide"]){try{Object.defineProperty(window,prop,{get:()=>null,set:()=>{},configurable:true});}catch(_){}try{Object.defineProperty(document,prop,{get:()=>null,set:()=>{},configurable:true});}catch(_){}}})();</script>`;

function isAntiVisibilityEnabled() {
  const raw = String(process.env.ANTI_VISIBILITY || "1")
    .trim()
    .toLowerCase();

  return !["0", "false", "off", "no"].includes(raw);
}

function isHtmlResponse(response) {
  const ct = String(response.headers["content-type"] || "")
    .split(";")[0]
    .trim()
    .toLowerCase();

  return ct === "text/html" || ct === "application/xhtml+xml";
}

function injectAntiVisibility(buffer, injectedState, final) {
  if (injectedState.done) return buffer;

  const text = buffer.toString("utf8");
  const lower = text.toLowerCase();

  const headIdx = lower.indexOf("<head");
  if (headIdx !== -1) {
    const closeHeadTag = lower.indexOf(">", headIdx);
    if (closeHeadTag !== -1) {
      injectedState.done = true;
      const pos = closeHeadTag + 1;
      return Buffer.from(
        text.slice(0, pos) + ANTI_VISIBILITY_SCRIPT + text.slice(pos),
        "utf8"
      );
    }
    if (!final) return buffer;
  }

  const bodyIdx = lower.indexOf("<body");
  if (bodyIdx !== -1) {
    const closeBodyTag = lower.indexOf(">", bodyIdx);
    if (closeBodyTag !== -1) {
      injectedState.done = true;
      const pos = closeBodyTag + 1;
      return Buffer.from(
        text.slice(0, pos) + ANTI_VISIBILITY_SCRIPT + text.slice(pos),
        "utf8"
      );
    }
    if (!final) return buffer;
  }

  if (final) {
    injectedState.done = true;
    return Buffer.from(ANTI_VISIBILITY_SCRIPT + text, "utf8");
  }

  return buffer;
}

function parseCookies(header) {
  const cookies = {};

  for (const part of String(header || "").split(";")) {
    const separator = part.indexOf("=");

    if (separator === -1) continue;

    const name = part.slice(0, separator).trim();
    const value = part.slice(separator + 1).trim();

    if (!name) continue;

    try {
      cookies[name] = decodeURIComponent(value);
    } catch (_) {
      cookies[name] = value;
    }
  }

  return cookies;
}

function getBaseDomain(target) {
  const configured = process.env.TENANT_DOMAIN;

  if (configured) {
    return String(configured)
      .trim()
      .toLowerCase()
      .replace(/^\.+/, "")
      .replace(/\/+$/, "");
  }

  const host = target.hostname.toLowerCase();

  if (host === DEFAULT_TENANT_DOMAIN) {
    return DEFAULT_TENANT_DOMAIN;
  }

  if (host.endsWith("." + DEFAULT_TENANT_DOMAIN)) {
    return DEFAULT_TENANT_DOMAIN;
  }

  return host;
}

function normalizeTenant(raw, baseDomain) {
  if (!raw) return null;

  let value = String(raw)
    .trim()
    .toLowerCase();

  if (
    value === "default" ||
    value === "root" ||
    value === "main"
  ) {
    return baseDomain;
  }

  value = value
    .replace(/^https?:\/\//, "")
    .replace(/\/.*$/, "")
    .replace(/\.$/, "");

  if (!value) return null;

  if (!value.includes(".")) {
    value += "." + baseDomain;
  }

  if (!HOST_PATTERN.test(value)) return null;

  if (
    value !== baseDomain &&
    !value.endsWith("." + baseDomain)
  ) {
    return null;
  }

  return value;
}

function getTenantHost(req, baseDomain) {
  const cookies = parseCookies(req.headers.cookie);
  const stored = cookies[TENANT_COOKIE];

  return normalizeTenant(stored, baseDomain);
}

function tenantCookie(host) {
  return (
    TENANT_COOKIE +
    "=" +
    host +
    "; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=31536000"
  );
}

function isLegacyUpstreamCookie(name) {
  return (
    name === "AUTH_BEARER_default" ||
    name === "be" ||
    /^TS[0-9a-f]+$/i.test(name)
  );
}

function deletionCookie(name) {
  return (
    name +
    "=; Path=/; Max-Age=0; " +
    "Expires=Thu, 01 Jan 1970 00:00:00 GMT; " +
    "Secure; HttpOnly; SameSite=Lax"
  );
}

function cookieNames(header) {
  const names = [];
  const seen = new Set();

  for (const part of String(header || "").split(";")) {
    const separator = part.indexOf("=");

    if (separator === -1) continue;

    const name = part.slice(0, separator).trim();

    if (!name || seen.has(name)) continue;

    seen.add(name);
    names.push(name);
  }

  return names;
}

function legacyCookieDeletions(header) {
  return cookieNames(header)
    .filter(name => isLegacyUpstreamCookie(name))
    .map(deletionCookie);
}

function resetCookieDeletions(header) {
  return cookieNames(header)
    .filter(
      name =>
        name === TENANT_COOKIE ||
        name.startsWith("__k12_") ||
        isLegacyUpstreamCookie(name)
    )
    .map(deletionCookie);
}

function isTenantHost(hostname, baseDomain) {
  const host = String(hostname || "").toLowerCase();

  return (
    host === baseDomain ||
    host.endsWith("." + baseDomain)
  );
}

function isInfrastructureHost(hostname) {
  return INFRASTRUCTURE_HOSTS.has(
    String(hostname || "").toLowerCase()
  );
}

function redirect(res, location, host, extraCookies) {
  const cookies = [];

  if (host) {
    cookies.push(tenantCookie(host));
  }

  if (Array.isArray(extraCookies)) {
    cookies.push(...extraCookies);
  }

  if (cookies.length) {
    res.setHeader("Set-Cookie", cookies);
  }

  res.statusCode = 302;
  res.setHeader("Location", location);
  res.setHeader("Cache-Control", "no-store");
  res.end();
}

function tenantCookiePrefix(host) {
  return (
    "__k12_" +
    String(host || "")
      .toLowerCase()
      .replace(/[^a-z0-9]/g, "_") +
    "__"
  );
}

function upstreamCookieHeader(header, tenantHost) {
  const prefix = tenantHost
    ? tenantCookiePrefix(tenantHost)
    : "";

  const parts = String(header || "")
    .split(";")
    .map(part => part.trim())
    .filter(Boolean);

  const activeNames = new Set();

  for (const cookie of parts) {
    const separator = cookie.indexOf("=");

    if (separator === -1) continue;

    const name = cookie.slice(0, separator);

    if (prefix && name.startsWith(prefix)) {
      activeNames.add(name.slice(prefix.length));
    }
  }

  const cookies = [];

  for (const cookie of parts) {
    const separator = cookie.indexOf("=");

    if (separator === -1) continue;

    const name = cookie.slice(0, separator);

    if (name === TENANT_COOKIE) continue;

    if (name.startsWith("__k12_")) {
      if (!prefix || !name.startsWith(prefix)) continue;

      cookies.push(
        name.slice(prefix.length) + cookie.slice(separator)
      );

      continue;
    }

    if (
      isLegacyUpstreamCookie(name) ||
      activeNames.has(name)
    ) {
      continue;
    }

    cookies.push(cookie);
  }

  return cookies.join("; ");
}

function sendJSON(res, status, data) {
  if (res.headersSent || res.destroyed) return;

  res.statusCode = status;

  res.setHeader(
    "Content-Type",
    "application/json; charset=utf-8"
  );

  res.setHeader("Cache-Control", "no-store");

  res.end(JSON.stringify(data));
}

function getTarget() {
  const value = process.env.TARGET_ORIGIN;

  if (!value) {
    throw new Error("TARGET_ORIGIN_MISSING");
  }

  const target = new URL(value);

  if (target.protocol !== "https:") {
    throw new Error("HTTPS_REQUIRED");
  }

  if (target.username || target.password) {
    throw new Error("URL_CREDENTIALS_NOT_ALLOWED");
  }

  if (target.search || target.hash) {
    throw new Error("INVALID_TARGET_ORIGIN");
  }

  return target;
}

function getDestination(req, base) {
  const incoming = new URL(
    req.url || "/",
    "https://proxy.invalid"
  );

  let pathname = incoming.pathname;

  if (pathname === "/api") {
    pathname = "/";
  }

  const destination = new URL(base);

  destination.pathname =
    base.pathname.replace(/\/+$/, "") +
    "/" +
    pathname.replace(/^\/+/, "");

  destination.search = incoming.search;
  destination.hash = "";

  return destination;
}

function rewriteBrowserOrigin(value, req, destination) {
  if (!value) return value;

  try {
    const origin = new URL(value);

    if (origin.host === req.headers.host) {
      const path =
        origin.pathname === "/" ? "" : origin.pathname;

      return destination.origin + path + origin.search;
    }
  } catch (_) {
    // Keep malformed values untouched; upstream will reject.
  }

  return value;
}

function requestHeaders(req, destination, tenantHost) {
  const headers = {};

  const allowed = [
    "accept",
    "accept-language",
    "content-type",
    "content-length",
    "user-agent",
    "authorization",
    "x-requested-with",
    "if-none-match",
    "if-modified-since",
    "range",
    "origin",
    "referer"
  ];

  for (const name of allowed) {
    if (req.headers[name] !== undefined) {
      headers[name] = req.headers[name];
    }
  }

  if (req.headers.cookie !== undefined) {
    const cookies = upstreamCookieHeader(
      req.headers.cookie,
      tenantHost
    );

    if (cookies) {
      headers.cookie = cookies;
    }
  }

  if (headers.origin) {
    headers.origin = rewriteBrowserOrigin(
      headers.origin,
      req,
      destination
    );
  }

  if (headers.referer) {
    headers.referer = rewriteBrowserOrigin(
      headers.referer,
      req,
      destination
    );
  }

  headers.host = destination.host;
  headers["accept-encoding"] = "identity";

  return headers;
}

function rewriteLocation(value, target, req, baseDomain) {
  if (!value) return { location: value, tenant: null };

  try {
    const resolved = new URL(value, target);

    if (!isTenantHost(resolved.hostname, baseDomain)) {
      return { location: value, tenant: null };
    }

    if (isInfrastructureHost(resolved.hostname)) {
      return { location: value, tenant: null };
    }

    const host = req.headers.host;

    if (!host) return { location: value, tenant: null };

    const proto =
      req.headers["x-forwarded-proto"] || "https";

    const tenant =
      resolved.hostname !== target.hostname &&
      resolved.hostname !== baseDomain &&
      !resolved.hostname.startsWith("www.")
        ? resolved.hostname
        : null;

    return {
      location:
        proto +
        "://" +
        host +
        resolved.pathname +
        resolved.search +
        resolved.hash,
      tenant
    };

  } catch (_) {
    return { location: value, tenant: null };
  }
}

function rewriteSetCookie(value, tenantHost) {
  const values = Array.isArray(value)
    ? value
    : [value];

  const prefix = tenantHost
    ? tenantCookiePrefix(tenantHost)
    : "";

  return values.map(cookie => {
    let result = String(cookie);

    if (prefix) {
      const separator = result.indexOf("=");

      if (separator > 0) {
        result = prefix + result;
      }
    }

    return result.replace(/;\s*domain=[^;]*/ig, "");
  });
}

function isRewritableType(value) {
  if (!value) return false;

  const type = String(value)
    .split(";")[0]
    .trim()
    .toLowerCase();

  return REWRITABLE_TYPES.has(type);
}

function isHostChar(code) {
  return (
    (code >= 48 && code <= 57) ||
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    code === 45 ||
    code === 46
  );
}

function replaceBuffer(buffer, from, to, final) {
  let index = 0;
  let last = 0;
  let pieces = null;

  while (index <= buffer.length - from.length) {
    const found = buffer.indexOf(from, index);

    if (found === -1) break;

    const end = found + from.length;

    if (end === buffer.length && !final) {
      break;
    }

    if (end < buffer.length && isHostChar(buffer[end])) {
      index = found + 1;
      continue;
    }

    if (!pieces) pieces = [];

    pieces.push(buffer.subarray(last, found), to);
    last = end;
    index = end;
  }

  if (!pieces) return buffer;

  pieces.push(buffer.subarray(last));
  return Buffer.concat(pieces);
}

function buildReplacementPairs(target, proxyHost, baseDomain) {
  const mainHost = target.host.toLowerCase();
  const hosts = new Set([mainHost, baseDomain]);

  if (!mainHost.startsWith("www.")) {
    hosts.add("www." + mainHost);
  }

  if (!baseDomain.startsWith("www.")) {
    hosts.add("www." + baseDomain);
  }

  const pairs = [];

  for (const host of hosts) {
    pairs.push(
      ["https://" + host, "https://" + proxyHost],
      ["http://" + host, "https://" + proxyHost],
      ["https:\\/\\/" + host, "https:\\/\\/" + proxyHost],
      ["http:\\/\\/" + host, "https:\\/\\/" + proxyHost],
      ["\\/\\/" + host, "\\/\\/" + proxyHost],
      ["//" + host, "//" + proxyHost],
      ["https%3A%2F%2F" + host, "https%3A%2F%2F" + proxyHost],
      ["https%3a%2f%2f" + host, "https%3a%2f%2f" + proxyHost],
      ["http%3A%2F%2F" + host, "https%3A%2F%2F" + proxyHost],
      ["http%3a%2f%2f" + host, "https%3a%2f%2f" + proxyHost],
      ["%2F%2F" + host, "%2F%2F" + proxyHost],
      ["%2f%2f" + host, "%2f%2f" + proxyHost]
    );
  }

  return pairs
    .map(([from, to]) => [Buffer.from(from), Buffer.from(to)])
    .sort((a, b) => b[0].length - a[0].length);
}

function createBodyRewriter(target, proxyHost, baseDomain, injectScript) {
  const replacements = buildReplacementPairs(
    target,
    proxyHost,
    baseDomain
  );

  const maxPatternLength = replacements.reduce(
    (max, pair) => Math.max(max, pair[0].length),
    0
  );

  const keep = Math.max(128, maxPatternLength + 64);
  const injectedState = { done: !injectScript };

  let carry = Buffer.alloc(0);

  function rewrite(buffer, final) {
    let result = buffer;

    if (injectScript && !injectedState.done) {
      result = injectAntiVisibility(result, injectedState, final);
    }

    for (const [from, to] of replacements) {
      result = replaceBuffer(
        result,
        from,
        to,
        final
      );
    }

    return result;
  }

  return new Transform({
    transform(chunk, _encoding, callback) {
      const data = rewrite(
        carry.length
          ? Buffer.concat([carry, chunk])
          : chunk,
        false
      );

      if (data.length > keep) {
        this.push(data.subarray(0, data.length - keep));
        carry = data.subarray(data.length - keep);
      } else {
        carry = data;
      }

      callback();
    },

    flush(callback) {
      const data = rewrite(carry, true);

      if (data.length) {
        this.push(data);
      }

      callback();
    }
  });
}

function shouldRewriteBody(req, response) {
  if (req.method === "HEAD") return false;

  const status = response.statusCode || 0;

  if (status === 204 || status === 304) return false;

  const encoding = response.headers["content-encoding"];

  if (encoding && encoding !== "identity") return false;

  return isRewritableType(
    response.headers["content-type"]
  );
}

function applyCors(req, res) {
  const configured = process.env.CORS_ORIGIN;
  const origin = req.headers.origin;

  if (!configured || !origin || origin !== configured) {
    return;
  }

  res.setHeader(
    "Access-Control-Allow-Origin",
    configured
  );

  res.setHeader("Vary", "Origin");

  res.setHeader(
    "Access-Control-Allow-Credentials",
    "true"
  );

  res.setHeader(
    "Access-Control-Allow-Methods",
    "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS"
  );

  res.setHeader(
    "Access-Control-Allow-Headers",
    "Content-Type, Authorization, X-Requested-With"
  );

  res.setHeader("Access-Control-Max-Age", "600");
}

function copyResponseHeaders(
  response,
  res,
  req,
  target,
  baseDomain,
  tenantHost
) {
  const cookies = [];

  for (const [name, value] of Object.entries(
    response.headers
  )) {
    if (value === undefined) continue;

    const lower = name.toLowerCase();

    if (
      HOP_HEADERS.has(lower) ||
      lower === "content-length"
    ) {
      continue;
    }

    if (
      lower === "access-control-allow-origin" ||
      lower === "access-control-allow-credentials" ||
      lower === "access-control-allow-methods" ||
      lower === "access-control-allow-headers"
    ) {
      continue;
    }

    if (lower === "vary") {
      const current = String(res.getHeader("Vary") || "");
      const merged = new Set(
        (current + "," + String(value))
          .split(",")
          .map(item => item.trim())
          .filter(Boolean)
      );

      res.setHeader("Vary", Array.from(merged).join(", "));
      continue;
    }

    if (lower === "location") {
      const rewritten = rewriteLocation(
        value,
        target,
        req,
        baseDomain
      );

      res.setHeader(name, rewritten.location);

      if (rewritten.tenant) {
        cookies.push(tenantCookie(rewritten.tenant));
      }
      continue;
    }

    if (lower === "set-cookie") {
      cookies.push(
        ...rewriteSetCookie(value, tenantHost)
      );
      continue;
    }

    res.setHeader(name, value);
  }

  cookies.push(...legacyCookieDeletions(req.headers.cookie));

  if (cookies.length) {
    res.setHeader("set-cookie", cookies);
  }
}

function proxy(req, res, target, baseDomain, tenantHost) {
  return new Promise(resolve => {
    let settled = false;

    const finish = () => {
      if (!settled) {
        settled = true;
        resolve();
      }
    };

    let destination;

    try {
      destination = getDestination(req, target);
    } catch (_) {
      sendJSON(res, 400, {
        error: "INVALID_REQUEST_URL"
      });

      finish();
      return;
    }

    const upstream = https.request({
      protocol: "https:",
      hostname: destination.hostname,
      port: destination.port || 443,
      path: destination.pathname + destination.search,
      method: req.method,
      headers: requestHeaders(
        req,
        destination,
        tenantHost
      ),
      timeout: TIMEOUT_MS

    }, response => {
      const status = response.statusCode || 502;

      res.statusCode = status;

      copyResponseHeaders(
        response,
        res,
        req,
        target,
        baseDomain,
        tenantHost
      );

      if (
        req.method === "HEAD" ||
        status === 204 ||
        status === 304
      ) {
        response.resume();
        response.on("end", () => {
          if (!res.destroyed) {
            res.end();
          }

          finish();
        });
        return;
      }

      if (
        shouldRewriteBody(req, response) &&
        req.headers.host
      ) {
        const injectScript =
          isAntiVisibilityEnabled() && isHtmlResponse(response);

        const rewriter = createBodyRewriter(
          target,
          req.headers.host,
          baseDomain,
          injectScript
        );

        rewriter.on("error", error => {
          if (!res.destroyed) {
            res.destroy(error);
          }

          finish();
        });

        response.pipe(rewriter).pipe(res);
      } else {
        response.pipe(res);
      }

      response.on("end", finish);

      response.on("error", error => {
        if (!res.destroyed) {
          res.destroy(error);
        }

        finish();
      });

    });

    upstream.setTimeout(TIMEOUT_MS, () => {
      upstream.destroy(
        new Error("UPSTREAM_TIMEOUT")
      );
    });

    upstream.on("error", error => {
      console.error(
        "Upstream request error:",
        error.message
      );

      if (!res.headersSent) {
        sendJSON(
          res,
          error.message === "UPSTREAM_TIMEOUT"
            ? 504
            : 502,
          {
            error:
              error.message === "UPSTREAM_TIMEOUT"
                ? "UPSTREAM_TIMEOUT"
                : "UPSTREAM_REQUEST_FAILED"
          }
        );

      } else if (!res.destroyed) {
        res.destroy(error);
      }

      finish();
    });

    res.on("close", () => {
      if (
        !res.writableEnded &&
        !upstream.destroyed
      ) {
        upstream.destroy();
      }

      finish();
    });

    req.on("aborted", () => {
      upstream.destroy();
      finish();
    });

    req.on("error", () => {
      upstream.destroy();
      finish();
    });

    if (
      req.method === "GET" ||
      req.method === "HEAD"
    ) {
      upstream.end();
    } else {
      req.pipe(upstream);
    }
  });
}

module.exports = async function handler(req, res) {
  applyCors(req, res);

  try {
    if (!METHODS.has(req.method)) {
      res.setHeader(
        "Allow",
        "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS"
      );

      return sendJSON(res, 405, {
        error: "METHOD_NOT_ALLOWED"
      });
    }

    const incoming = new URL(
      req.url || "/",
      "https://proxy.invalid"
    );

    if (incoming.pathname === "/health") {
      const healthTarget = getTarget();

      return sendJSON(res, 200, {
        status: "ok",
        service: "laughing-waffle",
        version: "6.0.1",
        runtime: "nodejs",
        tenantDomain: getBaseDomain(healthTarget),
        antiVisibility: isAntiVisibilityEnabled(),
        timestamp: new Date().toISOString()
      });
    }

    if (
      incoming.pathname === "/__reset" ||
      incoming.pathname === "/__reset/"
    ) {
      const cookies = resetCookieDeletions(
        req.headers.cookie
      );

      res.statusCode = 302;
      res.setHeader("Location", "/");
      res.setHeader("Cache-Control", "no-store");

      if (cookies.length) {
        res.setHeader("Set-Cookie", cookies);
      }

      return res.end();
    }

    if (req.method === "OPTIONS") {
      if (
        req.headers.origin &&
        process.env.CORS_ORIGIN !== req.headers.origin
      ) {
        return sendJSON(res, 403, {
          error: "CORS_ORIGIN_NOT_ALLOWED"
        });
      }

      res.statusCode = 204;
      return res.end();
    }

    const defaultTarget = getTarget();
    const baseDomain = getBaseDomain(defaultTarget);

    if (incoming.pathname.startsWith(TENANT_PREFIX)) {
      const rest = incoming.pathname.slice(
        TENANT_PREFIX.length
      );

      const slash = rest.indexOf("/");

      const rawTenant =
        slash === -1 ? rest : rest.slice(0, slash);

      const host = normalizeTenant(
        rawTenant,
        baseDomain
      );

      if (!host) {
        return sendJSON(res, 400, {
          error: "INVALID_TENANT"
        });
      }

      let nextPath =
        slash === -1 ? "/" : rest.slice(slash);

      if (!nextPath.startsWith("/")) {
        nextPath = "/" + nextPath;
      }

      if (/^[/\\]{2}/.test(nextPath)) {
        nextPath =
          "/" + nextPath.replace(/^[/\\]+/, "");
      }

      return redirect(
        res,
        nextPath + incoming.search,
        host,
        legacyCookieDeletions(req.headers.cookie)
      );
    }

    const tenantParam =
      incoming.searchParams.get("__tenant") ||
      incoming.searchParams.get("__host");

    if (tenantParam !== null) {
      const host = normalizeTenant(
        tenantParam,
        baseDomain
      );

      if (!host) {
        return sendJSON(res, 400, {
          error: "INVALID_TENANT"
        });
      }

      incoming.searchParams.delete("__tenant");
      incoming.searchParams.delete("__host");

      const search = incoming.searchParams.toString();

      return redirect(
        res,
        incoming.pathname + (search ? "?" + search : ""),
        host,
        legacyCookieDeletions(req.headers.cookie)
      );
    }

    const tenantHost =
      getTenantHost(req, baseDomain) ||
      defaultTarget.hostname.toLowerCase();

    const target = new URL(defaultTarget.href);
    target.hostname = tenantHost;

    await proxy(
      req,
      res,
      target,
      baseDomain,
      tenantHost
    );

  } catch (error) {
    console.error(
      "Handler error:",
      error.message
    );

    sendJSON(res, 500, {
      error:
        error.message === "TARGET_ORIGIN_MISSING"
          ? "TARGET_ORIGIN_MISSING"
          : "INTERNAL_SERVER_ERROR"
    });
  }
};
