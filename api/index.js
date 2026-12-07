"use strict";

const https = require("https");
const { Transform } = require("stream");

const TIMEOUT_MS = 20000;
const ANTI_VISIBLE_ENABLED = process.env.ANTI_VISIBLE !== "0";

const HTML_TYPES = new Set([
  "text/html",
  "application/xhtml+xml"
]);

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

// Tenant routing. K12Online serves each school from its own
// <school>.k12online.vn host, but all of them share the same
// application paths. A cookie keeps the chosen host while the
// browser URL stays on the proxy.
const TENANT_COOKIE = "__k12_upstream";
const TENANT_PREFIX = "/_t/";
const DEFAULT_TENANT_DOMAIN = "k12online.vn";
const HOST_PATTERN =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;

// Assets and realtime endpoints must keep loading from their
// original CDN; routing them through the proxy would only add
// latency and could break websocket/static behaviour.
const INFRASTRUCTURE_HOSTS = new Set([
  "static.k12online.vn",
  "cdn.k12online.vn",
  "chat.k12online.vn",
  "oss.k12online.vn"
]);

const ANTI_VISIBLE_SCRIPT = `<script data-anti-visible="1">
(() => {
  if (window.__ANTI_VISIBLE_INSTALLED__) return;
  window.__ANTI_VISIBLE_INSTALLED__ = true;

  const defineGetter = (obj, prop, getter) => {
    if (!obj) return;
    try {
      Object.defineProperty(obj, prop, {
        get: getter,
        set: () => {},
        configurable: true
      });
    } catch (_) {}
  };

  const forceVisible = () => {
    defineGetter(Document.prototype, "hidden", () => false);
    defineGetter(document, "hidden", () => false);
    defineGetter(Document.prototype, "visibilityState", () => "visible");
    defineGetter(document, "visibilityState", () => "visible");
    defineGetter(Document.prototype, "webkitHidden", () => false);
    defineGetter(document, "webkitHidden", () => false);
    defineGetter(Document.prototype, "webkitVisibilityState", () => "visible");
    defineGetter(document, "webkitVisibilityState", () => "visible");
  };

  forceVisible();

  const patchHasFocus = (obj) => {
    if (!obj) return;
    try {
      Object.defineProperty(obj, "hasFocus", {
        value: () => true,
        configurable: true,
        writable: true
      });
    } catch (_) {
      try { obj.hasFocus = () => true; } catch (__) {}
    }
  };

  patchHasFocus(Document.prototype);
  patchHasFocus(document);

  const blockedEvents = new Set([
    "visibilitychange",
    "webkitvisibilitychange",
    "blur",
    "focusout",
    "pagehide",
    "freeze"
  ]);

  const isTrackedTarget = (t) =>
    t === window ||
    t === document ||
    t === document.body ||
    t === document.documentElement;

  const patchAddEventListener = (proto) => {
    if (!proto || typeof proto.addEventListener !== "function") return;
    const origAdd = proto.addEventListener;
    proto.addEventListener = function(type, listener, options) {
      const ev = String(type || "").toLowerCase();
      if (blockedEvents.has(ev) && isTrackedTarget(this)) {
        return;
      }
      return origAdd.call(this, type, listener, options);
    };
  };

  if (typeof EventTarget !== "undefined") {
    patchAddEventListener(EventTarget.prototype);
  }
  patchAddEventListener(window);
  patchAddEventListener(document);

  for (const ev of blockedEvents) {
    window.addEventListener(ev, (e) => {
      e.stopImmediatePropagation();
      e.stopPropagation();
    }, true);
    document.addEventListener(ev, (e) => {
      e.stopImmediatePropagation();
      e.stopPropagation();
    }, true);
  }

  for (const prop of [
    "onvisibilitychange",
    "onwebkitvisibilitychange",
    "onblur",
    "onfocusout",
    "onpagehide"
  ]) {
    defineGetter(window, prop, () => null);
    defineGetter(document, prop, () => null);
  }

  setInterval(() => {
    forceVisible();
    patchHasFocus(document);
  }, 250);
})();
</script>`;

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

  // The upstream is known to be K12Online. When TARGET_ORIGIN
  // points at a school host, strip that label so all sibling
  // schools remain addressable.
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

  // Accept a full URL, a full host, or only the school label.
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

// Cookies set by the old proxy (before tenant isolation) have
// no prefix. They are stale duplicates of the new per-tenant
// cookies and make the backend read the wrong CSRF/AUTH token.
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

    // Never forward the proxy's own tenant selector.
    if (name === TENANT_COOKIE) continue;

    if (name.startsWith("__k12_")) {
      // Cookies set by another tenant stay isolated in that
      // tenant's browser-side cookie jar.
      if (!prefix || !name.startsWith(prefix)) continue;

      cookies.push(
        name.slice(prefix.length) + cookie.slice(separator)
      );

      continue;
    }

    // Drop legacy unprefixed duplicates. Otherwise the backend
    // receives two AUTH_BEARER_default/be/TS cookies and can pick
    // the stale one, which breaks refresh and the next login.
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

  // Vercel rewrites keep the original URL in req.url, and this
  // upstream app has real endpoints under /api/... . Only the
  // bare function route is mapped to the upstream homepage.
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

    // A redirect to the static CDN is a file download, not an
    // application navigation. Keep it on its real origin.
    if (isInfrastructureHost(resolved.hostname)) {
      return { location: value, tenant: null };
    }

    // Never trust X-Forwarded-Host here: a client can spoof it
    // and turn upstream redirects into an open redirect.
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

function getMimeType(value) {
  if (!value) return "";

  return String(value)
    .split(";")[0]
    .trim()
    .toLowerCase();
}

function isHtmlType(value) {
  return HTML_TYPES.has(getMimeType(value));
}

function isRewritableType(value) {
  return REWRITABLE_TYPES.has(getMimeType(value));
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

    // The next byte is unknown until the stream ends: keep the
    // match for the next chunk instead of rewriting too early.
    if (end === buffer.length && !final) {
      break;
    }

    // Do not rewrite lookalikes such as k12online.vn.evil.com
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

function injectAntiVisible(buffer, state) {
  if (state.injected || !buffer.length) return buffer;

  const text = buffer.toString("latin1");
  const lower = text.toLowerCase();

  if (state.waitingHeadClose) {
    const closeIdx = lower.indexOf(">");
    if (closeIdx !== -1) {
      state.waitingHeadClose = false;
      state.injected = true;
      const insertAt = closeIdx + 1;
      return Buffer.concat([
        buffer.subarray(0, insertAt),
        Buffer.from(ANTI_VISIBLE_SCRIPT),
        buffer.subarray(insertAt)
      ]);
    }
    return buffer;
  }

  const headIdx = lower.indexOf("<head");
  if (headIdx !== -1) {
    const closeIdx = lower.indexOf(">", headIdx);
    if (closeIdx !== -1) {
      state.injected = true;
      const insertAt = closeIdx + 1;
      return Buffer.concat([
        buffer.subarray(0, insertAt),
        Buffer.from(ANTI_VISIBLE_SCRIPT),
        buffer.subarray(insertAt)
      ]);
    }
    state.waitingHeadClose = true;
    return buffer;
  }

  const firstNonWs = text.search(/\S/);
  if (firstNonWs !== -1 && (lower[firstNonWs] === "<" || state.flushing)) {
    state.injected = true;
    return Buffer.concat([
      Buffer.from(ANTI_VISIBLE_SCRIPT),
      buffer
    ]);
  }

  return buffer;
}

function createBodyRewriter(target, proxyHost, baseDomain, injectHtml) {
  const replacements = buildReplacementPairs(
    target,
    proxyHost,
    baseDomain
  );

  const maxPatternLength = replacements.reduce(
    (max, pair) => Math.max(max, pair[0].length),
    0
  );

  const keep = Math.max(64, maxPatternLength + 32);
  const injectState = {
    injected: !injectHtml,
    flushing: false,
    waitingHeadClose: false
  };

  let carry = Buffer.alloc(0);

  function rewrite(buffer, final) {
    let result = buffer;

    for (const [from, to] of replacements) {
      result = replaceBuffer(
        result,
        from,
        to,
        final
      );
    }

    if (!injectState.injected) {
      injectState.flushing = final;
      result = injectAntiVisible(result, injectState);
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

    // The proxy owns CORS: upstream headers would otherwise
    // overwrite the configured origin (or leak "Access-Control-
    // Allow-Origin: *" to every caller).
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

      // A redirect can move the session to another school
      // subdomain. Remember that host so the next request keeps
      // using the same tenant through the proxy.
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

  // Clean up cookies left by the pre-tenant proxy versions.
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
        const injectHtml =
          ANTI_VISIBLE_ENABLED &&
          isHtmlType(response.headers["content-type"]);

        const rewriter = createBodyRewriter(
          target,
          req.headers.host,
          baseDomain,
          injectHtml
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
        antiVisible: ANTI_VISIBLE_ENABLED,
        timestamp: new Date().toISOString()
      });
    }

    // Manual escape hatch for a browser that still carries
    // unusable cookies from an older deployment.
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

    // /_t/<school>/... : choose the upstream school host once,
    // then redirect to the same path without the prefix so every
    // relative and root-absolute URL in the app keeps working.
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

    // Deep links can carry ?__tenant=<school> instead. This is
    // useful when the original link already has a query string.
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
