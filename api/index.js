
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

function requestHeaders(req, destination) {
  const headers = {};

  const allowed = [
    "accept",
    "accept-language",
    "content-type",
    "content-length",
    "user-agent",
    "cookie",
    "authorization",
    "x-requested-with",
    "if-none-match",
    "if-modified-since",
    "range",
    "origin"
  ];

  for (const name of allowed) {
    if (req.headers[name] !== undefined) {
      headers[name] = req.headers[name];
    }
  }

  headers.host = destination.host;
  headers["accept-encoding"] = "identity";

  return headers;
}

function rewriteLocation(value, target, req) {
  if (!value) return value;

  try {
    const resolved = new URL(value, target);

    if (resolved.origin !== target.origin) {
      return value;
    }

    // Never trust X-Forwarded-Host here: a client can spoof it
    // and turn upstream redirects into an open redirect.
    const host = req.headers.host;

    if (!host) return value;

    const proto =
      req.headers["x-forwarded-proto"] || "https";

    return (
      proto +
      "://" +
      host +
      resolved.pathname +
      resolved.search +
      resolved.hash
    );

  } catch (_) {
    return value;
  }
}

function rewriteSetCookie(value) {
  const values = Array.isArray(value)
    ? value
    : [value];

  return values.map(cookie =>
    String(cookie).replace(/;\s*domain=[^;]*/ig, "")
  );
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

function buildReplacementPairs(target, proxyHost) {
  const mainHost = target.host.toLowerCase();
  const hosts = [mainHost];

  if (!mainHost.startsWith("www.")) {
    hosts.push("www." + mainHost);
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

function createBodyRewriter(target, proxyHost) {
  const replacements = buildReplacementPairs(
    target,
    proxyHost
  );

  const maxPatternLength = replacements.reduce(
    (max, pair) => Math.max(max, pair[0].length),
    0
  );

  const keep = Math.max(64, maxPatternLength + 32);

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
  target
) {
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
      res.setHeader(
        name,
        rewriteLocation(value, target, req)
      );
    } else if (lower === "set-cookie") {
      res.setHeader(
        name,
        rewriteSetCookie(value)
      );
    } else {
      res.setHeader(name, value);
    }
  }
}

function proxy(req, res, target) {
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
      headers: requestHeaders(req, destination),
      timeout: TIMEOUT_MS

    }, response => {
      const status = response.statusCode || 502;

      res.statusCode = status;

      copyResponseHeaders(
        response,
        res,
        req,
        target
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
        const rewriter = createBodyRewriter(
          target,
          req.headers.host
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

    const pathname = new URL(
      req.url || "/",
      "https://proxy.invalid"
    ).pathname;

    if (pathname === "/health") {
      return sendJSON(res, 200, {
        status: "ok",
        service: "laughing-waffle",
        version: "5.0.0",
        runtime: "nodejs",
        timestamp: new Date().toISOString()
      });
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

    const target = getTarget();

    await proxy(req, res, target);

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
