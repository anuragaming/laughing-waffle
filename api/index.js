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

// ============================================================
// ANTI VISIBLE MODULE
// Chặn tracking, fingerprinting, visibility API, analytics,
// beacon, và các kỹ thuật theo dõi phía client.
// ============================================================

const ANTI_VISIBLE_COOKIE = "__av_mode";
const ANTI_VISIBLE_MAX_AGE = 31536000; // 1 năm

// Danh sách domain tracking phổ biến cần chặn ở tầng proxy.
const TRACKING_HOSTS = new Set([
  "google-analytics.com",
  "www.google-analytics.com",
  "ssl.google-analytics.com",
  "googletagmanager.com",
  "www.googletagmanager.com",
  "googletagservices.com",
  "www.googletagservices.com",
  "doubleclick.net",
  "googleadservices.com",
  "www.googleadservices.com",
  "facebook.com",
  "connect.facebook.net",
  "graph.facebook.com",
  "pixel.facebook.com",
  "analytics.facebook.com",
  "hotjar.com",
  "static.hotjar.com",
  "script.hotjar.com",
  "vars.hotjar.com",
  "mixpanel.com",
  "api.mixpanel.com",
  "cdn.mxpnl.com",
  "segment.com",
  "api.segment.io",
  "cdn.segment.com",
  "amplitude.com",
  "api.amplitude.com",
  "cdn.amplitude.com",
  "fullstory.com",
  "rs.fullstory.com",
  "fs.fullstory.com",
  "clarity.ms",
  "www.clarity.ms",
  "newrelic.com",
  "js-agent.newrelic.com",
  "bam.nr-data.net",
  "sentry.io",
  "o0.ingest.sentry.io",
  "bugsnag.com",
  "notify.bugsnag.com",
  "rollbar.com",
  "api.rollbar.com",
  "logrocket.com",
  "cdn.lr-ingest.io",
  "lr-ingest.io",
  "smartlook.com",
  "web.smartlook.com",
  "mouseflow.com",
  "cdn.mouseflow.com",
  "crazyegg.com",
  "script.crazyegg.com",
  "optimizely.com",
  "cdn.optimizely.com",
  "vwo.com",
  "dev.visualwebsiteoptimizer.com",
  "heapanalytics.com",
  "cdn.heapanalytics.com",
  "statcounter.com",
  "secure.statcounter.com",
  "yandex.ru",
  "mc.yandex.ru",
  "metrika.yandex.ru",
  "scorecardresearch.com",
  "sb.scorecardresearch.com",
  "quantserve.com",
  "secure.quantserve.com",
  "chartbeat.com",
  "static.chartbeat.com",
  "ping.chartbeat.net",
  "parsely.com",
  "cdn.parsely.com",
  "p.parsely.com",
  "matomo.cloud",
  "cdn.matomo.cloud",
  "piwik.pro",
  "cdn.piwik.pro",
  "plausible.io",
  "plausible.io",
  "umami.is",
  "analytics.umami.is",
  "cloud.umami.is",
  "clicky.com",
  "static.getclicky.com",
  "in.getclicky.com",
  "kissmetrics.com",
  "i.kissmetrics.com",
  "trackjs.com",
  "cdn.trackjs.com",
  "raygun.io",
  "api.raygun.io",
  "airship.com",
  "combine.urbanairship.com",
  "braze.com",
  "sdk.iad-01.braze.com",
  "onesignal.com",
  "cdn.onesignal.com",
  "api.onesignal.com",
  "pushcrew.com",
  "cdn.pushcrew.com",
  "pushengage.com",
  "cdn.pushengage.com",
  "sendpulse.com",
  "cdn.sendpulse.com",
  "tawk.to",
  "embed.tawk.to",
  "crisp.chat",
  "client.crisp.chat",
  "intercom.io",
  "js.intercomcdn.com",
  "api.intercom.io",
  "zendesk.com",
  "static.zdassets.com",
  "ekr.zdassets.com",
  "drift.com",
  "js.driftt.com",
  "api.drift.com",
  "hubspot.com",
  "js.hs-scripts.com",
  "js.hs-analytics.net",
  "js.hs-banner.com",
  "track.hubspot.com",
  "api.hubapi.com",
  "marketo.com",
  "munchkin.marketo.net",
  "pardot.com",
  "pi.pardot.com",
  "salesforce.com",
  "c.salesforce.com",
  "linkedin.com",
  "snap.licdn.com",
  "px.ads.linkedin.com",
  "twitter.com",
  "static.ads-twitter.com",
  "analytics.twitter.com",
  "tiktok.com",
  "analytics.tiktok.com",
  "business-api.tiktok.com",
  "pinterest.com",
  "s.pinimg.com",
  "ct.pinterest.com",
  "reddit.com",
  "www.redditstatic.com",
  "alb.reddit.com",
  "snapchat.com",
  "sc-static.net",
  "tr.snapchat.com",
  "criteo.com",
  "static.criteo.net",
  "dis.criteo.com",
  "taboola.com",
  "cdn.taboola.com",
  "trc.taboola.com",
  "outbrain.com",
  "widgets.outbrain.com",
  "log.outbrain.com",
  "adroll.com",
  "d.adroll.com",
  "s.adroll.com",
  "bing.com",
  "bat.bing.com",
  "clarity.microsoft.com",
  "ads.linkedin.com",
  "ads.pinterest.com",
  "ads.tiktok.com",
  "ads.twitter.com",
  "ads.youtube.com",
  "pagead2.googlesyndication.com",
  "partner.googleadservices.com",
  "pubads.g.doubleclick.net",
  "securepubads.g.doubleclick.net",
  "stats.g.doubleclick.net",
  "cm.g.doubleclick.net",
  "adservice.google.com",
  "adservice.google.com.vn",
  "pagead-googlehosted.l.google.com",
  "tpc.googlesyndication.com",
  "www.googletagservices.com",
  "www.google.com/pagead",
  "googleads.g.doubleclick.net",
  "www.googleadservices.com",
  "partner.googleadservices.com",
  "aframe.bing.com",
  "bat.bing.com",
  "c.bing.com",
  "clarity.ms",
  "c.clarity.ms",
  "k.clarity.ms",
  "scripts.clarity.ms",
  "www.clarity.ms"
]);

// Header tracking cần loại bỏ trước khi gửi upstream.
const TRACKING_HEADERS = new Set([
  "x-client-data",
  "x-chrome-uma",
  "x-google-analytics",
  "x-goog-authuser",
  "x-goog-pageid",
  "x-goog-visitor-id",
  "x-firebase-locale",
  "x-firebase-gmpid",
  "x-request-id",
  "x-correlation-id",
  "x-trace-id",
  "x-b3-traceid",
  "x-b3-spanid",
  "x-b3-parentspanid",
  "x-b3-sampled",
  "x-b3-flags",
  "x-ot-span-context",
  "traceparent",
  "tracestate",
  "x-cloud-trace-context",
  "x-amzn-trace-id",
  "x-datadog-trace-id",
  "x-datadog-parent-id",
  "x-datadog-sampling-priority",
  "sentry-trace",
  "baggage",
  "x-newrelic-id",
  "x-newrelic-transaction",
  "x-newrelic-app-data",
  "x-newrelic-synthetics",
  "x-ray-id",
  "x-request-start",
  "x-request-id",
  "x-forwarded-for",
  "x-forwarded-host",
  "x-forwarded-proto",
  "x-real-ip",
  "forwarded",
  "via",
  "x-varnish",
  "x-cache",
  "x-cache-hits",
  "x-served-by",
  "x-timer",
  "cf-ray",
  "cf-connecting-ip",
  "cf-ipcountry",
  "cf-visitor",
  "true-client-ip",
  "x-client-ip",
  "x-cluster-client-ip",
  "x-original-forwarded-for",
  "x-original-ip",
  "client-ip",
  "fastly-client-ip",
  "x-heroku-queue-wait-time",
  "x-heroku-queue-depth",
  "x-heroku-dynos-in-use",
  "x-request-start",
  "x-queue-start"
]);

// Script fingerprint cần inject vào HTML để vô hiệu hóa
// các API theo dõi phía client.
const ANTI_VISIBLE_CLIENT_SCRIPT = `
(function(){
  "use strict";

  // 1. Vô hiệu hóa Page Visibility API
  try {
    Object.defineProperty(document, "hidden", {
      get: function(){ return false; },
      configurable: true
    });
    Object.defineProperty(document, "visibilityState", {
      get: function(){ return "visible"; },
      configurable: true
    });
    Object.defineProperty(document, "webkitHidden", {
      get: function(){ return false; },
      configurable: true
    });
    Object.defineProperty(document, "webkitVisibilityState", {
      get: function(){ return "visible"; },
      configurable: true
    });
    document.hasFocus = function(){ return true; };
  } catch(e){}

  // 2. Chặn visibilitychange và blur/focus events
  var _addEventListener = EventTarget.prototype.addEventListener;
  EventTarget.prototype.addEventListener = function(type, listener, options){
    var blocked = ["visibilitychange", "webkitvisibilitychange", "blur", "pagehide", "freeze", "resume"];
    if (blocked.indexOf(String(type).toLowerCase()) !== -1){
      return;
    }
    return _addEventListener.call(this, type, listener, options);
  };

  // 3. Vô hiệu hóa navigator.sendBeacon
  try {
    if (navigator.sendBeacon) {
      navigator.sendBeacon = function(){ return true; };
    }
  } catch(e){}

  // 4. Chặn fetch tới domain tracking
  var _fetch = window.fetch;
  if (_fetch) {
    var blockedHosts = ${JSON.stringify(Array.from(TRACKING_HOSTS))};
    window.fetch = function(input, init){
      try {
        var url = typeof input === "string" ? input : (input && input.url) || "";
        var lower = url.toLowerCase();
        for (var i = 0; i < blockedHosts.length; i++){
          if (lower.indexOf(blockedHosts[i]) !== -1){
            return Promise.resolve(new Response("", {status: 204}));
          }
        }
      } catch(e){}
      return _fetch.apply(this, arguments);
    };
  }

  // 5. Chặn XMLHttpRequest tới domain tracking
  var _open = XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open = function(method, url){
    try {
      var lower = String(url || "").toLowerCase();
      var blockedHosts = ${JSON.stringify(Array.from(TRACKING_HOSTS))};
      for (var i = 0; i < blockedHosts.length; i++){
        if (lower.indexOf(blockedHosts[i]) !== -1){
          this.__blocked = true;
          return;
        }
      }
    } catch(e){}
    return _open.apply(this, arguments);
  };
  var _send = XMLHttpRequest.prototype.send;
  XMLHttpRequest.prototype.send = function(){
    if (this.__blocked) {
      try {
        Object.defineProperty(this, "readyState", {value: 4, configurable: true});
        Object.defineProperty(this, "status", {value: 204, configurable: true});
        if (typeof this.onreadystatechange === "function") {
          this.onreadystatechange();
        }
        if (typeof this.onload === "function") {
          this.onload();
        }
      } catch(e){}
      return;
    }
    return _send.apply(this, arguments);
  };

  // 6. Vô hiệu hóa Image beacon (1x1 pixel tracking)
  var _Image = window.Image;
  window.Image = function(){
    var img = new _Image();
    try {
      var _srcSet = Object.getOwnPropertyDescriptor(HTMLImageElement.prototype, "src");
      if (_srcSet && _srcSet.set) {
        Object.defineProperty(img, "src", {
          set: function(value){
            try {
              var lower = String(value || "").toLowerCase();
              var blockedHosts = ${JSON.stringify(Array.from(TRACKING_HOSTS))};
              for (var i = 0; i < blockedHosts.length; i++){
                if (lower.indexOf(blockedHosts[i]) !== -1){
                  return;
                }
              }
            } catch(e){}
            _srcSet.set.call(this, value);
          },
          get: _srcSet.get,
          configurable: true
        });
      }
    } catch(e){}
    return img;
  };

  // 7. Vô hiệu hóa WebRTC leak IP
  try {
    if (window.RTCPeerConnection) {
      window.RTCPeerConnection = function(){
        throw new Error("WebRTC disabled");
      };
      window.RTCPeerConnection.prototype = {};
    }
    if (window.webkitRTCPeerConnection) {
      window.webkitRTCPeerConnection = function(){
        throw new Error("WebRTC disabled");
      };
    }
    if (window.mozRTCPeerConnection) {
      window.mozRTCPeerConnection = function(){
        throw new Error("WebRTC disabled");
      };
    }
  } catch(e){}

  // 8. Vô hiệu hóa Battery API (fingerprint)
  try {
    if (navigator.getBattery) {
      navigator.getBattery = function(){
        return Promise.reject(new Error("Battery API disabled"));
      };
    }
  } catch(e){}

  // 9. Vô hiệu hóa Geolocation API
  try {
    if (navigator.geolocation) {
      navigator.geolocation.getCurrentPosition = function(success, error){
        if (typeof error === "function") {
          error({ code: 1, message: "Geolocation disabled" });
        }
      };
      navigator.geolocation.watchPosition = function(){
        return 0;
      };
    }
  } catch(e){}

  // 10. Vô hiệu hóa PerformanceObserver (timing fingerprint)
  try {
    if (window.PerformanceObserver) {
      window.PerformanceObserver = function(){
        this.observe = function(){};
        this.disconnect = function(){};
      };
    }
    if (performance && performance.getEntriesByType) {
      var _getEntries = performance.getEntriesByType.bind(performance);
      performance.getEntriesByType = function(type){
        if (String(type).toLowerCase() === "resource") {
          return [];
        }
        return _getEntries(type);
      };
    }
  } catch(e){}

  // 11. Chặn console fingerprint qua Error.stack
  try {
    var _prepare = Error.prepareStackTrace;
    Error.prepareStackTrace = function(error, stack){
      return _prepare ? _prepare(error, stack) : "";
    };
  } catch(e){}

  // 12. Vô hiệu hóa Canvas fingerprint
  try {
    var _toDataURL = HTMLCanvasElement.prototype.toDataURL;
    HTMLCanvasElement.prototype.toDataURL = function(){
      return "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";
    };
    var _getImageData = CanvasRenderingContext2D.prototype.getImageData;
    CanvasRenderingContext2D.prototype.getImageData = function(){
      return new ImageData(1, 1);
    };
  } catch(e){}

  // 13. Vô hiệu hóa Audio fingerprint
  try {
    if (window.AudioContext || window.webkitAudioContext) {
      var _AudioContext = window.AudioContext || window.webkitAudioContext;
      var _createOscillator = _AudioContext.prototype.createOscillator;
      _AudioContext.prototype.createOscillator = function(){
        var osc = _createOscillator.call(this);
        osc.start = function(){};
        osc.stop = function(){};
        return osc;
      };
    }
  } catch(e){}

  // 14. Vô hiệu hóa WebGL fingerprint
  try {
    var _getParameter = WebGLRenderingContext.prototype.getParameter;
    WebGLRenderingContext.prototype.getParameter = function(param){
      if (param === 37445 || param === 37446) {
        return "Generic";
      }
      return _getParameter.call(this, param);
    };
  } catch(e){}

  // 15. Vô hiệu hóa navigator.plugins/mimeTypes fingerprint
  try {
    Object.defineProperty(navigator, "plugins", {
      get: function(){ return []; },
      configurable: true
    });
    Object.defineProperty(navigator, "mimeTypes", {
      get: function(){ return []; },
      configurable: true
    });
  } catch(e){}

  // 16. Vô hiệu hóa navigator.hardwareConcurrency/deviceMemory
  try {
    Object.defineProperty(navigator, "hardwareConcurrency", {
      get: function(){ return 2; },
      configurable: true
    });
    Object.defineProperty(navigator, "deviceMemory", {
      get: function(){ return 2; },
      configurable: true
    });
  } catch(e){}

  // 17. Vô hiệu hóa navigator.connection
  try {
    Object.defineProperty(navigator, "connection", {
      get: function(){
        return {
          effectiveType: "4g",
          rtt: 50,
          downlink: 10,
          saveData: false
        };
      },
      configurable: true
    });
  } catch(e){}

  // 18. Vô hiệu hóa navigator.languages
  try {
    Object.defineProperty(navigator, "languages", {
      get: function(){ return ["vi-VN", "vi", "en"]; },
      configurable: true
    });
  } catch(e){}

  // 19. Vô hiệu hóa navigator.platform
  try {
    Object.defineProperty(navigator, "platform", {
      get: function(){ return "Linux x86_64"; },
      configurable: true
    });
  } catch(e){}

  // 20. Vô hiệu hóa navigator.userAgentData
  try {
    if (navigator.userAgentData) {
      Object.defineProperty(navigator, "userAgentData", {
        get: function(){ return undefined; },
        configurable: true
      });
    }
  } catch(e){}

  // 21. Vô hiệu hóa Service Worker registration
  try {
    if (navigator.serviceWorker) {
      navigator.serviceWorker.register = function(){
        return Promise.reject(new Error("ServiceWorker disabled"));
      };
    }
  } catch(e){}

  // 22. Vô hiệu hóa BroadcastChannel (cross-tab tracking)
  try {
    if (window.BroadcastChannel) {
      window.BroadcastChannel = function(){
        this.postMessage = function(){};
        this.close = function(){};
        this.addEventListener = function(){};
        this.removeEventListener = function(){};
      };
    }
  } catch(e){}

  // 23. Vô hiệu hóa localStorage/sessionStorage tracking
  try {
    var _setItem = Storage.prototype.setItem;
    Storage.prototype.setItem = function(key, value){
      var lowerKey = String(key).toLowerCase();
      var blocked = ["_ga", "_gid", "_gcl", "_fbp", "_fbc", "amplitude", "mixpanel", "segment", "mp_", "ajs_", "intercom", "hubspot", "hs_", "_hjid", "_hjsession"];
      for (var i = 0; i < blocked.length; i++){
        if (lowerKey.indexOf(blocked[i]) === 0 || lowerKey.indexOf(blocked[i]) !== -1 && blocked[i].length > 3) {
          return;
        }
      }
      return _setItem.apply(this, arguments);
    };
  } catch(e){}

  // 24. Vô hiệu hóa document.cookie cho tracking cookie
  try {
    var _cookieDesc = Object.getOwnPropertyDescriptor(Document.prototype, "cookie");
    if (_cookieDesc && _cookieDesc.set) {
      Object.defineProperty(document, "cookie", {
        set: function(value){
          var lower = String(value).toLowerCase();
          var blocked = ["_ga=", "_gid=", "_gcl=", "_fbp=", "_fbc=", "amplitude", "mixpanel", "segment", "mp_", "ajs_", "intercom", "hubspot", "hs_", "_hjid", "_hjsession"];
          for (var i = 0; i < blocked.length; i++){
            if (lower.indexOf(blocked[i]) !== -1) {
              return;
            }
          }
          _cookieDesc.set.call(this, value);
        },
        get: _cookieDesc.get,
        configurable: true
      });
    }
  } catch(e){}

  // 25. Vô hiệu hóa requestIdleCallback (idle tracking)
  try {
    if (window.requestIdleCallback) {
      var _ric = window.requestIdleCallback;
      window.requestIdleCallback = function(cb){
        return _ric(function(){
          cb({ didTimeout: false, timeRemaining: function(){ return 50; } });
        }, { timeout: 1 });
      };
    }
  } catch(e){}

  // 26. Vô hiệu hóa IntersectionObserver (scroll tracking)
  try {
    if (window.IntersectionObserver) {
      var _IO = window.IntersectionObserver;
      window.IntersectionObserver = function(cb, opts){
        var obs = new _IO(cb, opts);
        var _observe = obs.observe.bind(obs);
        obs.observe = function(el){
          return _observe(el);
        };
        return obs;
      };
    }
  } catch(e){}

  // 27. Vô hiệu hóa MutationObserver (DOM tracking)
  try {
    if (window.MutationObserver) {
      var _MO = window.MutationObserver;
      window.MutationObserver = function(cb){
        var obs = new _MO(cb);
        var _observe = obs.observe.bind(obs);
        obs.observe = function(){
          return _observe.apply(obs, arguments);
        };
        return obs;
      };
    }
  } catch(e){}

  // 28. Vô hiệu hóa navigator.mediaDevices (camera/mic fingerprint)
  try {
    if (navigator.mediaDevices) {
      navigator.mediaDevices.enumerateDevices = function(){
        return Promise.resolve([]);
      };
      navigator.mediaDevices.getUserMedia = function(){
        return Promise.reject(new Error("MediaDevices disabled"));
      };
    }
  } catch(e){}

  // 29. Vô hiệu hóa navigator.permissions
  try {
    if (navigator.permissions && navigator.permissions.query) {
      navigator.permissions.query = function(){
        return Promise.resolve({ state: "denied", onchange: null });
      };
    }
  } catch(e){}

  // 30. Vô hiệu hóa navigator.credentials (credential leak)
  try {
    if (navigator.credentials) {
      navigator.credentials.get = function(){
        return Promise.reject(new Error("Credentials disabled"));
      };
      navigator.credentials.store = function(){
        return Promise.reject(new Error("Credentials disabled"));
      };
    }
  } catch(e){}

  // 31. Vô hiệu hóa SharedArrayBuffer (Spectre timing)
  try {
    if (window.SharedArrayBuffer) {
      window.SharedArrayBuffer = undefined;
    }
  } catch(e){}

  // 32. Vô hiệu hóa document.referrer
  try {
    Object.defineProperty(document, "referrer", {
      get: function(){ return ""; },
      configurable: true
    });
  } catch(e){}

  // 33. Vô hiệu hóa navigator.doNotTrack
  try {
    Object.defineProperty(navigator, "doNotTrack", {
      get: function(){ return "1"; },
      configurable: true
    });
  } catch(e){}

  // 34. Vô hiệu hóa window.name persistence
  try {
    Object.defineProperty(window, "name", {
      get: function(){ return ""; },
      set: function(){},
      configurable: true
    });
  } catch(e){}

  // 35. Vô hiệu hóa history.length fingerprint
  try {
    Object.defineProperty(history, "length", {
      get: function(){ return 1; },
      configurable: true
    });
  } catch(e){}

  // 36. Vô hiệu hóa navigator.pdfViewerEnabled
  try {
    Object.defineProperty(navigator, "pdfViewerEnabled", {
      get: function(){ return false; },
      configurable: true
    });
  } catch(e){}

  // 37. Vô hiệu hóa Date timezone fingerprint (giữ nguyên offset VN)
  try {
    var _getTimezoneOffset = Date.prototype.getTimezoneOffset;
    Date.prototype.getTimezoneOffset = function(){
      return -420;
    };
  } catch(e){}

  // 38. Vô hiệu hóa Intl.DateTimeFormat timezone
  try {
    var _resolvedOptions = Intl.DateTimeFormat.prototype.resolvedOptions;
    Intl.DateTimeFormat.prototype.resolvedOptions = function(){
      var opts = _resolvedOptions.call(this);
      opts.timeZone = "Asia/Ho_Chi_Minh";
      return opts;
    };
  } catch(e){}

  // 39. Vô hiệu hóa screen fingerprint
  try {
    Object.defineProperty(screen, "width", { get: function(){ return 1920; }, configurable: true });
    Object.defineProperty(screen, "height", { get: function(){ return 1080; }, configurable: true });
    Object.defineProperty(screen, "availWidth", { get: function(){ return 1920; }, configurable: true });
    Object.defineProperty(screen, "availHeight", { get: function(){ return 1040; }, configurable: true });
    Object.defineProperty(screen, "colorDepth", { get: function(){ return 24; }, configurable: true });
    Object.defineProperty(screen, "pixelDepth", { get: function(){ return 24; }, configurable: true });
  } catch(e){}

  // 40. Vô hiệu hóa window.outerWidth/outerHeight fingerprint
  try {
    Object.defineProperty(window, "outerWidth", { get: function(){ return 1920; }, configurable: true });
    Object.defineProperty(window, "outerHeight", { get: function(){ return 1080; }, configurable: true });
    Object.defineProperty(window, "innerWidth", { get: function(){ return 1920; }, configurable: true });
    Object.defineProperty(window, "innerHeight", { get: function(){ return 969; }, configurable: true });
  } catch(e){}

  // 41. Chặn console.log leak qua Error stack
  try {
    var _Error = Error;
    window.Error = function(){
      var err = new _Error();
      return err;
    };
    window.Error.prototype = _Error.prototype;
  } catch(e){}

  // 42. Vô hiệu hóa navigator.vibrate
  try {
    if (navigator.vibrate) {
      navigator.vibrate = function(){ return false; };
    }
  } catch(e){}

  // 43. Vô hiệu hóa navigator.share
  try {
    if (navigator.share) {
      navigator.share = function(){
        return Promise.reject(new Error("Share disabled"));
      };
    }
  } catch(e){}

  // 44. Vô hiệu hóa navigator.clipboard
  try {
    if (navigator.clipboard) {
      navigator.clipboard.readText = function(){
        return Promise.reject(new Error("Clipboard disabled"));
      };
      navigator.clipboard.writeText = function(){
        return Promise.reject(new Error("Clipboard disabled"));
      };
    }
  } catch(e){}

  // 45. Vô hiệu hóa document.hasStorageAccess
  try {
    if (document.hasStorageAccess) {
      document.hasStorageAccess = function(){
        return Promise.resolve(true);
      };
    }
  } catch(e){}

  // 46. Vô hiệu hóa navigator.storage
  try {
    if (navigator.storage && navigator.storage.estimate) {
      navigator.storage.estimate = function(){
        return Promise.resolve({ usage: 0, quota: 0 });
      };
    }
  } catch(e){}

  // 47. Vô hiệu hóa navigator.onLine fingerprint
  try {
    Object.defineProperty(navigator, "onLine", {
      get: function(){ return true; },
      configurable: true
    });
  } catch(e){}

  // 48. Vô hiệu hóa window.matchMedia fingerprint
  try {
    var _matchMedia = window.matchMedia;
    window.matchMedia = function(query){
      var mql = _matchMedia.call(window, query);
      var _addListener = mql.addListener;
      mql.addListener = function(){};
      var _addEventListener = mql.addEventListener;
      mql.addEventListener = function(){};
      return mql;
    };
  } catch(e){}

  // 49. Vô hiệu hóa Notification API
  try {
    if (window.Notification) {
      window.Notification.requestPermission = function(){
        return Promise.resolve("denied");
      };
    }
  } catch(e){}

  // 50. Vô hiệu hóa navigator.wakeLock
  try {
    if (navigator.wakeLock) {
      navigator.wakeLock.request = function(){
        return Promise.reject(new Error("WakeLock disabled"));
      };
    }
  } catch(e){}

  // 51. Vô hiệu hóa navigator.usb
  try {
    if (navigator.usb) {
      navigator.usb.getDevices = function(){
        return Promise.resolve([]);
      };
    }
  } catch(e){}

  // 52. Vô hiệu hóa navigator.bluetooth
  try {
    if (navigator.bluetooth) {
      navigator.bluetooth.getDevices = function(){
        return Promise.resolve([]);
      };
    }
  } catch(e){}

  // 53. Vô hiệu hóa navigator.serial
  try {
    if (navigator.serial) {
      navigator.serial.getPorts = function(){
        return Promise.resolve([]);
      };
    }
  } catch(e){}

  // 54. Vô hiệu hóa navigator.hid
  try {
    if (navigator.hid) {
      navigator.hid.getDevices = function(){
        return Promise.resolve([]);
      };
    }
  } catch(e){}

  // 55. Vô hiệu hóa navigator.xr
  try {
    if (navigator.xr) {
      navigator.xr.isSessionSupported = function(){
        return Promise.resolve(false);
      };
    }
  } catch(e){}

  // 56. Vô hiệu hóa payment request (fingerprint)
  try {
    if (window.PaymentRequest) {
      window.PaymentRequest = function(){
        throw new Error("PaymentRequest disabled");
      };
    }
  } catch(e){}

  // 57. Vô hiệu hóa CSS.supports fingerprint
  try {
    if (window.CSS && CSS.supports) {
      var _supports = CSS.supports.bind(CSS);
      CSS.supports = function(){
        return false;
      };
    }
  } catch(e){}

  // 58. Vô hiệu hóa navigator.userAgent override cho tracking
  try {
    var realUA = navigator.userAgent;
    Object.defineProperty(navigator, "userAgent", {
      get: function(){
        return realUA.replace(/HeadlessChrome/gi, "Chrome");
      },
      configurable: true
    });
  } catch(e){}

  // 59. Vô hiệu hóa window.opener (cross-origin tracking)
  try {
    Object.defineProperty(window, "opener", {
      get: function(){ return null; },
      configurable: true
    });
  } catch(e){}

  // 60. Vô hiệu hóa window.parent cross-origin leak
  try {
    if (window.parent && window.parent !== window) {
      Object.defineProperty(window, "parent", {
        get: function(){ return window; },
        configurable: true
      });
    }
  } catch(e){}

  // 61. Vô hiệu hóa document.visibilityState qua Object.defineProperty lần 2
  try {
    Object.defineProperty(Document.prototype, "hidden", {
      get: function(){ return false; },
      configurable: true
    });
    Object.defineProperty(Document.prototype, "visibilityState", {
      get: function(){ return "visible"; },
      configurable: true
    });
  } catch(e){}

  // 62. Vô hiệu hóa blur/focus window events
  try {
    window.addEventListener = (function(orig){
      return function(type, listener, options){
        var blocked = ["blur", "focus", "visibilitychange", "pagehide", "pageshow", "beforeunload", "unload"];
        if (blocked.indexOf(String(type).toLowerCase()) !== -1){
          return;
        }
        return orig.call(this, type, listener, options);
      };
    })(window.addEventListener);
  } catch(e){}

  // 63. Vô hiệu hóa Document.prototype.addEventListener
  try {
    var _docAdd = Document.prototype.addEventListener;
    Document.prototype.addEventListener = function(type, listener, options){
      var blocked = ["visibilitychange", "webkitvisibilitychange", "blur", "pagehide", "freeze", "resume"];
      if (blocked.indexOf(String(type).toLowerCase()) !== -1){
        return;
      }
      return _docAdd.call(this, type, listener, options);
    };
  } catch(e){}

  // 64. Vô hiệu hóa window.onblur / onfocus handlers
  try {
    Object.defineProperty(window, "onblur", {
      set: function(){},
      get: function(){ return null; },
      configurable: true
    });
    Object.defineProperty(window, "onfocus", {
      set: function(){},
      get: function(){ return null; },
      configurable: true
    });
    Object.defineProperty(window, "onvisibilitychange", {
      set: function(){},
      get: function(){ return null; },
      configurable: true
    });
  } catch(e){}

  // 65. Vô hiệu hóa document.onvisibilitychange
  try {
    Object.defineProperty(document, "onvisibilitychange", {
      set: function(){},
      get: function(){ return null; },
      configurable: true
    });
  } catch(e){}

  // 66. Vô hiệu hóa window.requestAnimationFrame timing leak
  try {
    var _raf = window.requestAnimationFrame;
    window.requestAnimationFrame = function(cb){
      return _raf.call(window, function(ts){
        return cb(16.666);
      });
    };
  } catch(e){}

  // 67. Vô hiệu hóa performance.now precision
  try {
    if (performance && performance.now) {
      var _now = performance.now.bind(performance);
      performance.now = function(){
        return Math.floor(_now() / 100) * 100;
      };
    }
  } catch(e){}

  // 68. Vô hiệu hóa navigator.getGamepads
  try {
    if (navigator.getGamepads) {
      navigator.getGamepads = function(){
        return [null, null, null, null];
      };
    }
  } catch(e){}

  // 69. Vô hiệu hóa window.speechSynthesis
  try {
    if (window.speechSynthesis) {
      window.speechSynthesis.getVoices = function(){
        return [];
      };
    }
  } catch(e){}

  // 70. Vô hiệu hóa navigator.keyboard
  try {
    if (navigator.keyboard) {
      navigator.keyboard.getLayoutMap = function(){
        return Promise.resolve(new Map());
      };
    }
  } catch(e){}
})();
`;

// ============================================================
// KẾT THÚC ANTI VISIBLE MODULE
// ============================================================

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
        name === ANTI_VISIBLE_COOKIE ||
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
    if (name === ANTI_VISIBLE_COOKIE) continue;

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

  // Anti Visible: xóa toàn bộ tracking header trước khi
  // gửi request lên upstream.
  for (const name of Object.keys(headers)) {
    if (TRACKING_HEADERS.has(name.toLowerCase())) {
      delete headers[name];
    }
  }

  // Ẩn IP thật bằng cách không forward X-Forwarded-For.
  delete headers["x-forwarded-for"];
  delete headers["x-forwarded-host"];
  delete headers["x-forwarded-proto"];
  delete headers["x-real-ip"];
  delete headers["forwarded"];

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

function createBodyRewriter(target, proxyHost, baseDomain, antiVisibleEnabled) {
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

    // Anti Visible: inject client script vào <head> của HTML.
    if (antiVisibleEnabled) {
      const headOpen = Buffer.from("<head>");
      const headOpenAlt = Buffer.from("<head ");
      const headClose = Buffer.from("</head>");
      const scriptTag = Buffer.from(
        "<script>" + ANTI_VISIBLE_CLIENT_SCRIPT + "</script>"
      );

      let headIdx = result.indexOf(headOpen);
      if (headIdx === -1) {
        headIdx = result.indexOf(headOpenAlt);
        if (headIdx !== -1) {
          // <head ...> -> tìm dấu > kết thúc
          const closeIdx = result.indexOf(Buffer.from(">"), headIdx);
          if (closeIdx !== -1) {
            headIdx = closeIdx;
          }
        }
      }

      if (headIdx !== -1) {
        // Chèn script ngay sau <head> hoặc sau >
        let insertAt = headIdx;
        if (result.indexOf(headOpen, headIdx) === headIdx) {
          insertAt = headIdx + headOpen.length;
        } else {
          const closeIdx = result.indexOf(Buffer.from(">"), headIdx);
          if (closeIdx !== -1) {
            insertAt = closeIdx + 1;
          }
        }

        const before = result.subarray(0, insertAt);
        const after = result.subarray(insertAt);
        result = Buffer.concat([before, scriptTag, after]);
      } else {
        // Nếu không có <head>, chèn trước <body> hoặc đầu document
        const bodyIdx = result.indexOf(Buffer.from("<body"));
        if (bodyIdx !== -1) {
          result = Buffer.concat([
            result.subarray(0, bodyIdx),
            scriptTag,
            result.subarray(bodyIdx)
          ]);
        } else {
          result = Buffer.concat([scriptTag, result]);
        }
      }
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
  tenantHost,
  antiVisibleEnabled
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

    // Anti Visible: xóa tracking/analytics header do upstream trả về.
    if (
      lower === "x-request-id" ||
      lower === "x-correlation-id" ||
      lower === "x-trace-id" ||
      lower === "x-amzn-trace-id" ||
      lower === "x-datadog-trace-id" ||
      lower === "x-datadog-parent-id" ||
      lower === "sentry-trace" ||
      lower === "traceparent" ||
      lower === "tracestate" ||
      lower === "report-to" ||
      lower === "nel" ||
      lower === "server-timing" ||
      lower === "expect-ct" ||
      lower === "x-powered-by" ||
      lower === "x-aspnet-version" ||
      lower === "x-aspnetmvc-version" ||
      lower === "x-generator" ||
      lower === "x-dns-prefetch-control"
    ) {
      continue;
    }

    res.setHeader(name, value);
  }

  cookies.push(...legacyCookieDeletions(req.headers.cookie));

  // Anti Visible: set cookie trạng thái để client-side script biết.
  if (antiVisibleEnabled) {
    cookies.push(
      ANTI_VISIBLE_COOKIE + "=1; Path=/; Secure; SameSite=Lax; Max-Age=" + ANTI_VISIBLE_MAX_AGE
    );
  }

  if (cookies.length) {
    res.setHeader("set-cookie", cookies);
  }

  // Anti Visible: thêm security header bảo vệ.
  if (antiVisibleEnabled) {
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "SAMEORIGIN");
    res.setHeader("Permissions-Policy",
      "geolocation=(), microphone=(), camera=(), " +
      "payment=(), usb=(), magnetometer=(), gyroscope=(), " +
      "accelerometer=(), ambient-light-sensor=(), " +
      "autoplay=(), encrypted-media=(), fullscreen=(self), " +
      "interest-cohort=(), midi=(), picture-in-picture=(), " +
      "sync-xhr=(), xr-spatial-tracking=()"
    );
    res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
    res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
    res.setHeader("Cross-Origin-Embedder-Policy", "require-corp");
  }
}

function isAntiVisibleEnabled(req) {
  const cookies = parseCookies(req.headers.cookie);

  if (cookies[ANTI_VISIBLE_COOKIE] === "0") {
    return false;
  }

  // Mặc định bật anti visible.
  return true;
}

function proxy(req, res, target, baseDomain, tenantHost, antiVisibleEnabled) {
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
        tenantHost,
        antiVisibleEnabled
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
          req.headers.host,
          baseDomain,
          antiVisibleEnabled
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
        version: "7.0.0",
        runtime: "nodejs",
        tenantDomain: getBaseDomain(healthTarget),
        antiVisible: true,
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

    // Anti Visible: endpoint điều khiển trạng thái.
    if (
      incoming.pathname === "/__anti-visible" ||
      incoming.pathname === "/__anti-visible/"
    ) {
      const action = incoming.searchParams.get("action") || "on";

      if (action === "off" || action === "0" || action === "disable") {
        res.setHeader(
          "Set-Cookie",
          ANTI_VISIBLE_COOKIE + "=0; Path=/; Secure; SameSite=Lax; Max-Age=" + ANTI_VISIBLE_MAX_AGE
        );
      } else {
        res.setHeader(
          "Set-Cookie",
          ANTI_VISIBLE_COOKIE + "=1; Path=/; Secure; SameSite=Lax; Max-Age=" + ANTI_VISIBLE_MAX_AGE
        );
      }

      res.statusCode = 302;
      res.setHeader("Location", "/");
      res.setHeader("Cache-Control", "no-store");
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

    // Anti Visible: chặn request trực tiếp tới tracking domain
    // nếu request đi qua proxy (host header là domain tracking).
    const reqHost = String(req.headers.host || "")
      .toLowerCase()
      .split(":")[0];

    if (TRACKING_HOSTS.has(reqHost)) {
      return sendJSON(res, 204, {});
    }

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

    const antiVisibleEnabled = isAntiVisibleEnabled(req);

    await proxy(
      req,
      res,
      target,
      baseDomain,
      tenantHost,
      antiVisibleEnabled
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
