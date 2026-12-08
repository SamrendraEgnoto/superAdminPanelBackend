import { getEstimatorBaseUrl } from '../utils/embedSecurity.js';

/**
 * Serves the hardened, multi-tenant 3D Estimator loader script (`embed.js`).
 *
 * Usage on any client website (e.g. https://client.com/estimator):
 *   <div id="grip-estimator"></div>
 *   <script src="https://gripestimator.com/api/bridge/embed.js" data-tenant="<KEY>" async></script>
 *
 * Security properties:
 *  - Validates estimator base URL scheme (https:// or localhost http://).
 *  - Whitelists and validates forwarded query parameters (room, tenantId, buildingId, config, quoteId, source).
 *  - Enforces strict `event.origin === iframeOrigin && event.source === iframe.contentWindow` on postMessage.
 *  - Sets `referrerpolicy="strict-origin-when-cross-origin"` and `X-Content-Type-Options: nosniff`.
 */
export function serveEmbedScript(req, res) {
  const defaultEstimatorBase = getEstimatorBaseUrl();

  const scriptBody = `(function () {
  "use strict";

  var DEFAULT_ESTIMATOR_BASE = ${JSON.stringify(defaultEstimatorBase)};
  var SAFE_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
  var OBJECT_ID_RE = /^[a-fA-F0-9]{24}$/;
  var INITIAL_SCRIPT = document.currentScript || null;

  function findScriptElement() {
    if (INITIAL_SCRIPT) return INITIAL_SCRIPT;
    if (document.currentScript) return document.currentScript;
    var scripts = document.querySelectorAll("script[data-site], script[data-tenant]");
    return scripts.length ? scripts[scripts.length - 1] : null;
  }

  function sanitizeBaseUrl(raw) {
    try {
      var u = new URL(String(raw || DEFAULT_ESTIMATOR_BASE).trim());
      var isLocal = u.hostname === "localhost" || u.hostname === "127.0.0.1";
      if (u.protocol !== "https:" && !(u.protocol === "http:" && isLocal)) {
        return DEFAULT_ESTIMATOR_BASE;
      }
      return u.href.replace(/\\/+$/, "").split("?")[0].split("#")[0];
    } catch (e) {
      return DEFAULT_ESTIMATOR_BASE;
    }
  }

  function getParentPageUrl() {
    try {
      var cleanPath = (window.location.pathname || "/").replace(/\\/+$/, "");
      return cleanPath && cleanPath !== "/"
        ? window.location.origin + cleanPath
        : window.location.origin;
    } catch (e) {
      return "";
    }
  }

  function sanitizeHeight(raw) {
    var val = String(raw || "820px").trim();
    return /^\\d{2,4}(px|vh|%)$/.test(val) ? val : "820px";
  }

  function init() {
    var scriptEl = findScriptElement();
    var parentParams = new URLSearchParams(window.location.search || "");

    var siteSlug = (scriptEl && scriptEl.getAttribute("data-site")) || parentParams.get("site") || "";
    siteSlug = String(siteSlug).trim().toLowerCase();

    var tenantKey = (scriptEl && scriptEl.getAttribute("data-tenant")) || parentParams.get("tenant") || parentParams.get("key") || "";
    tenantKey = String(tenantKey).trim();

    if ((!siteSlug || !SAFE_ID_RE.test(siteSlug)) && (!tenantKey || !SAFE_ID_RE.test(tenantKey))) {
      if (window.console && console.warn) {
        console.warn("[GripEstimator] Missing or invalid data-site / data-tenant embed identifier.");
      }
      return;
    }

    var estimatorBase = sanitizeBaseUrl(scriptEl && scriptEl.getAttribute("data-estimator-url"));
    var targetSelector = (scriptEl && scriptEl.getAttribute("data-target")) || "#grip-estimator";
    var height = sanitizeHeight(scriptEl && scriptEl.getAttribute("data-height"));

    var container = document.querySelector(targetSelector);
    if (!container && scriptEl && scriptEl.parentNode) {
      container = document.createElement("div");
      container.id = "grip-estimator";
      scriptEl.parentNode.insertBefore(container, scriptEl);
    }
    if (!container) return;

    // Avoid double-mounting if script executes twice
    if (container.getAttribute("data-grip-mounted") === "1") return;
    container.setAttribute("data-grip-mounted", "1");

    var iframeUrl = new URL(estimatorBase + "/");
    if (siteSlug && SAFE_ID_RE.test(siteSlug)) {
      iframeUrl.searchParams.set("site", siteSlug);
    } else if (tenantKey && SAFE_ID_RE.test(tenantKey)) {
      iframeUrl.searchParams.set("tenant", tenantKey);
    }

    var parentPageUrl = getParentPageUrl();
    if (parentPageUrl) {
      iframeUrl.searchParams.set("embedUrl", parentPageUrl);
    }

    // Forward safe, whitelisted deep-link query params from parent page -> iframe
    var room = parentParams.get("room");
    if (room && SAFE_ID_RE.test(room)) {
      iframeUrl.searchParams.set("room", room);
    }

    var tenantId = parentParams.get("tenantId");
    var buildingId = parentParams.get("buildingId");
    if (tenantId && SAFE_ID_RE.test(tenantId) && buildingId && OBJECT_ID_RE.test(buildingId)) {
      iframeUrl.searchParams.set("tenantId", tenantId);
      iframeUrl.searchParams.set("buildingId", buildingId);
    }

    var quoteId = parentParams.get("quoteId");
    if (quoteId && SAFE_ID_RE.test(quoteId)) {
      iframeUrl.searchParams.set("quoteId", quoteId);
    }

    var config = parentParams.get("config");
    if (config && config.length <= 16384) {
      iframeUrl.searchParams.set("config", config);
    }

    var source = parentParams.get("source");
    if (source && SAFE_ID_RE.test(source)) {
      iframeUrl.searchParams.set("source", source);
    }

    var iframe = document.createElement("iframe");
    iframe.src = iframeUrl.toString();
    iframe.title = "3D Building Estimator";
    iframe.width = "100%";
    iframe.style.width = "100%";
    iframe.style.height = height;
    iframe.style.minHeight = "640px";
    iframe.style.border = "0";
    iframe.style.display = "block";
    iframe.setAttribute("allow", "fullscreen; clipboard-write");
    iframe.setAttribute("referrerpolicy", "strict-origin-when-cross-origin");
    iframe.setAttribute("loading", "eager");

    container.innerHTML = "";
    container.appendChild(iframe);

    var expectedIframeOrigin = iframeUrl.origin;

    window.addEventListener("message", function (event) {
      if (!event || event.origin !== expectedIframeOrigin || event.source !== iframe.contentWindow) {
        return;
      }
      var data = event.data;
      if (!data || typeof data !== "object") return;

      if (data.type === "GRIP_ROOM_CREATED" && data.roomId && SAFE_ID_RE.test(String(data.roomId))) {
        try {
          var nextUrl = new URL(window.location.href);
          // Never write secret tenant keys into the parent browser URL bar
          nextUrl.searchParams.delete("tenant");
          nextUrl.searchParams.delete("key");
          nextUrl.searchParams.set("room", String(data.roomId));
          window.history.replaceState(null, "", nextUrl.pathname + nextUrl.search);
        } catch (e) {}
      } else if (
        data.type === "GRIP_SAVED_DESIGN" &&
        data.tenantId && SAFE_ID_RE.test(String(data.tenantId)) &&
        data.buildingId && OBJECT_ID_RE.test(String(data.buildingId))
      ) {
        try {
          var savedUrl = new URL(window.location.href);
          savedUrl.searchParams.set("tenantId", String(data.tenantId));
          savedUrl.searchParams.set("buildingId", String(data.buildingId));
          savedUrl.hash = "";
          window.history.replaceState(null, "", savedUrl.pathname + savedUrl.search);
        } catch (e) {}
      } else if (data.type === "GRIP_RESIZE") {
        var h = Number(data.height);
        if (Number.isFinite(h) && h >= 400 && h <= 3000) {
          iframe.style.height = Math.round(h) + "px";
        }
      }
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
`;

  res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
  res.setHeader('Cache-Control', 'public, max-age=300');
  res.setHeader('Cross-Origin-Resource-Policy', 'cross-origin');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  return res.status(200).send(scriptBody);
}

