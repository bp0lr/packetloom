(function () {
  "use strict";

  // Stable annotation for automation over vendored Swagger UI 5.34.1.
  //
  // This file is our own (not upstream) and knows only that version's DOM: it
  // does not modify classes, roles, aria-*, ids, styles, or the bundle. It only
  // adds idempotent data-* attributes to nodes the vendor already renders, and
  // reuses the spec the UI itself loaded to map each operation (method + path)
  // to its operationId. It does not read or write the token: authorization
  // continues to live only in Swagger UI's in-memory store.
  //
  // Annotations are recomputed in a coalesced way (one requestAnimationFrame per
  // burst) on DOM changes. Structured values go in data-pl-*; data-testid only
  // locates the node.

  var HTTP_METHODS = {
    get: true,
    head: true,
    post: true,
    put: true,
    patch: true,
    delete: true,
    options: true,
    trace: true
  };

  // The only place with knowledge of the vendor DOM (contract with 5.34.1).
  var VENDOR = {
    rootID: "swagger-ui",
    opblock: ".opblock",
    opblockMethodClass: /^opblock-(get|head|post|put|patch|delete|options|trace)$/,
    summaryControl: ".opblock-summary-control",
    summaryPath: ".opblock-summary-path",
    tryOut: "button.btn.try-out__btn",
    execute: "button.btn.execute",
    liveResponses: "table.live-responses-table",
    responseRow: "tbody tr.response",
    responseStatus: "td.response-col_status",
    authButton: "div.auth-wrapper > button.btn.authorize",
    authDialog: "div.dialog-ux",
    authBearerInput: "input#auth-bearer-value",
    authSubmit: ".auth-container button.authorize",
    authClose: "button.close-modal"
  };

  var SPEC_POLL_MS = 120;
  var SPEC_TIMEOUT_MS = 20000;

  var root = null;
  var observer = null;
  var store = null;
  var subscribed = false;
  var scheduled = false;
  var index = null; // { byKey, bearerScheme }
  var specWaitStart = 0;
  var specGaveUp = false;

  function setAttr(element, name, value) {
    if (!element) {
      return;
    }
    if (element.getAttribute(name) !== value) {
      element.setAttribute(name, value);
    }
  }

  function removeAttr(element, name) {
    if (element && element.hasAttribute(name)) {
      element.removeAttribute(name);
    }
  }

  // Converts the store's immutable containers to plain objects without
  // assuming their shape. If it is already a plain object, returns it as-is.
  function toPlain(value) {
    if (!value) {
      return null;
    }
    if (typeof value.toJS === "function") {
      try {
        return value.toJS();
      } catch (error) {
        return null;
      }
    }
    return value;
  }

  function buildIndex(spec) {
    var plain = toPlain(spec);
    if (!plain || typeof plain !== "object" || !plain.paths || typeof plain.paths !== "object") {
      return null;
    }
    var byKey = Object.create(null);
    Object.keys(plain.paths).forEach(function (path) {
      var item = plain.paths[path];
      if (!item || typeof item !== "object") {
        return;
      }
      Object.keys(item).forEach(function (method) {
        var lower = String(method).toLowerCase();
        if (!HTTP_METHODS[lower]) {
          return;
        }
        var operation = item[method];
        if (!operation || typeof operation !== "object" || !operation.operationId) {
          return;
        }
        var tag = "";
        if (Object.prototype.toString.call(operation.tags) === "[object Array]" && operation.tags.length > 0) {
          tag = String(operation.tags[0]);
        }
        byKey[lower.toUpperCase() + " " + path] = {
          operationId: String(operation.operationId),
          method: lower.toUpperCase(),
          path: path,
          tag: tag
        };
      });
    });

    var bearerScheme = "";
    var schemes = plain.components && plain.components.securitySchemes;
    if (schemes && typeof schemes === "object") {
      Object.keys(schemes).forEach(function (name) {
        var scheme = schemes[name];
        if (
          !bearerScheme &&
          scheme &&
          String(scheme.type).toLowerCase() === "http" &&
          String(scheme.scheme).toLowerCase() === "bearer"
        ) {
          bearerScheme = name;
        }
      });
    }
    return { byKey: byKey, bearerScheme: bearerScheme };
  }

  function readSpec() {
    var ui = window.ui;
    if (!ui || !ui.specSelectors || typeof ui.specSelectors.specJson !== "function") {
      return null;
    }
    try {
      return ui.specSelectors.specJson() || null;
    } catch (error) {
      return null;
    }
  }

  function attachStore() {
    if (subscribed || !window.ui || typeof window.ui.getStore !== "function") {
      return;
    }
    try {
      store = window.ui.getStore();
    } catch (error) {
      return;
    }
    if (store && typeof store.subscribe === "function") {
      store.subscribe(schedule);
      subscribed = true;
    }
  }

  function operationMethod(element) {
    var classes = element.classList;
    for (var i = 0; i < classes.length; i += 1) {
      var match = VENDOR.opblockMethodClass.exec(classes[i]);
      if (match) {
        return { lower: match[1], upper: match[1].toUpperCase() };
      }
    }
    return null;
  }

  function operationPath(element) {
    var summary = element.querySelector(VENDOR.summaryPath);
    var path = summary && summary.getAttribute("data-path");
    return path && path.charAt(0) === "/" ? path : null;
  }

  function responseStatus(cell) {
    if (!cell) {
      return "";
    }
    var text = String(cell.textContent || "");
    var match = /(?:^|\s)([1-5]\d{2})(?:\s|$)/.exec(text);
    return match ? match[1] : "";
  }

  function annotateOperation(element, entry) {
    var operationId = entry.operationId;
    var testId = "pl-op-" + operationId;
    var isOpen = element.classList.contains("is-open");

    setAttr(element, "data-testid", testId);
    setAttr(element, "data-pl-op", operationId);
    setAttr(element, "data-pl-method", entry.method);
    setAttr(element, "data-pl-path", entry.path);
    setAttr(element, "data-pl-tag", entry.tag);
    setAttr(element, "data-pl-op-open", isOpen ? "true" : "false");

    setAttr(element.querySelector(VENDOR.summaryControl), "data-testid", testId + "-toggle");
    setAttr(element.querySelector(VENDOR.tryOut), "data-testid", testId + "-tryout");
    setAttr(element.querySelector(VENDOR.execute), "data-testid", testId + "-execute");

    var table = element.querySelector(VENDOR.liveResponses);
    if (!table) {
      return;
    }
    var rows = table.querySelectorAll(VENDOR.responseRow);
    for (var i = 0; i < rows.length; i += 1) {
      var statusCell = rows[i].querySelector(VENDOR.responseStatus);
      if (!statusCell) {
        continue;
      }
      var isLast = i === rows.length - 1;
      var status = isLast ? responseStatus(statusCell) : "";
      if (status) {
        setAttr(statusCell, "data-testid", testId + "-response-status");
        setAttr(statusCell, "data-pl-status", status);
      } else {
        removeAttr(statusCell, "data-testid");
        removeAttr(statusCell, "data-pl-status");
      }
    }
  }

  function annotateAuthDom() {
    if (!root) {
      return;
    }
    setAttr(root.querySelector(VENDOR.authButton), "data-testid", "pl-auth-button");
    setAttr(root.querySelector(VENDOR.authDialog), "data-testid", "pl-auth-dialog");
    var submit = root.querySelector(VENDOR.authSubmit);
    var staleSubmit = root.querySelectorAll('.auth-container button[data-testid="pl-auth-submit"]');
    for (var i = 0; i < staleSubmit.length; i += 1) {
      if (staleSubmit[i] !== submit) {
        removeAttr(staleSubmit[i], "data-testid");
      }
    }
    setAttr(submit, "data-testid", "pl-auth-submit");
    setAttr(root.querySelector(VENDOR.authClose), "data-testid", "pl-auth-close");
    var input = root.querySelector(VENDOR.authBearerInput);
    if (input) {
      setAttr(input, "data-testid", "pl-auth-input");
      if (index && index.bearerScheme) {
        setAttr(input, "data-pl-scheme", index.bearerScheme);
      }
    }
  }

  function authorizedCount() {
    var count = 0;
    var ui = window.ui;
    try {
      var authorized = ui && ui.authSelectors && ui.authSelectors.authorized();
      if (authorized && typeof authorized.size === "number") {
        count = authorized.size;
      } else if (authorized) {
        var plain = toPlain(authorized);
        count = plain ? Object.keys(plain).length : 0;
      }
    } catch (error) {
      count = 0;
    }
    if (count === 0 && root) {
      // The vendor marks "locked" when isAuthorized is true. It is only a
      // diagnostic fallback; the main source is the store selector.
      count = root.querySelectorAll("div.auth-wrapper button.btn.authorize.locked").length;
    }
    return count;
  }

  function annotateAuthState() {
    var count = authorizedCount();
    setAttr(root, "data-pl-auth", count > 0 ? "authorized" : "anonymous");
    setAttr(root, "data-pl-auth-count", String(count));
  }

  function annotate() {
    if (!root) {
      root = document.getElementById(VENDOR.rootID);
      if (!root) {
        return;
      }
    }

    annotateAuthDom();
    annotateAuthState();

    var operations = root.querySelectorAll(VENDOR.opblock);
    var mapped = 0;

    if (index) {
      for (var i = 0; i < operations.length; i += 1) {
        var element = operations[i];
        var method = operationMethod(element);
        var path = operationPath(element);
        var entry = method && path ? index.byKey[method.upper + " " + path] : null;
        if (!entry) {
          continue;
        }
        annotateOperation(element, entry);
        mapped += 1;
      }
    }

    setAttr(root, "data-pl-ops-total", String(operations.length));
    setAttr(root, "data-pl-ops-mapped", String(mapped));

    var warning = "";
    if (specGaveUp) {
      warning = "spec_index_unavailable";
    } else if (index && operations.length === 0) {
      warning = "no_operations";
    } else if (index && mapped < operations.length) {
      warning = "unmapped_ops";
    }
    setAttr(root, "data-pl-warning", warning);

    // Ready is live state, not a latch: it is only 1 when the spec is indexed,
    // operations are rendered, and all of them were annotated. If a re-render
    // leaves operations unmapped, it returns to 0 with diagnostics.
    var ready = !!index && operations.length > 0 && mapped === operations.length;
    setAttr(root, "data-pl-ready", ready ? "1" : "0");
  }

  function schedule() {
    if (scheduled) {
      return;
    }
    scheduled = true;
    var run = function () {
      scheduled = false;
      annotate();
    };
    if (typeof window.requestAnimationFrame === "function") {
      window.requestAnimationFrame(run);
    } else {
      window.setTimeout(run, 16);
    }
  }

  function pollSpec() {
    if (!index) {
      attachStore();
      var spec = readSpec();
      if (spec) {
        index = buildIndex(spec);
      }
      if (!index) {
        if (Date.now() - specWaitStart >= SPEC_TIMEOUT_MS) {
          specGaveUp = true;
        } else {
          window.setTimeout(pollSpec, SPEC_POLL_MS);
        }
      }
    }
    schedule();
  }

  function start() {
    root = document.getElementById(VENDOR.rootID);
    if (!root) {
      return;
    }
    if (typeof window.MutationObserver === "function") {
      observer = new window.MutationObserver(schedule);
      // Without observing attributes: our own annotations do not retrigger the
      // observer and there are no loops. characterData covers response status.
      observer.observe(root, { childList: true, subtree: true, characterData: true });
    }
    specWaitStart = Date.now();
    pollSpec();
  }

  // The script loads after the initializer: load listeners run in order, so
  // window.ui already exists when this starts. If not, spec polling retries in
  // a bounded manner.
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", start, { once: true });
  } else {
    start();
  }
})();
