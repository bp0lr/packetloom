(function () {
  "use strict";

  // The UI runs only against its own origin. The interceptor resolves each URL
  // and rejects external destinations so an in-memory Bearer is never sent
  // outside Packetloom. Tokens are not read or written in storage, cookies, or
  // query: authorization lives only in Swagger UI state.
  function sameOriginURL(rawURL) {
    var resolved = new URL(String(rawURL), window.location.origin);
    if (
      resolved.origin !== window.location.origin ||
      resolved.username !== "" ||
      resolved.password !== ""
    ) {
      throw new Error("Request blocked: destination outside the local origin.");
    }
    return resolved;
  }

  // The MCP transport negotiates JSON and SSE in Accept. Swagger UI propagates
  // the operation's media type selector, which may leave only
  // text/event-stream and make the POST fail. Only for POST /mcp is the explicit
  // value set and duplicated case-insensitive variants discarded.
  function setMCPAccept(request, resolved) {
    var method = String(request.method || "").toUpperCase();
    if (method !== "POST" || resolved.pathname !== "/mcp") {
      return;
    }
    var headers = request.headers || {};
    Object.keys(headers).forEach(function (name) {
      if (name.toLowerCase() === "accept") {
        delete headers[name];
      }
    });
    headers.Accept = "application/json, text/event-stream";
    request.headers = headers;
  }

  function requestInterceptor(request) {
    var resolved = sameOriginURL(request.url);
    request.url = resolved.href;
    setMCPAccept(request, resolved);
    return request;
  }

  window.addEventListener("load", function () {
    window.ui = window.SwaggerUIBundle({
      url: "/openapi.json",
      dom_id: "#swagger-ui",
      layout: "BaseLayout",
      presets: [window.SwaggerUIBundle.presets.apis],
      deepLinking: true,
      validatorUrl: null,
      queryConfigEnabled: false,
      persistAuthorization: false,
      withCredentials: false,
      tryItOutEnabled: false,
      supportedSubmitMethods: ["get", "head", "post"],
      syntaxHighlight: false,
      requestInterceptor: requestInterceptor
    });
  });
})();
