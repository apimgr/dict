window.addEventListener("DOMContentLoaded", function () {
  var baseURL = document.documentElement.dataset.baseUrl || "";
  function labelSwaggerControls() {
    var input = document.querySelector("#download-url-input");
    if (input) {
      input.setAttribute("aria-label", "OpenAPI document URL");
      var labels = Array.from(input.labels || []);
      if (!labels.some(function (label) { return label.textContent.trim(); })) {
        var label = document.createElement("label");
        label.className = "download-url-label";
        label.htmlFor = input.id;
        label.textContent = "OpenAPI document URL";
        input.parentNode.insertBefore(label, input);
      }
    }
    var serverSelect = document.querySelector("#servers");
    if (serverSelect) {
      serverSelect.setAttribute("aria-label", "API server");
      if (!Array.from(serverSelect.labels || []).some(function (label) { return label.textContent.trim(); })) {
        var selectLabel = document.createElement("label");
        selectLabel.className = "swagger-server-label";
        selectLabel.htmlFor = serverSelect.id;
        selectLabel.textContent = "API server";
        serverSelect.parentNode.insertBefore(selectLabel, serverSelect);
      }
    }
    document.querySelectorAll(".swagger-ui .float-right > a[target=\"_blank\"]").forEach(function (link) {
      if (!link.textContent.trim() && !link.getAttribute("aria-label")) {
        link.setAttribute("aria-label", "Open the Swagger API documentation");
      }
    });
    document.querySelectorAll(".swagger-ui .opblock-summary-control a.nostyle[href^=\"#/\"]").forEach(function (link) {
      var path = document.createElement("span");
      path.className = link.className;
      while (link.firstChild) {
        path.appendChild(link.firstChild);
      }
      link.replaceWith(path);
    });
  }
  var root = document.getElementById("swagger-ui");
  if (root) {
    new MutationObserver(labelSwaggerControls).observe(root, { childList: true, subtree: true });
  }
  window.SwaggerUIBundle({
    url: baseURL + "/api/v1/server/swagger",
    dom_id: "#swagger-ui",
    deepLinking: true,
    presets: [window.SwaggerUIBundle.presets.apis, window.SwaggerUIStandalonePreset],
    layout: "StandaloneLayout",
    onComplete: labelSwaggerControls
  });
  labelSwaggerControls();
});
