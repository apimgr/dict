window.addEventListener("DOMContentLoaded", function () {
  var baseURL = document.documentElement.dataset.baseUrl || "";
  var fetcher = window.GraphiQL.createFetcher({ url: baseURL + "/api/v1/server/graphql" });
  var container = document.getElementById("graphiql");
  var labels = container.dataset;
  var root = window.ReactDOM.createRoot(container);
  root.render(window.React.createElement(window.GraphiQL, { fetcher: fetcher }));
  function labelGraphiQLEditors() {
    container.querySelectorAll("textarea").forEach(function (editor, index) {
      if (!editor.getAttribute("aria-label")) {
        editor.setAttribute("aria-label", editor.readOnly ? labels.documentationLabel : index === 0 ? labels.queryEditorLabel : labels.responseEditorLabel);
      }
    });
    container.querySelectorAll(".CodeMirror-scroll").forEach(function (editor) {
      editor.tabIndex = 0;
      editor.setAttribute("role", "region");
      editor.setAttribute("aria-label", labels.scrollRegionLabel);
    });
    container.querySelectorAll(".docExplorerShow").forEach(function (button) {
      button.removeAttribute("aria-label");
    });
  }
  new MutationObserver(labelGraphiQLEditors).observe(container, { childList: true, subtree: true });
  labelGraphiQLEditors();
});
