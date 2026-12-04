window.addEventListener("DOMContentLoaded", function () {
  var fetcher = window.GraphiQL.createFetcher({ url: "/api/v1/graphql" });
  var root = window.ReactDOM.createRoot(document.getElementById("graphiql"));
  root.render(window.React.createElement(window.GraphiQL, { fetcher: fetcher }));
});
