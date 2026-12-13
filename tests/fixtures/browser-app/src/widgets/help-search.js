export function mountHelpSearch(container) {
  const q = new URLSearchParams(window.location.search).get("q");
  if (!q) return;
  container.innerHTML = `<h3>Results for ${q}</h3><ul class="loading"></ul>`;
  fetch("/help/search.json?q=" + encodeURIComponent(q))
    .then((r) => r.json())
    .then((items) => {
      const list = container.querySelector("ul");
      list.classList.remove("loading");
      for (const item of items) {
        const li = document.createElement("li");
        const link = document.createElement("a");
        link.href = "/help/" + encodeURIComponent(item.slug);
        link.textContent = item.title;
        li.append(link);
        list.append(li);
      }
    });
}
