// Sets the PrScan URL from ?url= and loads the harness bundle for ?view=pr (default) or ?view=hub.
const q = new URLSearchParams(window.location.search);
window.PRSCAN_URL = (q.get("url") || "http://localhost:5000").replace(/\/+$/, "");
const s = document.createElement("script");
s.src = q.get("view") === "hub" ? "../dist-harness/repo-hub.js" : "../dist-harness/pr-tab.js";
document.body.appendChild(s);
