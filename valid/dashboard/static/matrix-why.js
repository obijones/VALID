// "Why" popover: one delegated click listener loads a per-cell explanation into a
// shared <dialog>, instead of putting a request on every cell. Serves both the CVE
// Matrix list (the enclosing table carries data-slug) and the daily lists (the table
// carries data-why-template, e.g. "/cve/{cve}/why/{dim}"). The dialog opens first (so a
// slow or failed load is still visible), then the fragment is fetched; an error leaves a
// readable message, never a stuck spinner.
(function () {
  "use strict";

  function open(dlg) {
    if (typeof dlg.showModal === "function") {
      if (!dlg.open) dlg.showModal();
    } else {
      dlg.setAttribute("open", "");
    }
  }

  function whyUrl(host, cve, dim) {
    if (host && host.dataset.whyTemplate) {
      return host.dataset.whyTemplate
        .replace("{cve}", encodeURIComponent(cve))
        .replace("{dim}", encodeURIComponent(dim));
    }
    if (host && host.dataset.slug) {
      return "/cve-matrix/" + encodeURIComponent(host.dataset.slug) +
        "/" + encodeURIComponent(cve) + "/why/" + encodeURIComponent(dim);
    }
    return null;
  }

  document.addEventListener("click", function (e) {
    var btn = e.target.closest ? e.target.closest("button.why") : null;
    if (!btn) return;
    var dlg = document.getElementById("why-dialog");
    var body = document.getElementById("why-body");
    if (!dlg || !body) return;
    var cve = btn.dataset.cve;
    var dim = btn.dataset.dim;
    if (!cve || !dim) return;
    var url = whyUrl(btn.closest("[data-why-template], [data-slug]"), cve, dim);
    if (!url) return;
    body.innerHTML = '<p class="muted">Loading...</p>';
    open(dlg);
    fetch(url, { headers: { "X-Requested-With": "fetch" } })
      .then(function (r) {
        if (!r.ok) throw new Error("HTTP " + r.status);
        return r.text();
      })
      .then(function (html) { body.innerHTML = html; })
      .catch(function () {
        body.innerHTML = '<p class="note">Could not load the explanation. ' +
          'The dashboard may be restarting; close this and try again.</p>';
      });
  });

  // Click on the backdrop (outside the dialog's content box) closes it.
  document.addEventListener("click", function (e) {
    var dlg = document.getElementById("why-dialog");
    if (dlg && e.target === dlg) dlg.close();
  });
})();
