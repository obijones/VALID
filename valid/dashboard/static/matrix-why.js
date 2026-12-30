// CVE Matrix "why" popover: one delegated click listener loads a per-cell
// explanation into a shared <dialog>, instead of putting a request on every cell.
// The dialog opens first (so a slow or failed load is still visible), then the
// fragment is fetched; an error leaves a readable message, never a stuck spinner.
(function () {
  "use strict";
  var table = document.getElementById("matrix-table");
  var dlg = document.getElementById("why-dialog");
  var body = document.getElementById("why-body");
  if (!table || !dlg || !body) return;

  function open() {
    if (typeof dlg.showModal === "function") {
      if (!dlg.open) dlg.showModal();
    } else {
      dlg.setAttribute("open", "");
    }
  }

  table.addEventListener("click", function (e) {
    var btn = e.target.closest ? e.target.closest("button.why") : null;
    if (!btn) return;
    var slug = table.dataset.slug;
    var cve = btn.dataset.cve;
    var dim = btn.dataset.dim;
    if (!slug || !cve || !dim) return;
    var url = "/cve-matrix/" + encodeURIComponent(slug) +
      "/" + encodeURIComponent(cve) + "/why/" + encodeURIComponent(dim);
    body.innerHTML = '<p class="muted">Loading...</p>';
    open();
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
  dlg.addEventListener("click", function (e) {
    if (e.target === dlg) dlg.close();
  });
})();
