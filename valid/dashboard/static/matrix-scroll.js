// Keep the CVE Matrix's top scrollbar (#matrix-scroll-top) in sync with the table's
// own horizontal scroll (#matrix-wrap), so the columns can be scrolled from the top as
// well as the bottom. No dependencies; runs once the table is in the DOM.
(function () {
  function init() {
    var top = document.getElementById('matrix-scroll-top');
    var spacer = document.getElementById('matrix-scroll-top-spacer');
    var wrap = document.getElementById('matrix-wrap');
    var table = document.getElementById('matrix-table');
    if (!top || !spacer || !wrap || !table) { return; }

    function sizeSpacer() { spacer.style.width = table.scrollWidth + 'px'; }
    sizeSpacer();
    window.addEventListener('resize', sizeSpacer);

    // Mirror scroll position both ways, guarding against the feedback loop.
    var syncing = false;
    function mirror(from, to) {
      from.addEventListener('scroll', function () {
        if (syncing) { return; }
        syncing = true;
        to.scrollLeft = from.scrollLeft;
        syncing = false;
      });
    }
    mirror(top, wrap);
    mirror(wrap, top);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
