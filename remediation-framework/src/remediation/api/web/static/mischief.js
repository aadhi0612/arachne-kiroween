/* Arachne landing: the mischief layer. The guide ghost that talks, and the boo-toast that
   opens with the interface creed, then cycles error messages written to make you smile.
   Vanilla JS; every string is local; nothing here touches the network. */
(function () {
"use strict";
var REDUCED = window.matchMedia && matchMedia("(prefers-reduced-motion: reduce)").matches;

/* ---------- the guide ghost: rotating one-liners ---------- */
var SAYS = [
  "Boo. Your dependencies screamed. It's handled.",
  "I don't haunt houses. I haunt node_modules.",
  "That critical CVE? Exorcised. You're welcome.",
  "Follow me. I know which gate your last fix died at.",
  "I read the lockfile. We need to talk about lodash.",
  "Nothing merges without you. Even ghosts respect consent.",
  "The cauldron is just a build pipeline with better lighting.",
  "I float. Your stack overflow trace does not. Tragic."
];
function guide() {
  var g = document.getElementById("guideGhost"), b = document.getElementById("gBub"), say = document.getElementById("gSay");
  if (!g || !b || !say) return;
  g.classList.add("on");
  var i = 0;
  function swap() {
    b.classList.remove("on");
    setTimeout(function () {
      i = (i + 1) % SAYS.length; say.textContent = SAYS[i];
      b.classList.add("on");
    }, REDUCED ? 0 : 500);
  }
  say.textContent = SAYS[0];
  setTimeout(function () { b.classList.add("on"); }, REDUCED ? 0 : 600);
  if (!REDUCED) setInterval(swap, 7000);
}

/* ---------- the boo-toast: the creed first, then mischief ---------- */
var CREED = "Scare me, then make it easy. I want an interface with a little mischief in it, like a ghost that guides me or an error message that makes me laugh. If I smile and still know what to tap next, you\u2019ve won me over.";
var BOOS = [
  "<em>404:</em> boring UI not found. The ghost ate it.",
  "<em>Warning:</em> 2,047 vulnerabilities found in the demo repo. All fixable. None boring.",
  "<em>Notice:</em> this page frightened 3 build pipelines. They recovered.",
  "<em>Error 0xC0FFEE:</em> the cauldron is empty. Refilling from the advisory feed.",
  "<em>Heads up:</em> if you can read this, the ghost didn't get you. Yet.",
  "<em>Tip:</em> the five gates are real. The ghost is also real. Both are on your side.",
  "<em>Signal lost:</em> a transitive dependency is hiding in the mist. Arachne found it anyway."
];
function toast() {
  var t = document.getElementById("boo"), m = document.getElementById("booMsg");
  if (!t || !m) return;
  var shown = 0, timer = null;
  function show(what, creedMode) {
    m.innerHTML = "";                                    // build with textContent, never raw HTML from elsewhere
    if (creedMode) { m.textContent = "\u201C" + what + "\u201D"; }
    else {
      var parts = what.split(/(<em>.*?<\/em>)/);
      parts.forEach(function (p) {
        var mt = /^<em>(.*)<\/em>$/.exec(p);
        if (mt) { var e = document.createElement("em"); e.textContent = mt[1]; m.appendChild(e); }
        else if (p) { m.appendChild(document.createTextNode(p)); }
      });
    }
    t.classList.add("on");
  }
  function next() {
    show(BOOS[shown % BOOS.length], false);
    shown++;
  }
  function cycle() {
    timer = setInterval(next, 6500);
  }
  t.addEventListener("click", function () {
    t.classList.remove("on");
    if (timer) clearInterval(timer);
    setTimeout(function () { show(CREED, true); next(); cycle(); }, 60000);   // it comes back. it always comes back.
  });
  setTimeout(function () {
    show(CREED, true);
    if (!REDUCED) setTimeout(function () { next(); cycle(); }, 9000);
  }, 4500);
}

if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", function () { guide(); toast(); });
else { guide(); toast(); }
})();
