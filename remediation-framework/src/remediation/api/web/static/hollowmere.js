/* Arachne landing: Hollowmere descent. Vanilla JS, no libraries. Everything animated here is drawn in code; the only remote
   assets are the scene plates / seam bands / sprite sheet (CSS + <img>, allowed by CSP img-src). */
(function () {
"use strict";
var REDUCED = window.matchMedia && matchMedia("(prefers-reduced-motion: reduce)").matches;
var FINE = window.matchMedia && matchMedia("(pointer: fine)").matches;
var isMobile = function () { return innerWidth <= 767; };
var $$ = function (s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); };
var rnd = function (a, b) { return a + Math.random() * (b - a); };
var clamp = function (v, a, b) { return Math.max(a, Math.min(b, v)); };
var EASE = "cubic-bezier(.2,.8,.2,1)";
var ONSCREEN = 50;                                                    // px margin outside the viewport that still draws

/* ---------- falls: ghost-light and lava streaks from pre-rendered sprites ---------- */
var SPR = {};
function streakSprite(stops) {
  var c = document.createElement("canvas"); c.width = 8; c.height = 160;
  var g = c.getContext("2d"), l = g.createLinearGradient(0, 0, 0, 160);
  stops.forEach(function (s) { l.addColorStop(s[0], s[1]); });
  g.fillStyle = l; g.fillRect(0, 0, 8, 160); return c;
}
SPR.ghost = [streakSprite([[0, "rgba(190,240,255,0)"], [.35, "rgba(210,248,255,.95)"], [1, "rgba(120,200,255,0)"]]),
             streakSprite([[0, "rgba(120,190,255,0)"], [.5, "rgba(140,215,255,.8)"], [1, "rgba(90,150,255,0)"]])];
SPR.lava = [streakSprite([[0, "rgba(255,190,80,0)"], [.4, "rgba(255,236,150,1)"], [1, "rgba(255,120,30,0)"]]),
            streakSprite([[0, "rgba(255,120,30,0)"], [.5, "rgba(255,150,50,.9)"], [1, "rgba(255,80,20,0)"]])];

function Fall(cv) {
  this.cv = cv; this.ctx = cv.getContext("2d");
  this.kind = cv.dataset.kind === "lava" ? "lava" : "ghost";
  this.speed = parseFloat(cv.dataset.speed || "1"); this.water = !!cv.dataset.water;
  this.fit(); var self = this; addEventListener("resize", function () { self.fit(); });
}
Fall.prototype.fit = function () {
  var cv = this.cv, dpr = Math.min(devicePixelRatio || 1, 1.5);
  this.w = cv.offsetWidth; this.h = cv.offsetHeight;                   // offset sizes ignore transforms (the hero's load zoom)
  cv.width = Math.max(4, this.w * dpr | 0); cv.height = Math.max(4, this.h * dpr | 0); this.dpr = dpr;
  var lava = this.kind === "lava", n = lava ? Math.round(this.w / 3) * 3 : Math.round(this.w / 2.2) * 2;
  this.s = [];
  for (var i = 0; i < Math.max(6, n); i++) {
    this.s.push({
      x: lava ? this.w * (.25 + Math.random() * .5) : Math.random() * this.w,
      sw: lava ? rnd(1, 3.2) : rnd(.8, 4), len: lava ? rnd(30, 100) : rnd(60, 280),
      v: (lava ? rnd(195, 350) : rnd(420, 760)) * this.speed, a: rnd(.18, .73), ph: Math.random() * 1000,
      sp: Math.random() < .45 ? 0 : 1 });
  }
};
Fall.prototype.draw = function (t) {
  var g = this.ctx, w = this.w, h = this.h, dpr = this.dpr, edge = this.kind === "ghost";
  g.setTransform(dpr, 0, 0, dpr, 0, 0); g.clearRect(0, 0, w, h);
  g.globalCompositeOperation = "source-over";
  if (this.water) {                                                    // seam falls get an opaque water body behind the streaks
    var b = g.createLinearGradient(0, 0, w, 0);
    b.addColorStop(0, "rgba(80,150,255,0)"); b.addColorStop(.18, "rgba(90,175,255,.7)");
    b.addColorStop(.5, "rgba(175,238,255,.96)"); b.addColorStop(.82, "rgba(90,175,255,.7)"); b.addColorStop(1, "rgba(80,150,255,0)");
    g.fillStyle = b; g.fillRect(0, 0, w, h);
  }
  g.globalCompositeOperation = "lighter";
  var sp = SPR[this.kind], span = h;
  for (var i = 0; i < this.s.length; i++) {
    var p = this.s[i], y = ((t * p.v + p.ph) % (h + p.len)) - p.len, a = p.a;
    if (edge) { var e = Math.abs(p.x / w - .5) * 2; a *= 1 - e * e * .6; }
    g.globalAlpha = a;
    g.drawImage(sp[p.sp], p.x - p.sw / 2, y, p.sw, p.len);
    g.drawImage(sp[p.sp], p.x - p.sw / 2, y - (h + p.len), p.sw, p.len);   // one span higher so the wrap is seamless
  }
  g.globalAlpha = 1;
};

/* ---------- dust: wisp, mote, spray, bubble, shimmer ---------- */
function Dust(cv) {
  this.cv = cv; this.ctx = cv.getContext("2d"); this.kind = cv.dataset.kind;
  var boxed = cv.dataset.x !== undefined;
  if (boxed) { cv.style.left = cv.dataset.x + "%"; cv.style.top = cv.dataset.y + "%"; cv.style.width = cv.dataset.w + "%"; cv.style.height = cv.dataset.h + "%"; }
  else { cv.style.position = "absolute"; cv.style.inset = "0"; cv.style.width = "100%"; cv.style.height = "100%"; }   // wisp / mote: the whole art box
  this.n = parseInt(cv.dataset.n || "50", 10); this.fit();
  var self = this; addEventListener("resize", function () { self.fit(); });
}
Dust.prototype.fit = function () {
  var cv = this.cv, dpr = Math.min(devicePixelRatio || 1, 1.5);
  this.w = cv.offsetWidth; this.h = cv.offsetHeight; this.dpr = dpr;
  cv.width = Math.max(4, this.w * dpr | 0); cv.height = Math.max(4, this.h * dpr | 0);
  this.p = [];
  for (var i = 0; i < this.n; i++) this.p.push({ u: Math.random(), v: Math.random(), r: Math.random(), ph: Math.random() * 6.283, sp: rnd(.4, 1.2) });
};
Dust.prototype.draw = function (t) {
  var g = this.ctx, w = this.w, h = this.h, k = this.kind, i, p, a, x, y, life;
  g.setTransform(this.dpr, 0, 0, this.dpr, 0, 0); g.clearRect(0, 0, w, h); g.globalCompositeOperation = "lighter";
  for (i = 0; i < this.p.length; i++) {
    p = this.p[i];
    if (k === "wisp") {
      var pr = (t * .02 * p.sp + p.v * .63) % .63;                                       // rises from the floor (.98) to .35, then respawns
      var v = .98 - pr; x = .2 + p.u * .6 + Math.sin(t * .8 + p.ph) * .012;
      a = Math.min(1, pr / .25) * Math.abs(Math.sin(2 * t + p.ph)) * .8;
      g.fillStyle = "rgba(190,240,255," + a + ")"; g.beginPath(); g.arc(x * w, v * h, .8 + p.r * 1.8, 0, 6.283); g.fill();
    } else if (k === "mote") {
      y = ((p.v - t * .008 * p.sp) % 1 + 1) % 1; x = p.u + Math.sin(t * .5 + p.ph) * .02;
      g.fillStyle = "rgba(170,225,255," + (.25 + p.r * .5) + ")"; g.beginPath(); g.arc(x * w, y * h, .6 + p.r * 1.4, 0, 6.283); g.fill();
    } else if (k === "spray") {
      life = (t * p.sp * .8 + p.ph) % 1;
      x = (p.u + (p.r - .5) * .6 * life) * w; y = (p.v * .25 + life * life * .9) * h;
      g.fillStyle = "rgba(200,245,255," + (1 - life) + ")"; g.beginPath(); g.arc(x, y, .7 + p.r * 1.6, 0, 6.283); g.fill();
    } else if (k === "bubble") {
      life = (t * p.sp * .16 + p.ph) % 1;
      x = (p.u + Math.sin(t * 1.4 + p.ph) * .03) * w; y = (1 - life) * h; a = Math.sin(life * Math.PI) * .9;
      var r = (2 + p.r * 7) * (w / 1440 * 1.6 + .6), gr = g.createRadialGradient(x - r * .3, y - r * .3, 0, x, y, r);
      gr.addColorStop(0, "rgba(255,240,180," + a + ")"); gr.addColorStop(.6, "rgba(255,170,70," + .55 * a + ")"); gr.addColorStop(1, "rgba(255,120,40,0)");
      g.fillStyle = gr; g.beginPath(); g.arc(x, y, r, 0, 6.283); g.fill();
    } else if (k === "shimmer") {
      a = Math.max(0, Math.sin(t * (1.2 + 2 * p.r) + p.ph)) * .8;
      var spread = .3 + .7 * p.v, len = 12 + p.r * 20;
      x = (.5 + (p.u - .5) * spread) * w; y = p.v * h;
      g.fillStyle = "rgba(255,240,205," + a + ")"; g.fillRect(x - len / 2, y, len, 1.2);
    }
  }
};

/* ---------- sprites ---------- */
var SHEET = { w: 1024, h: 688 };
var CROP = { ghost1: [39, 103, 204, 221], ghost2: [303, 122, 152, 212], ghost3: [538, 125, 208, 201], ghost4: [833, 70, 131, 280],
             batUp: [41, 389, 203, 221], batDown: [299, 389, 195, 221] };
function crop(el, key) {
  var c = CROP[key];
  el.style.backgroundSize = (SHEET.w / c[2] * 100) + "% " + (SHEET.h / c[3] * 100) + "%";
  el.style.backgroundPosition = (c[0] / (SHEET.w - c[2]) * 100) + "% " + (c[1] / (SHEET.h - c[3]) * 100) + "%";
}
var sheetUrl = (document.getElementById("sheetProbe") || {}).dataset ? document.getElementById("sheetProbe").dataset.sheet : "";
var SHEET_IMG = new Image();
var sprites = [];
$$(".sprite").forEach(function (el) {
  var s = { el: el, art: el.closest(".art"), ph: Math.random() * 100, ox: 0, oy: 0, vx: 0, vy: 0 };
  el.style.opacity = "0";                                                              // hidden until the sheet is in
  if (el.classList.contains("ghost")) {
    var c = CROP[el.dataset.s]; s.kind = "ghost"; s.x = parseFloat(el.dataset.x); s.y = parseFloat(el.dataset.y);
    el.style.left = s.x + "%"; el.style.top = s.y + "%"; el.style.width = el.dataset.w + "%"; el.style.aspectRatio = c[2] + " / " + c[3];
    el.style.marginLeft = "-" + (parseFloat(el.dataset.w) / 2) + "%"; s.crop = el.dataset.s;
  } else {
    var band = el.dataset.band.split(",").map(Number); s.kind = "bat"; s.band = band; s.dur = rnd(9, 16); s.off = Math.random();
    s.wob = rnd(1, 4); s.fr = rnd(8, 12); s.w = rnd(1.6, 3.2);
    el.style.width = s.w + "%"; el.style.aspectRatio = "203 / 221"; s.crop = "batUp";
  }
  sprites.push(s);
});
function applySprites() {                                                              // (re)apply every crop once the sheet exists
  sprites.forEach(function (s) {
    s.el.style.backgroundImage = "url('" + sheetUrl + "')"; crop(s.el, s.crop); s.el.style.opacity = ""; s.el.classList.add("ready");
  });
}
SHEET_IMG.onload = applySprites;
if (sheetUrl) SHEET_IMG.src = sheetUrl;

/* ---------- state ---------- */
var falls = $$("canvas.fall").map(function (c) { return new Fall(c); });
var dusts = $$("canvas.dust").map(function (c) { return new Dust(c); });
var mx = -9999, my = -9999, lx = innerWidth / 2, ly = innerHeight / 2;
var lamp = document.getElementById("lamp");
if (FINE) addEventListener("pointermove", function (e) { mx = e.clientX; my = e.clientY; if (lamp) lamp.classList.add("on"); }, { passive: true });

var heroArt = document.getElementById("heroArt"), heroCopy = document.getElementById("heroCopy"),
    heroTitle = document.getElementById("heroTitle"), heroSec = document.getElementById("top");
var target = scrollY, cur = scrollY, wheeling = false, last = performance.now(), prevCur = cur, vel = 0;

/* eased momentum on a wheel (fine pointers only); keyboard, touch and anchors stay native */
if (!REDUCED && FINE) {
  addEventListener("wheel", function (e) {
    if (e.ctrlKey || e.defaultPrevented) return;
    for (var n = e.target; n && n !== document.body; n = n.parentElement) { var o = getComputedStyle(n).overflowY; if ((o === "auto" || o === "scroll") && n.scrollHeight > n.clientHeight) return; }
    e.preventDefault(); if (!wheeling) target = scrollY; wheeling = true;
    target = clamp(target + e.deltaY * (e.deltaMode === 1 ? 32 : 1), 0, document.documentElement.scrollHeight - innerHeight);
  }, { passive: false });
}
addEventListener("scroll", function () { if (!wheeling) { target = cur = scrollY; } }, { passive: true });

var onscreen = function (el, t) { var r = el.getBoundingClientRect(); return r.bottom > -ONSCREEN && r.top < innerHeight + ONSCREEN && r.right > -ONSCREEN && r.left < innerWidth + ONSCREEN; };

/* dangling spider: a silk line that pays out with scroll speed and gathers back when you stop */
var dangler = document.getElementById("dangler"), dlen = 60, dsway = 0;
function spider(dt, t) {
  if (!dangler) return;
  var tgt = clamp(70 + Math.abs(vel) * 9, 70, innerHeight * .46);
  dlen += (tgt - dlen) * (1 - Math.exp(-(tgt > dlen ? 5 : 1.6) * dt));
  dangler.style.setProperty("--len", dlen.toFixed(1) + "px");
  dangler.firstElementChild.style.transform = "rotate(" + (Math.sin(t * 1.1) * 6 + clamp(vel * .5, -14, 14)).toFixed(2) + "deg)";
}

/* film grain: a small noise canvas, refreshed a few times a second */
var grain = document.getElementById("grain"), gctx = grain && grain.getContext("2d"), gimg, gt = 0;
if (grain && !REDUCED) { grain.width = 200; grain.height = 200; gimg = gctx.createImageData(200, 200); }
function drawGrain() {
  var d = gimg.data;
  for (var i = 0; i < d.length; i += 4) { var v = Math.random() * 255 | 0; d[i] = d[i + 1] = d[i + 2] = v; d[i + 3] = 255; }
  gctx.putImageData(gimg, 0, 0);
}

/* lightning: rare, soft, never more than three quick pulses */
var flash = document.getElementById("flash");
function lightning() {
  if (flash && !REDUCED && !document.hidden) { flash.classList.remove("on"); void flash.offsetWidth; flash.classList.add("on"); try { window.dispatchEvent(new Event("arachne-thunder")); } catch (e) {} }
  setTimeout(lightning, rnd(14000, 32000));
}

var T0 = performance.now(), frame = 0;
function tick(now) {
  var dt = Math.min(.05, (now - last) / 1000); last = now; var t = (now - T0) / 1000;
  if (REDUCED) { cur = target = scrollY; }
  else {
    cur += (target - cur) * (1 - Math.exp(-7.5 * dt));                             // exponential ease towards the target
    if (Math.abs(target - cur) < .05) { cur = target; wheeling = false; }
    if (wheeling) scrollTo(0, cur);
  }
  vel = (cur - prevCur) / Math.max(dt, .001) / 60; prevCur = cur;

  var hh = heroSec.offsetHeight || 1;
  heroArt.style.transform = "translate3d(0," + (cur * .32).toFixed(2) + "px,0)";   // hero art lags at .32x
  heroCopy.style.transform = "translate3d(0," + (cur * .55).toFixed(2) + "px,0)";  // copy lags at .55x
  heroTitle.style.setProperty("--lsx", (clamp(cur / hh, 0, 1) * .18).toFixed(4) + "em");   // letters spread as you descend

  if (lamp && FINE) { lx += (mx - lx) * (1 - Math.exp(-10 * dt)); ly += (my - ly) * (1 - Math.exp(-10 * dt)); lamp.style.transform = "translate3d(" + lx.toFixed(1) + "px," + ly.toFixed(1) + "px,0)"; }

  var tt = REDUCED ? 0 : t, i;
  for (i = 0; i < falls.length; i++) if (REDUCED ? !falls[i].done : onscreen(falls[i].cv)) { falls[i].draw(tt); falls[i].done = true; }
  for (i = 0; i < dusts.length; i++) if (REDUCED ? !dusts[i].done : onscreen(dusts[i].cv)) { dusts[i].draw(tt); dusts[i].done = true; }

  if (!REDUCED) {
    for (i = 0; i < sprites.length; i++) {
      var s = sprites[i], art = s.art.getBoundingClientRect(), aw = s.art.offsetWidth, ah = s.art.offsetHeight;
      if (art.bottom < -200 || art.top > innerHeight + 200) continue;
      var k = t + s.ph;
      if (s.kind === "ghost") {
        var r = s.el.getBoundingClientRect(), cx = r.left + r.width / 2, cy = r.top + r.height / 2, dx = cx - mx, dy = cy - my, d = Math.hypot(dx, dy), tx = 0, ty = 0;
        if (d < 260 && d > 1) { var push = Math.pow(1 - d / 260, 1.5) * 90; tx = dx / d * push; ty = dy / d * push; }
        var ease = 1 - Math.exp(-3 * dt); s.ox += (tx - s.ox) * ease; s.oy += (ty - s.oy) * ease;
        var wx = Math.sin(.35 * k + s.ph) * .012 * aw, wy = Math.sin(.9 * k + s.ph) * .014 * ah;
        s.el.style.transform = "translate3d(" + (s.ox + wx).toFixed(1) + "px," + (s.oy + wy).toFixed(1) + "px,0) rotate(" + (Math.sin(.7 * k + s.ph) * 6 + s.ox * .05).toFixed(2) + "deg)";
      } else {
        var p = ((k / s.dur) + s.off) % 1, x = -8 + p * 116, y = s.band[0] + (s.band[1] - s.band[0]) * (.5 + .5 * Math.sin(s.off * 40)) + Math.sin(p * 9 + s.off * 6) * s.wob;
        s.el.style.left = x + "%"; s.el.style.top = y + "%";
        var down = ((k * s.fr) | 0) % 2 === 1; if (down !== s.down) { s.down = down; if (s.el.classList.contains("ready")) crop(s.el, down ? "batDown" : "batUp"); }
      }
    }
    spider(dt, t);
    if (grain && (++frame % 6 === 0)) drawGrain();
  }
  requestAnimationFrame(tick);
}

/* ---------- mobile: art width / focus come from CSS; sections grow to hold their copy ---------- */
function fitScenes() {
  $$(".scene").forEach(function (sc) {
    var c = sc.querySelector(".copy");
    if (c && isMobile()) sc.style.setProperty("--cpH", (c.offsetTop + c.offsetHeight + sc.offsetHeight * .24) + "px");   // keep clear of the lower seam band else sc.style.removeProperty("--cpH");
  });
}

/* ---------- intro + reveals ---------- */
function intro() {
  var txt = heroTitle.textContent; heroTitle.textContent = "";
  txt.split("").forEach(function (ch, i) { var s = document.createElement("span"); s.className = "ch"; s.style.setProperty("--k", i); s.textContent = ch; heroTitle.appendChild(s); });
  if (REDUCED || !Element.prototype.animate) return;
  $$(".ch", heroTitle).forEach(function (el, i) {
    el.animate([{ transform: "translateY(110%)" }, { transform: "none" }], { duration: 1200, delay: 250 + i * 70, easing: EASE, fill: "backwards" });
  });
  var sub = document.getElementById("heroSub");
  sub.animate([{ letterSpacing: "1.4em", transform: "translateY(14px)", clipPath: "inset(0 50% 0 50%)" }, { letterSpacing: ".62em", transform: "none", clipPath: "inset(0 0 0 0)" }],
    { duration: 1600, delay: 900, easing: EASE, fill: "backwards" });
  [document.getElementById("heroLede"), document.getElementById("heroCta")].forEach(function (el, i) {
    el.animate([{ transform: "translate(" + (i ? "0" : "-50%") + ",18px)", clipPath: "inset(0 0 100% 0)" }, { transform: "translate(" + (i ? "0" : "-50%") + ",0)", clipPath: "inset(0)" }],
      { duration: 1100, delay: 1500 + i * 200, easing: EASE, fill: "backwards" });
  });
  document.getElementById("heroBg").animate([{ transform: "scale(1.09)" }, { transform: "scale(1)" }], { duration: 2600, easing: EASE });
}
function wrapCopy() {
  $$(".copy").forEach(function (c) {
    var i = 0;
    Array.prototype.slice.call(c.children).forEach(function (kid) {
      var ln = document.createElement("div"); ln.className = "ln";
      c.insertBefore(ln, kid); ln.appendChild(kid);
      kid.classList.add("up"); kid.style.setProperty("--i", i++);
    });
  });
}
function reveal() {
  $$(".copy:not(.in)").forEach(function (c) { if (c.getBoundingClientRect().top < innerHeight * .8) c.classList.add("in"); });
}

wrapCopy(); intro(); fitScenes(); reveal();
if (REDUCED) $$(".copy").forEach(function (c) { c.classList.add("in"); });
addEventListener("scroll", reveal, { passive: true });
addEventListener("resize", fitScenes);
if (document.fonts && document.fonts.ready) document.fonts.ready.then(fitScenes);

/* in-page anchors: jump natively, the easing above does the glide */
$$('a[href^="#"]').forEach(function (a) {
  a.addEventListener("click", function (e) {
    var id = a.getAttribute("href").slice(1), el = id && document.getElementById(id);
    if (!el) return; e.preventDefault(); wheeling = false;
    var y = el.getBoundingClientRect().top + scrollY - (id === "top" ? 0 : 0);
    scrollTo(0, y); target = y;
    if (history.replaceState) history.replaceState(null, "", "#" + id);
  });
});

if (!REDUCED) setTimeout(lightning, rnd(6000, 12000));
requestAnimationFrame(tick);
})();
