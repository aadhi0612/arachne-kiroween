/* Arachne night: the one script every page loads (landing, /simulator, /app, docs).
   1. Sound: a generated horror bed (no audio files, so nothing to load and nothing for the CSP to allow): a detuned
      minor-second drone, wind, a slow heartbeat, a far bell, creaks, breaths and thunder, all through a hall reverb.
      Browsers refuse sound before a gesture, so it wakes on the first click/key/touch and the switch (bottom-left)
      remembers the choice in localStorage `arachne-sound`. Off by the visitor's choice = silent on every page.
   2. Atmosphere on pages that do not have their own (the landing already does): film grain, a heartbeat vignette,
      rare lightning and blinking eyes in the dark.
   Reduced motion keeps the sound switch but drops the flashes, the eyes and the moving grain. */
(function () {
  "use strict";
  var KEY = "arachne-sound";
  var doc = document, win = window;
  var REDUCED = !!(win.matchMedia && win.matchMedia("(prefers-reduced-motion: reduce)").matches);
  var HOLLOW = doc.body && doc.body.classList.contains("hollow");
  function store(k, v) { try { if (v === undefined) return localStorage.getItem(k); localStorage.setItem(k, v); } catch (e) { return null; } }
  function rnd(a, b) { return a + Math.random() * (b - a); }
  function el(tag, cls, parent) { var n = doc.createElement(tag); if (cls) n.className = cls; (parent || doc.body).appendChild(n); return n; }

  /* ------------------------------------------------------------------ sound */
  var AC = win.AudioContext || win.webkitAudioContext;
  var ctx = null, master = null, wet = null, dry = null, running = false, timers = [], noiseBuf = null;
  var wantOn = store(KEY) !== "off";            // default: on, as soon as the browser lets it
  var LEVEL = 0.55;

  function noise() {
    if (noiseBuf) return noiseBuf;
    var n = ctx.sampleRate * 3, b = ctx.createBuffer(1, n, ctx.sampleRate), d = b.getChannelData(0), last = 0;
    for (var i = 0; i < n; i++) { last = (last + 0.02 * (Math.random() * 2 - 1)) / 1.02; d[i] = last * 3.5; }  // brown-ish
    return (noiseBuf = b);
  }
  function impulse(sec) {
    var n = Math.floor(ctx.sampleRate * sec), b = ctx.createBuffer(2, n, ctx.sampleRate);
    for (var c = 0; c < 2; c++) { var d = b.getChannelData(c); for (var i = 0; i < n; i++) d[i] = (Math.random() * 2 - 1) * Math.pow(1 - i / n, 2.6); }
    return b;
  }
  function env(g, t, a, peak, rel) {          // attack/release envelope on a gain param
    g.gain.cancelScheduledValues(t); g.gain.setValueAtTime(0.0001, t);
    g.gain.exponentialRampToValueAtTime(peak, t + a); g.gain.exponentialRampToValueAtTime(0.0001, t + a + rel);
  }
  function send(node, wetAmt) {
    var d = ctx.createGain(); d.gain.value = 1 - wetAmt * 0.5; node.connect(d); d.connect(dry);
    var w = ctx.createGain(); w.gain.value = wetAmt; node.connect(w); w.connect(wet);
  }
  function loopNoise(freq, q, type, level) {
    var s = ctx.createBufferSource(); s.buffer = noise(); s.loop = true;
    var f = ctx.createBiquadFilter(); f.type = type; f.frequency.value = freq; f.Q.value = q;
    var g = ctx.createGain(); g.gain.value = level; s.connect(f); f.connect(g); send(g, 0.4); s.start();
    return { f: f, g: g };
  }

  function build() {
    ctx = new AC();
    var comp = ctx.createDynamicsCompressor(); comp.threshold.value = -22; comp.ratio.value = 6;
    master = ctx.createGain(); master.gain.value = 0.0001; master.connect(comp); comp.connect(ctx.destination);
    dry = ctx.createGain(); dry.connect(master);
    var verb = ctx.createConvolver(); verb.buffer = impulse(5.5); wet = ctx.createGain(); wet.gain.value = 0.75; wet.connect(verb); verb.connect(master);

    // drone: root, a flat minor second above it and a tritone, each breathing slowly
    [[55, "sawtooth", 0.05], [58.3, "sawtooth", 0.045], [77.8, "sine", 0.06], [110.4, "triangle", 0.025]].forEach(function (p, i) {
      var o = ctx.createOscillator(); o.type = p[1]; o.frequency.value = p[0]; o.detune.value = rnd(-9, 9);
      var lp = ctx.createBiquadFilter(); lp.type = "lowpass"; lp.frequency.value = 260; lp.Q.value = 3;
      var g = ctx.createGain(); g.gain.value = p[2];
      var lfo = ctx.createOscillator(); lfo.frequency.value = 0.04 + i * 0.023;
      var lg = ctx.createGain(); lg.gain.value = p[2] * 0.55; lfo.connect(lg); lg.connect(g.gain);
      var lf2 = ctx.createOscillator(); lf2.frequency.value = 0.03 + i * 0.017;
      var lg2 = ctx.createGain(); lg2.gain.value = 140; lf2.connect(lg2); lg2.connect(lp.frequency);
      o.connect(lp); lp.connect(g); send(g, 0.35); o.start(); lfo.start(); lf2.start();
    });
    // wind: two slow bands
    var w1 = loopNoise(420, 1.4, "bandpass", 0.55), w2 = loopNoise(1100, 3, "bandpass", 0.10);
    [w1.f, w2.f].forEach(function (f, i) {
      var l = ctx.createOscillator(); l.frequency.value = 0.05 + i * 0.07; var lg = ctx.createGain(); lg.gain.value = i ? 500 : 190;
      l.connect(lg); lg.connect(f.frequency); l.start();
    });
    var gl = ctx.createOscillator(); gl.frequency.value = 0.07; var glg = ctx.createGain(); glg.gain.value = 0.22;
    gl.connect(glg); glg.connect(w1.g.gain); gl.start();
  }

  function thump(t, v) {                      // one heart sound
    var o = ctx.createOscillator(), g = ctx.createGain(); o.type = "sine";
    o.frequency.setValueAtTime(82, t); o.frequency.exponentialRampToValueAtTime(38, t + 0.16);
    env(g, t, 0.012, v, 0.22); o.connect(g); send(g, 0.15); o.start(t); o.stop(t + 0.4);
  }
  function heartbeat() { var t = ctx.currentTime + 0.05; thump(t, 0.55); thump(t + 0.3, 0.36); }
  function bell() {                           // far, inharmonic, long
    var t = ctx.currentTime + 0.05, f = [196, 233.1, 311.1, 370][Math.floor(Math.random() * 4)];
    [[1, 0.14, 7], [2.76, 0.07, 5], [5.4, 0.035, 3], [8.93, 0.018, 2]].forEach(function (p) {
      var o = ctx.createOscillator(), g = ctx.createGain(); o.type = "sine"; o.frequency.value = f * p[0];
      env(g, t, 0.006, p[1], p[2]); o.connect(g); send(g, 0.9); o.start(t); o.stop(t + p[2] + 0.2);
    });
  }
  function creak() {                          // old wood: a falling, wobbling saw through a narrow band
    var t = ctx.currentTime + 0.05, o = ctx.createOscillator(), f = ctx.createBiquadFilter(), g = ctx.createGain(), d = rnd(0.9, 2.1);
    o.type = "sawtooth"; var a = rnd(150, 260); o.frequency.setValueAtTime(a, t); o.frequency.exponentialRampToValueAtTime(a * rnd(0.45, 0.7), t + d);
    var v = ctx.createOscillator(); v.frequency.value = rnd(14, 30); var vg = ctx.createGain(); vg.gain.value = 9; v.connect(vg); vg.connect(o.frequency);
    f.type = "bandpass"; f.frequency.value = rnd(500, 1100); f.Q.value = 9; env(g, t, d * 0.3, 0.06, d * 0.8);
    o.connect(f); f.connect(g); send(g, 0.5); o.start(t); v.start(t); o.stop(t + d + 0.3); v.stop(t + d + 0.3);
  }
  function breath() {                         // a whisper that is not quite there
    var t = ctx.currentTime + 0.05, s = ctx.createBufferSource(); s.buffer = noise(); s.loop = true;
    var f = ctx.createBiquadFilter(); f.type = "bandpass"; f.frequency.value = rnd(1800, 3200); f.Q.value = 5;
    var g = ctx.createGain(), d = rnd(2.2, 3.6); env(g, t, d * 0.45, 0.07, d * 0.55);
    var pan = ctx.createStereoPanner ? ctx.createStereoPanner() : null; if (pan) pan.pan.value = rnd(-1, 1);
    s.connect(f); f.connect(g); if (pan) { g.connect(pan); send(pan, 0.7); } else send(g, 0.7); s.start(t); s.stop(t + d + 0.2);
  }
  function scrape() {                         // a thin, rising high string, for the odd chill
    var t = ctx.currentTime + 0.05, o = ctx.createOscillator(), g = ctx.createGain(), d = rnd(3, 5), b = rnd(880, 1500);
    o.type = "sine"; o.frequency.setValueAtTime(b, t); o.frequency.linearRampToValueAtTime(b * 1.06, t + d);
    var v = ctx.createOscillator(); v.frequency.value = 5.5; var vg = ctx.createGain(); vg.gain.value = 7; v.connect(vg); vg.connect(o.frequency);
    env(g, t, d * 0.6, 0.012, d * 0.4); o.connect(g); send(g, 0.8); o.start(t); v.start(t); o.stop(t + d + 0.2); v.stop(t + d + 0.2);
  }
  function thunder() {
    if (!running) return;
    var t = ctx.currentTime + rnd(0.15, 0.5), s = ctx.createBufferSource(); s.buffer = noise(); s.loop = true;
    var f = ctx.createBiquadFilter(); f.type = "lowpass"; f.frequency.setValueAtTime(380, t); f.frequency.exponentialRampToValueAtTime(70, t + 3.5);
    var g = ctx.createGain(); env(g, t, 0.05, 0.55, 3.6); s.connect(f); f.connect(g); send(g, 0.6); s.start(t); s.stop(t + 4);
  }

  var EVENTS = [[bell, 2], [creak, 3], [breath, 3], [scrape, 1]];
  function pick() { var sum = 0, i; for (i = 0; i < EVENTS.length; i++) sum += EVENTS[i][1]; var r = Math.random() * sum; for (i = 0; i < EVENTS.length; i++) { r -= EVENTS[i][1]; if (r <= 0) return EVENTS[i][0]; } return heartbeat; }
  function schedule() {
    if (!running) return;
    timers.push(setTimeout(function () { if (running && !doc.hidden) pick()(); schedule(); }, rnd(2500, 8500)));
  }
  var beat = 0;
  function pulse() {                          // a faint heartbeat bed under everything, ~52 bpm
    if (!running) return;
    if (!doc.hidden) heartbeat();
    beat = setTimeout(pulse, 1150 + rnd(-60, 60));
  }

  function start() {
    if (!AC) return;
    try {
      if (!ctx) build();
      var go = function () {
        running = true; master.gain.cancelScheduledValues(ctx.currentTime);
        master.gain.setTargetAtTime(LEVEL, ctx.currentTime, 1.6);                // fade in from silence
        schedule(); clearTimeout(beat); beat = setTimeout(pulse, 1500); ui();
      };
      if (ctx.state === "suspended") ctx.resume().then(go, function () { running = false; ui(); }); else go();
    } catch (e) { running = false; ui(); }
  }
  function stop() {
    running = false; timers.forEach(clearTimeout); timers = []; clearTimeout(beat);
    if (ctx && master) { master.gain.cancelScheduledValues(ctx.currentTime); master.gain.setTargetAtTime(0.0001, ctx.currentTime, 0.25); setTimeout(function () { if (!running && ctx) ctx.suspend(); }, 900); }
    ui();
  }

  /* ----------------------------------------------------------------- switch */
  var btn, hint, woke = false;
  var ICON_ON = '<svg class="on" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 9.5v5h3.6L13 19V5L7.6 9.5z"/><path d="M16.2 8.8a4.6 4.6 0 0 1 0 6.4M18.8 6.2a8.3 8.3 0 0 1 0 11.6"/></svg>';
  var ICON_OFF = '<svg class="off" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 9.5v5h3.6L13 19V5L7.6 9.5z"/><path d="M17 9.5l4 5M21 9.5l-4 5"/></svg>';
  function ui() {
    if (!btn) return;
    var on = running;
    btn.setAttribute("aria-pressed", on ? "true" : "false");
    btn.setAttribute("aria-label", on ? "Mute the sound" : "Turn the sound on");
    btn.title = on ? "Mute the night" : "Wake the night (sound)";
    btn.querySelector("span").textContent = on ? "Sound on" : (wantOn ? "Wake the night" : "Sound off");
    btn.classList.toggle("wait", wantOn && !running && !woke);
    if (hint) hint.classList.toggle("on", wantOn && !running && !woke);
  }
  function wake() {                           // first real gesture: browsers will now allow sound
    if (woke) return; woke = true;
    ["pointerdown", "keydown", "touchend"].forEach(function (e) { doc.removeEventListener(e, onGesture, true); });
    if (wantOn) start(); else ui();
  }
  function onGesture(e) { if (btn && btn.contains(e.target)) return; wake(); }
  function mount() {
    if (!doc.body || doc.querySelector(".sp-sound")) return;
    btn = el("button", "sp-sound"); btn.type = "button"; btn.innerHTML = ICON_ON + ICON_OFF + "<span></span>";
    btn.addEventListener("click", function () {
      woke = true;
      if (running) { wantOn = false; store(KEY, "off"); stop(); }
      else { wantOn = true; store(KEY, "on"); start(); }
      ui();
    });
    if (AC && wantOn) { hint = el("div", "sp-hint"); hint.textContent = "Click anywhere. The house is listening."; hint.setAttribute("aria-hidden", "true"); }
    if (!AC) { btn.disabled = true; btn.title = "This browser cannot play the night"; }
    ["pointerdown", "keydown", "touchend"].forEach(function (e) { doc.addEventListener(e, onGesture, true); });
    ui();
  }
  doc.addEventListener("visibilitychange", function () {
    if (!ctx || !wantOn || !woke) return;
    if (doc.hidden) { if (ctx.state === "running") ctx.suspend(); } else if (running && ctx.state === "suspended") ctx.resume();
  });
  win.addEventListener("arachne-thunder", thunder);
  win.arachneSound = { start: function () { wantOn = true; store(KEY, "on"); woke = true; start(); }, stop: function () { wantOn = false; store(KEY, "off"); stop(); }, isOn: function () { return running; } };

  /* ------------------------------------------------------------- atmosphere */
  function atmosphere() {
    if (HOLLOW) return;                                      // the landing brings its own grain, vignette, lightning and eyes
    var cv = el("canvas", "sp-grain"); cv.setAttribute("aria-hidden", "true"); cv.width = cv.height = 160;
    var g = cv.getContext("2d"), img = g.createImageData(160, 160);
    function frame() {
      var d = img.data; for (var i = 0; i < d.length; i += 4) { var v = Math.random() * 255; d[i] = d[i + 1] = d[i + 2] = v; d[i + 3] = 255; }
      g.putImageData(img, 0, 0);
    }
    frame();
    el("div", "sp-vig").setAttribute("aria-hidden", "true");
    if (REDUCED) return;
    var last = 0; (function loop(t) { if (t - last > 110 && !doc.hidden) { frame(); last = t; } requestAnimationFrame(loop); })(0);
    var flash = el("div", "sp-flash"); flash.setAttribute("aria-hidden", "true");
    (function bolt() {
      setTimeout(function () {
        if (!doc.hidden) { flash.classList.remove("on"); void flash.offsetWidth; flash.classList.add("on"); win.dispatchEvent(new Event("arachne-thunder")); }
        bolt();
      }, rnd(22000, 55000));
    })();
    var eyes = el("div", "sp-eyes"); eyes.setAttribute("aria-hidden", "true");
    (function watch() {
      setTimeout(function () {
        var w = win.innerWidth, h = win.innerHeight, left = Math.random() < 0.5;
        eyes.style.left = (left ? rnd(1, 5) : w - rnd(8, 12) - 34) + "px"; eyes.style.top = rnd(h * 0.2, h * 0.8) + "px";
        eyes.classList.add("on");
        setTimeout(function () { eyes.classList.remove("on"); watch(); }, rnd(3500, 6500));
      }, rnd(9000, 20000));
    })();
  }

  function init() { mount(); atmosphere(); }
  if (doc.readyState === "loading") doc.addEventListener("DOMContentLoaded", init); else init();
})();
