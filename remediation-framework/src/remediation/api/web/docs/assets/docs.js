/* Arachne docs behaviour: mobile menu, copy buttons, tabs, "On this page" highlight, mermaid diagrams.
   Same-origin only (CSP: script-src 'self'). Everything degrades: without JS all tab panels show and diagrams show
   their source. Storage is a per-viewer convenience only, wrapped in try/catch. */
(function () {
  'use strict';
  var root = document.documentElement;
  function store(k, v) {
    try { if (v === undefined) return localStorage.getItem(k); localStorage.setItem(k, v); } catch (e) { return null; }
    return null;
  }

  // ---- theme: applied before first paint and toggled by the shared inline <head> script (window.arachneTheme,
  // localStorage 'arachne-theme', same as the landing page and /app); diagrams re-render on its change event.
  var mq = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;
  function isDark() {
    if (window.arachneTheme) return window.arachneTheme.isDark();
    var t = root.getAttribute('data-theme');
    return t ? t === 'dark' : !!(mq && mq.matches);
  }

  function ready(fn) {
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', fn); else fn();
  }

  // mermaid's bundle starts itself on window load unless told not to: stop that before anything else runs
  if (window.mermaid) { try { window.mermaid.initialize({ startOnLoad: false }); } catch (e) { /* rendered as source below */ } }

  function main() {
    // the toggle button, the OS preference and other tabs all arrive here as one event
    window.addEventListener('arachne-themechange', function () { closeDiagram(); renderDiagrams(); });

    // ---- mobile navigation
    var btn = document.getElementById('menu-btn'), scrim = document.getElementById('scrim');
    function setNav(open) {
      document.body.classList.toggle('nav-open', open);
      if (btn) { btn.setAttribute('aria-expanded', String(open)); btn.setAttribute('aria-label', open ? 'Close navigation' : 'Open navigation'); }
    }
    if (btn) btn.addEventListener('click', function () { setNav(!document.body.classList.contains('nav-open')); });
    if (scrim) scrim.addEventListener('click', function () { setNav(false); });
    document.addEventListener('keydown', function (e) { if (e.key === 'Escape') setNav(false); });

    // ---- copy buttons on code blocks (not diagrams)
    Array.prototype.forEach.call(document.querySelectorAll('.content pre > code'), function (code) {
      var pre = code.parentNode, wrap = document.createElement('div');
      wrap.className = 'codeblock';
      pre.parentNode.insertBefore(wrap, pre); wrap.appendChild(pre);
      var b = document.createElement('button');
      b.type = 'button'; b.className = 'copy-btn'; b.textContent = 'Copy'; b.setAttribute('aria-label', 'Copy code');
      b.addEventListener('click', function () {
        var text = code.textContent;
        function done(ok) {
          b.textContent = ok ? 'Copied' : 'Press Ctrl+C'; b.classList.toggle('done', ok);
          setTimeout(function () { b.textContent = 'Copy'; b.classList.remove('done'); }, 1600);
        }
        if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(text).then(function () { done(true); }, function () { done(fallback(text)); });
        else done(fallback(text));
      });
      wrap.appendChild(b);
    });
    function fallback(text) {
      var ta = document.createElement('textarea');
      ta.value = text; ta.setAttribute('readonly', ''); ta.style.position = 'fixed'; ta.style.opacity = '0';
      document.body.appendChild(ta); ta.select();
      var ok = false; try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
      document.body.removeChild(ta); return ok;
    }

    // ---- tabs: <div class="tabs" data-group="client"><div class="tab-panel" data-label="Claude Code">...</div>...</div>
    var tabsets = document.querySelectorAll('.tabs');
    function selectTab(set, label) {
      var panels = set.querySelectorAll(':scope > .tab-panel'), buttons = set.querySelectorAll(':scope > .tab-list > button');
      var found = false;
      Array.prototype.forEach.call(panels, function (p) { if (p.getAttribute('data-label') === label) found = true; });
      if (!found) return false;
      Array.prototype.forEach.call(panels, function (p) { p.hidden = p.getAttribute('data-label') !== label; });
      Array.prototype.forEach.call(buttons, function (b) {
        var on = b.textContent === label; b.setAttribute('aria-selected', String(on)); b.tabIndex = on ? 0 : -1;
      });
      return true;
    }
    Array.prototype.forEach.call(tabsets, function (set, si) {
      var panels = set.querySelectorAll(':scope > .tab-panel'); if (!panels.length) return;
      var list = document.createElement('div'); list.className = 'tab-list'; list.setAttribute('role', 'tablist');
      Array.prototype.forEach.call(panels, function (p, i) {
        var id = 'tab-' + si + '-' + i, label = p.getAttribute('data-label');
        var b = document.createElement('button'); b.type = 'button'; b.textContent = label; b.id = id;
        b.setAttribute('role', 'tab'); b.setAttribute('aria-controls', id + '-panel');
        p.id = id + '-panel'; p.setAttribute('role', 'tabpanel'); p.setAttribute('aria-labelledby', id);
        b.addEventListener('click', function () {
          var g = set.getAttribute('data-group');
          if (g) { store('arachne-docs-tab-' + g, label); Array.prototype.forEach.call(document.querySelectorAll('.tabs[data-group="' + g + '"]'), function (s) { selectTab(s, label); }); }
          else selectTab(set, label);
        });
        b.addEventListener('keydown', function (e) {
          if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft') return;
          var bs = list.querySelectorAll('button'), n = bs.length, k = Array.prototype.indexOf.call(bs, b);
          var t = bs[(k + (e.key === 'ArrowRight' ? 1 : n - 1)) % n]; t.click(); t.focus();
        });
        list.appendChild(b);
      });
      set.insertBefore(list, set.firstChild); set.classList.add('js');
      var g = set.getAttribute('data-group'), pref = g ? store('arachne-docs-tab-' + g) : null;
      if (!pref || !selectTab(set, pref)) selectTab(set, panels[0].getAttribute('data-label'));
    });

    // ---- "On this page": highlight the heading in view
    var tocLinks = document.querySelectorAll('.toc a');
    if (tocLinks.length && 'IntersectionObserver' in window) {
      var map = {};
      Array.prototype.forEach.call(tocLinks, function (a) { map[a.getAttribute('href').slice(1)] = a; });
      var io = new IntersectionObserver(function (entries) {
        entries.forEach(function (en) {
          if (!en.isIntersecting) return;
          Array.prototype.forEach.call(tocLinks, function (a) { a.classList.remove('on'); });
          var a = map[en.target.id]; if (a) a.classList.add('on');
        });
      }, { rootMargin: '-60px 0px -70% 0px' });
      Object.keys(map).forEach(function (id) { var h = document.getElementById(id); if (h) io.observe(h); });
    }

    // close the mobile menu after picking a link on the same page
    Array.prototype.forEach.call(document.querySelectorAll('.sidebar a'), function (a) { a.addEventListener('click', function () { setNav(false); }); });

    renderDiagrams();
  }

  // ---- mermaid: render each <pre class="mermaid"> from its kept source; on failure show the source + a note
  var palette = {
    light: { bg: '#ffffff', node: '#e9f7f5', node2: '#fff1ed', node3: '#f4fbfb', ink: '#0e3a3d', mid: '#5d8284', line: '#5d8284', border: '#0f9d8a', note: '#fff6e8', noteBorder: '#ff5a3c' },
    dark: { bg: '#0f2224', node: '#12343a', node2: '#3a1f1a', node3: '#0b1d1f', ink: '#e6f4f3', mid: '#8fb3b3', line: '#8fb3b3', border: '#1fbfa8', note: '#2b2418', noteBorder: '#ff5a3c' }
  };
  var renderSeq = 0;
  function mermaidConfig() {
    var c = isDark() ? palette.dark : palette.light;
    return {
      startOnLoad: false, securityLevel: 'strict', theme: 'base', fontFamily: 'ui-sans-serif, system-ui, "Segoe UI", Roboto, sans-serif',
      flowchart: { htmlLabels: false, curve: 'basis', useMaxWidth: false, padding: 14, nodeSpacing: 40, rankSpacing: 50 },
      // roomy sequence diagrams: wide actors, long gaps, wrapped labels; wide ones scroll inside their box
      sequence: { useMaxWidth: false, mirrorActors: false, wrap: true, wrapPadding: 12, width: 190, height: 56, actorMargin: 60,
        diagramMarginX: 30, diagramMarginY: 24, boxMargin: 14, boxTextMargin: 8, messageMargin: 44, noteMargin: 18,
        messageFontSize: 16, noteFontSize: 15, actorFontSize: 16, messageAlign: 'center', showSequenceNumbers: false },
      themeVariables: {
        darkMode: isDark(), background: c.bg, fontSize: '16px',
        primaryColor: c.node, primaryTextColor: c.ink, primaryBorderColor: c.border,
        secondaryColor: c.node2, secondaryTextColor: c.ink, secondaryBorderColor: c.noteBorder,
        tertiaryColor: c.node3, tertiaryTextColor: c.ink, tertiaryBorderColor: c.mid,
        lineColor: c.line, textColor: c.ink, mainBkg: c.node, nodeBorder: c.border, clusterBkg: c.node3, clusterBorder: c.mid,
        titleColor: c.ink, edgeLabelBackground: c.bg,
        actorBkg: c.node, actorBorder: c.border, actorTextColor: c.ink, actorLineColor: c.mid, signalColor: c.ink, signalTextColor: c.ink,
        labelBoxBkgColor: c.node, labelBoxBorderColor: c.border, labelTextColor: c.ink, loopTextColor: c.ink,
        noteBkgColor: c.note, noteBorderColor: c.noteBorder, noteTextColor: c.ink, activationBkgColor: c.node2, activationBorderColor: c.noteBorder,
        sequenceNumberColor: c.bg,
        stateBkg: c.node, stateLabelColor: c.ink, compositeBackground: c.node3, altBackground: c.node3, transitionColor: c.line, transitionLabelColor: c.ink
      }
    };
  }
  var diagrams = null;
  function collect() {
    if (diagrams) return diagrams;
    diagrams = [];
    Array.prototype.forEach.call(document.querySelectorAll('pre.mermaid'), function (pre) {
      var box = pre.parentNode;
      if (!box.classList || !box.classList.contains('diagram')) {
        box = document.createElement('div'); box.className = 'diagram';
        pre.parentNode.insertBefore(box, pre); box.appendChild(pre);
      }
      var tb = document.createElement('div'); tb.className = 'diagram-tools';
      var zb = document.createElement('button'); zb.type = 'button'; zb.className = 'diagram-zoom'; zb.textContent = 'Enlarge';
      zb.setAttribute('aria-label', 'Enlarge diagram'); zb.setAttribute('aria-haspopup', 'dialog'); zb.hidden = true;
      tb.appendChild(zb); box.insertBefore(tb, pre);
      pre.tabIndex = 0; pre.setAttribute('role', 'region'); pre.setAttribute('aria-label', 'Diagram (scrolls sideways)');
      var d = { pre: pre, box: box, src: pre.textContent, zoom: zb };
      zb.addEventListener('click', function () { openDiagram(d, zb); });
      pre.addEventListener('click', function (ev) { if (d.box.getAttribute('data-rendered') === 'true' && ev.target.closest && ev.target.closest('svg') && !String(window.getSelection()).length) openDiagram(d, zb); });
      diagrams.push(d);
    });
    return diagrams;
  }
  function renderDiagrams() {
    var list = collect();
    if (!list.length) return;
    var m = window.mermaid;
    if (!m) { list.forEach(function (d) { fail(d, 'Diagram renderer did not load; showing the diagram source.'); }); return; }
    var seq = ++renderSeq;
    try { m.initialize(mermaidConfig()); } catch (e) { list.forEach(function (d) { fail(d, 'Diagram renderer failed to start.'); }); return; }
    // one at a time: mermaid keeps global state while rendering
    var chain = Promise.resolve();
    list.forEach(function (d, i) {
      chain = chain.then(function () {
        if (seq !== renderSeq) return;
        return m.render('arachne-diagram-' + seq + '-' + i, d.src).then(function (out) {
          if (seq !== renderSeq) return;
          d.pre.innerHTML = out.svg;   // mermaid output under securityLevel 'strict' (sanitised by mermaid's DOMPurify)
          pad(d.pre.querySelector('svg'));
          d.pre.setAttribute('data-processed', 'true');
          d.box.classList.remove('failed');
          var err = d.box.querySelector('.diagram-error'); if (err) err.remove();
          d.box.setAttribute('data-rendered', 'true'); d.zoom.hidden = false;
        }, function (e) { if (seq === renderSeq) fail(d, 'This diagram could not be rendered; showing its source.', e); });
      });
    });
  }

  // ---- click-to-enlarge: fullscreen dialog with scroll, zoom buttons, Esc / backdrop / Close to leave
  var ov = null, ovFrom = null, ovZoom = 1, ovSvg = null, ovW = 0, ovH = 0;
  function ovApply() { if (ovSvg) { ovSvg.setAttribute('width', Math.round(ovW * ovZoom)); ovSvg.setAttribute('height', Math.round(ovH * ovZoom)); ovSvg.style.maxWidth = 'none'; } }
  function openDiagram(d, from) {
    var src = d.pre.querySelector('svg'); if (!src || ov) return;
    ovFrom = from;
    ov = document.createElement('div'); ov.className = 'diagram-overlay'; ov.setAttribute('role', 'dialog'); ov.setAttribute('aria-modal', 'true'); ov.setAttribute('aria-label', 'Enlarged diagram');
    var bar = document.createElement('div'); bar.className = 'diagram-overlay-bar';
    function mk(txt, label, fn) { var b = document.createElement('button'); b.type = 'button'; b.textContent = txt; b.setAttribute('aria-label', label); b.addEventListener('click', fn); bar.appendChild(b); return b; }
    mk('\u2212', 'Zoom out', function () { ovZoom = Math.max(.4, ovZoom / 1.25); ovApply(); });
    mk('+', 'Zoom in', function () { ovZoom = Math.min(4, ovZoom * 1.25); ovApply(); });
    mk('Fit', 'Fit to window', function () { ovFit(); });
    var hint = document.createElement('span'); hint.className = 'diagram-hint'; hint.textContent = 'Scroll or drag to pan. Esc closes.'; bar.appendChild(hint);
    var close = mk('Close', 'Close enlarged diagram', closeDiagram); close.className = 'diagram-close';
    var sc = document.createElement('div'); sc.className = 'diagram-overlay-scroll'; sc.tabIndex = 0; sc.setAttribute('aria-label', 'Diagram, scroll to pan');
    ovSvg = src.cloneNode(true); sc.appendChild(ovSvg);
    var vb = (ovSvg.getAttribute('viewBox') || '').split(/[ ,]+/).map(Number);
    ovW = vb[2] || parseFloat(ovSvg.getAttribute('width')) || 800; ovH = vb[3] || parseFloat(ovSvg.getAttribute('height')) || 600;
    ov.appendChild(bar); ov.appendChild(sc); document.body.appendChild(ov); document.body.classList.add('diagram-open');
    ovFit(); sc.focus();
    var drag = null;
    sc.addEventListener('pointerdown', function (e) { if (e.button === 0) drag = { x: e.clientX, y: e.clientY, l: sc.scrollLeft, t: sc.scrollTop }; });
    sc.addEventListener('pointermove', function (e) { if (drag) { sc.scrollLeft = drag.l - (e.clientX - drag.x); sc.scrollTop = drag.t - (e.clientY - drag.y); } });
    window.addEventListener('pointerup', function up() { drag = null; });
    ov.addEventListener('mousedown', function (e) { if (e.target === ov) closeDiagram(); });
    ov.addEventListener('keydown', ovKey);
  }
  function ovFit() {
    var sc = ov && ov.querySelector('.diagram-overlay-scroll'); if (!sc) return;
    ovZoom = Math.max(.4, Math.min(1.6, (sc.clientWidth - 48) / ovW));
    ovApply();
  }
  function ovKey(e) {
    if (e.key === 'Escape') { e.preventDefault(); closeDiagram(); return; }
    if (e.key !== 'Tab') return;
    var f = ov.querySelectorAll('button, [tabindex="0"]'); if (!f.length) return;
    var first = f[0], last = f[f.length - 1];
    if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
  }
  function closeDiagram() {
    if (!ov) return;
    ov.remove(); ov = null; ovSvg = null; document.body.classList.remove('diagram-open');
    if (ovFrom && ovFrom.focus) ovFrom.focus();
  }
  // mermaid's computed viewBox can clip a subgraph by a few pixels: refit it to the drawn content plus a margin
  function pad(svg) {
    if (!svg || !svg.getBBox) return;
    trimLifelines(svg);
    var bb, m = 10;
    try { bb = svg.getBBox(); } catch (e) { return; }
    if (!bb || !bb.width || !bb.height) return;
    svg.setAttribute('viewBox', [bb.x - m, bb.y - m, bb.width + 2 * m, bb.height + 2 * m].join(' '));
    var w = Math.ceil(bb.width + 2 * m), h = Math.ceil(bb.height + 2 * m);
    if (/^\d+(\.\d+)?(px)?$/.test(svg.getAttribute('width') || '')) { svg.setAttribute('width', w); svg.setAttribute('height', h); svg.style.maxWidth = 'none'; }
    else svg.style.maxWidth = w + 'px';
  }
  // sequence diagrams: mermaid can leave the lifelines far longer than the last message; cut them to the content
  function trimLifelines(svg) {
    var lines = svg.querySelectorAll('line.actor-line, .actor-line');
    if (!lines.length) return;
    var bottom = 0;
    Array.prototype.forEach.call(svg.querySelectorAll('rect, path, text, polygon, line'), function (el) {
      if (el.classList && el.classList.contains('actor-line')) return;
      var bb; try { bb = el.getBBox(); } catch (e) { return; }
      var t = el.closest && el.closest('g[transform]');
      if (t || !bb) return;   // transformed groups hold the actor boxes at the top; skip the rest
      if (bb.y + bb.height > bottom) bottom = bb.y + bb.height;
    });
    if (!bottom) return;
    Array.prototype.forEach.call(lines, function (l) { l.setAttribute('y2', String(bottom + 12)); });
  }
  function fail(d, msg, e) {
    d.pre.textContent = d.src; d.pre.removeAttribute('data-processed');
    d.box.classList.add('failed'); d.box.setAttribute('data-rendered', 'false'); if (d.zoom) d.zoom.hidden = true;
    if (!d.box.querySelector('.diagram-error')) {
      var p = document.createElement('p'); p.className = 'diagram-error'; p.textContent = msg; d.box.insertBefore(p, d.pre);
    }
    if (e && window.console) console.warn('mermaid:', e && e.message ? e.message : e);
    // mermaid may leave a stray error svg in <body>
    var stray = document.querySelectorAll('body > [id^="darrachne-diagram-"], body > svg[id^="arachne-diagram-"]');
    Array.prototype.forEach.call(stray, function (n) { n.remove(); });
  }

  ready(main);
})();

// fetch a docs page as soon as the pointer or focus reaches its link, so the click feels instant
(function () {
  var seen = {};
  function warm(e) {
    var a = e.target && e.target.closest ? e.target.closest('a[href^="/docs/"]') : null;
    if (!a) return;
    var url = a.href.split('#')[0];
    if (seen[url] || url === location.href.split('#')[0]) return;
    seen[url] = 1;
    var l = document.createElement('link'); l.rel = 'prefetch'; l.href = url; document.head.appendChild(l);
  }
  ['pointerover', 'focusin', 'touchstart'].forEach(function (t) { document.addEventListener(t, warm, { passive: true }); });
})();
