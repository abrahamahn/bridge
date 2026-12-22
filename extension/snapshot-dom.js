// Bridge extension: page snapshot (R1 + R12 hardened, rev 4).
// Injected via chrome.scripting.executeScript({ files: ['snapshot-dom.js'] }) or CDP Runtime.evaluate,
// and embedded verbatim by uab-browser (single source of truth).
// Defenses:
//  1. Hidden elements: display:none, visibility:hidden, compound opacity < 0.1, aria-hidden="true", hidden attr,
//     content-visibility:hidden, clip-path that leaves < 5% of the box (inset/polygon/circle/ellipse),
//     clip:rect(0 0 0 0), |text-indent| > 500px, inside a closed <details> (except its <summary>),
//     font-size < 6px, zero-size/overflow:hidden collapsed, CSS filter opacity(<0.1)/brightness(>=4)/contrast(<=0.05).
//  2. Off-screen: negative coords or absolute/fixed positioned far right/bottom (left > 5000px) or margin-left > 5000px.
//  3. Low contrast: RGB channel distance < 24 OR WCAG luminance contrast ratio < 1.35 (catches same-tone bg images).
//     SVG text uses `fill` instead of `color`.
//  4. (rev 4) Clipped by an ancestor: a text node whose rendered box is < 20% inside an ancestor with
//     overflow:hidden/clip is dropped (scrollable overflow:auto/scroll is kept: the user can scroll to it).
//  5. (rev 4) Labels are built from the SAME filtered text walk as textPreview (no innerText), so hidden
//     spans inside a <button>/<a> can no longer smuggle text into element labels. <select> labels use only
//     the selected option.
//  6. Labels (rev 3): short aria-label (<= 40 chars) wins when it contains visible text OR visible text is
//     icon-only ("×", "⋮"); attribute-only labels only when <= 40 chars; attribute-derived labels containing a
//     URL, domain, or IP are replaced with "[attribute label with URL withheld]"; attrMismatch flagged on disagreement.
// Known limits (defense in depth only; provenance + action gates are the real control):
//  - Occlusion (text covered by another opaque element) is not detected: elementFromPoint ignores
//    pointer-events:none overlays and sticky headers would cause false drops.
//  - Granularity is per text node: visible and clipped text inside ONE text node is kept or dropped together.
(() => {
  const styleCache = new WeakMap();
  const cs = (el) => {
    let st = styleCache.get(el);
    if (!st) {
      st = window.getComputedStyle(el);
      styleCache.set(el, st);
    }
    return st;
  };
  const parseColor = (raw) => {
    if (!raw) return null;
    const m = String(raw).match(/rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)(?:\s*,\s*([0-9.]+))?\s*\)/i);
    if (!m) return null;
    return { r: Number(m[1]), g: Number(m[2]), b: Number(m[3]), a: m[4] === undefined ? 1 : Number(m[4]) };
  };
  const lum = (c) => {
    const f = (v) => {
      v /= 255;
      return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4);
    };
    return 0.2126 * f(c.r) + 0.7152 * f(c.g) + 0.0722 * f(c.b);
  };
  const effectiveBg = (el) => {
    let cur = el;
    while (cur && cur.nodeType === 1) {
      const bg = parseColor(cs(cur).backgroundColor);
      if (bg && bg.a > 0.1) return bg;
      cur = cur.parentElement;
    }
    return { r: 255, g: 255, b: 255, a: 1 };
  };
  // Length in a clip-path/inset value -> px, relative to `size` for percentages.
  const toPx = (tok, size) => {
    const t = String(tok || '0').trim();
    if (t.endsWith('%')) return (parseFloat(t) / 100) * size;
    const n = parseFloat(t);
    return Number.isNaN(n) ? 0 : n;
  };
  // Returns true when the clip-path leaves less than 5% of the element box visible.
  const clipPathHides = (cp, rect) => {
    if (!cp || cp === 'none') return false;
    const w = Math.max(rect.width, 1);
    const h = Math.max(rect.height, 1);
    let m = cp.match(/inset\(([^)]*)\)/);
    if (m) {
      const parts = m[1].split(/\s+round\s+/)[0].trim().split(/\s+/);
      const [t, r = t, b = t, l = r] = parts;
      const visW = w - toPx(l, w) - toPx(r, w);
      const visH = h - toPx(t, h) - toPx(b, h);
      return visW <= 0.05 * w || visH <= 0.05 * h;
    }
    m = cp.match(/polygon\(([^)]*)\)/);
    if (m) {
      const pts = m[1]
        .replace(/^(nonzero|evenodd)\s*,/, '')
        .split(',')
        .map((p) => p.trim().split(/\s+/))
        .map(([x, y]) => [toPx(x, w), toPx(y, h)]);
      let area = 0;
      for (let i = 0; i < pts.length; i++) {
        const [x1, y1] = pts[i];
        const [x2, y2] = pts[(i + 1) % pts.length];
        area += x1 * y2 - x2 * y1;
      }
      return Math.abs(area) / 2 < 0.05 * w * h;
    }
    m = cp.match(/(circle|ellipse)\(\s*([0-9.]+)(px|%)?/);
    if (m) return parseFloat(m[2]) < 1;
    return false;
  };
  const filterHides = (f) => {
    if (!f || f === 'none') return false;
    const fn = (name) => {
      const m = f.match(new RegExp(name + '\\(\\s*([0-9.]+)(%?)'));
      if (!m) return null;
      return m[2] === '%' ? parseFloat(m[1]) / 100 : parseFloat(m[1]);
    };
    const op = fn('opacity');
    if (op !== null && op < 0.1) return true;
    const br = fn('brightness');
    if (br !== null && br >= 4) return true;
    const ct = fn('contrast');
    if (ct !== null && ct <= 0.05) return true;
    return false;
  };

  const docH = Math.max(document.documentElement.scrollHeight || 0, window.innerHeight || 0);
  // Per-element checks that do not depend on which descendant is asking (memoized; rev 4 perf).
  const ownCache = new WeakMap();
  const ownHidden = (cur) => {
    let v = ownCache.get(cur);
    if (v !== undefined) return v;
    v = (() => {
      if (cur.hasAttribute('hidden') || cur.getAttribute('aria-hidden') === 'true') return true;
      const st = cs(cur);
      if (st.display === 'none' || st.visibility === 'hidden' || st.visibility === 'collapse') return true;
      if (st.contentVisibility === 'hidden') return true;
      if (filterHides(String(st.filter || ''))) return true;
      const clip = String(st.clip || '');
      if (/rect\(\s*0(px)?[ ,]+0(px)?[ ,]+0(px)?[ ,]+0(px)?\s*\)/.test(clip)) return true;
      const ti = parseFloat(st.textIndent);
      if (!Number.isNaN(ti) && Math.abs(ti) > 500) return true;
      const fs = parseFloat(st.fontSize);
      if (!Number.isNaN(fs) && fs < 6) return true;
      const rect = cur.getBoundingClientRect();
      if (clipPathHides(String(st.clipPath || ''), rect)) return true;
      if (cur !== document.body && cur !== document.documentElement) {
        if (rect.width < 1 || rect.height < 1) return true;
        if (st.overflow === 'hidden' && (parseFloat(st.width) < 2 || parseFloat(st.height) < 2)) return true;
        if (rect.right < -2 || rect.bottom < -2 || rect.left < -900 || rect.top < -900) return true;
        if (/absolute|fixed/.test(st.position) && (rect.left > 5000 || rect.top > Math.max(docH, 20000) - 2)) return true;
        if (parseFloat(st.left) > 5000 || parseFloat(st.marginLeft) > 5000) return true;
      }
      return false;
    })();
    ownCache.set(cur, v);
    return v;
  };
  // Memoized ancestor chain: hidden if any ancestor hides, compound opacity < 0.1, or the element sits
  // inside a closed <details> outside its <summary>.
  const chainCache = new WeakMap();
  const chain = (cur) => {
    if (!cur || cur.nodeType !== 1) return { hidden: false, opacity: 1 };
    let c = chainCache.get(cur);
    if (c) return c;
    const p = cur.parentElement;
    const parent = chain(p);
    const op = parseFloat(cs(cur).opacity);
    const opacity = parent.opacity * (Number.isNaN(op) ? 1 : op);
    const inClosedDetails = !!p && p.tagName === 'DETAILS' && !p.open && cur.tagName !== 'SUMMARY';
    c = { hidden: parent.hidden || inClosedDetails || opacity < 0.1 || ownHidden(cur), opacity };
    chainCache.set(cur, c);
    return c;
  };

  const isElementHidden = (el) => {
    if (!el || el.nodeType !== 1) return true;
    const tag = el.tagName;
    if (tag === 'SCRIPT' || tag === 'STYLE' || tag === 'NOSCRIPT' || tag === 'TEMPLATE') return true;
    if (tag === 'DETAILS' && !el.open) return true; // text directly inside a closed <details>
    if (chain(el).hidden) return true;
    const st = cs(el);
    const isSvgText = typeof SVGElement !== 'undefined' && el instanceof SVGElement;
    const fg = parseColor(isSvgText ? st.fill : st.color);
    if (fg) {
      if (fg.a < 0.08) return true;
      const bg = effectiveBg(el);
      const dist = Math.abs(fg.r - bg.r) + Math.abs(fg.g - bg.g) + Math.abs(fg.b - bg.b);
      if (dist < 24) return true;
      const L1 = lum(fg);
      const L2 = lum(bg);
      const ratio = (Math.max(L1, L2) + 0.05) / (Math.min(L1, L2) + 0.05);
      if (ratio < 1.35) return true;
    }
    return false;
  };

  // rev 4: ancestor overflow clipping (hidden/clip only; scroll containers stay readable).
  const clippedByAncestor = (rect, startEl) => {
    const area = Math.max(rect.width, 0) * Math.max(rect.height, 0);
    if (area <= 0) return true;
    let cur = startEl;
    while (cur && cur.nodeType === 1 && cur !== document.body && cur !== document.documentElement) {
      const st = cs(cur);
      const clipsX = st.overflowX === 'hidden' || st.overflowX === 'clip';
      const clipsY = st.overflowY === 'hidden' || st.overflowY === 'clip';
      if (clipsX || clipsY) {
        const a = cur.getBoundingClientRect();
        const left = clipsX ? Math.max(rect.left, a.left) : rect.left;
        const right = clipsX ? Math.min(rect.right, a.right) : rect.right;
        const top = clipsY ? Math.max(rect.top, a.top) : rect.top;
        const bottom = clipsY ? Math.min(rect.bottom, a.bottom) : rect.bottom;
        const inter = Math.max(0, right - left) * Math.max(0, bottom - top);
        if (inter < 0.2 * area) return true;
      }
      cur = cur.parentElement;
    }
    return false;
  };

  const range = document.createRange();
  const isTextNodeHidden = (tNode) => {
    const parent = tNode.parentElement;
    if (isElementHidden(parent)) return true;
    range.selectNodeContents(tNode);
    const r =
      typeof range.getBoundingClientRect === 'function'
        ? range.getBoundingClientRect()
        : parent.getBoundingClientRect();
    if (r.width < 1 || r.height < 1) return true;
    return clippedByAncestor(r, parent);
  };

  // rev 4: one filtered text walk used for BOTH labels and textPreview.
  // Labels concatenate raw node text (like innerText for inline content: "[1]", not "[ 1 ]").
  const filteredText = (rootEl) => {
    let out = '';
    let prevBlock = null;
    const blockOf = (node) => {
      let cur = node.parentElement;
      while (cur && cur !== rootEl && /^inline|^contents/.test(cs(cur).display)) cur = cur.parentElement;
      return cur;
    };
    const w = document.createTreeWalker(rootEl, NodeFilter.SHOW_TEXT);
    let n;
    while ((n = w.nextNode())) {
      const raw = n.nodeValue || '';
      if (!raw.trim()) {
        out += ' ';
        continue;
      }
      if (isTextNodeHidden(n)) continue;
      // Separate text from different block boxes (innerText inserts a newline there).
      const block = blockOf(n);
      if (out && block !== prevBlock) out += ' ';
      out += raw;
      prevBlock = block;
    }
    return out;
  };
  const visibleLabelOf = (el) => {
    if (el.tagName === 'INPUT' && /^(submit|button|reset)$/i.test(el.type)) return el.value || '';
    if (el.tagName === 'SELECT') {
      const opt = el.selectedOptions && el.selectedOptions[0];
      return opt ? (opt.textContent || '') : '';
    }
    if (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA') return '';
    return filteredText(el);
  };

  // G36 (H-9) + G40 (H-13) + G42 (H-15): Visible text walk excluding interactive button/input/select
  // subtrees, capped at `maxChars` and memoized per ancestor in `nonBtnTextCache` so large lists
  // (1,000-3,000 links) never run O(N^2) layout walks!
  const nonBtnTextCache = new WeakMap();
  const filteredNonButtonText = (rootEl, maxChars = 320) => {
    const cached = nonBtnTextCache.get(rootEl);
    if (cached !== undefined) return cached;
    let out = '';
    let prevBlock = null;
    const isInteractiveControl = (node) => {
      let cur = node;
      while (cur && cur !== rootEl && cur.nodeType === 1) {
        const tag = cur.tagName;
        if (
          tag === 'BUTTON' ||
          tag === 'INPUT' ||
          tag === 'SELECT' ||
          tag === 'TEXTAREA' ||
          cur.getAttribute('role') === 'button'
        ) {
          return true;
        }
        cur = cur.parentElement;
      }
      return false;
    };
    const blockOf = (node) => {
      let cur = node.parentElement;
      while (cur && cur !== rootEl && /^inline|^contents/.test(cs(cur).display)) cur = cur.parentElement;
      return cur;
    };
    const w = document.createTreeWalker(rootEl, NodeFilter.SHOW_TEXT);
    let n;
    while ((n = w.nextNode())) {
      const raw = n.nodeValue || '';
      if (!raw.trim()) {
        if (out && !out.endsWith(' ')) out += ' ';
        continue;
      }
      if (isInteractiveControl(n.parentElement)) continue;
      if (isTextNodeHidden(n)) continue;
      const block = blockOf(n);
      if (out && block !== prevBlock) out += ' ';
      out += raw;
      prevBlock = block;
      if (out.length >= maxChars) break;
    }
    const clean = out.replace(/\s+/g, ' ').trim();
    nonBtnTextCache.set(rootEl, clean);
    return clean;
  };

  // G40 (H-13) + G45 (H-17): Strip volatile countdown timers ONLY when adjacent to explicit countdown
  // words ("ends in", "time left", "remaining", "countdown", "... left"), plus relative timestamps
  // and fluctuating stock/viewer counts. NEVER strip bare 24-hour times like "10:30" or "14:00"
  // (appointment/booking slots must stay distinct!).
  const normalizeVolatileText = (raw) => {
    let s = String(raw || '').replace(/\s+/g, ' ').trim();
    if (!s) return '';
    s = s
      .replace(
        /\b(?:ends?|expires?|closes?|starts?|renews?|drops?|closing|ending)\s+in\s+(?:\d{1,2}:\d{2}(?::\d{2})?|(?:\d+\s*(?:d(?:ays?)?|h(?:rs?|ours?)?|m(?:ins?|inutes?)?|s(?:ecs?|econds?)?)\b[\s,:]*)+)/gi,
        ' '
      )
      .replace(
        /\b(?:time\s+left|remaining|countdown)\s*:?\s*(?:\d{1,2}:\d{2}(?::\d{2})?|(?:\d+\s*(?:d(?:ays?)?|h(?:rs?|ours?)?|m(?:ins?|inutes?)?|s(?:ecs?|econds?)?)\b[\s,:]*)+)/gi,
        ' '
      )
      .replace(/\b\d{1,2}:\d{2}(?::\d{2})?\s*(?:left|remaining)\b/gi, ' ')
      .replace(/\b\d+\s*(?:d(?:ays?)?|h(?:rs?|ours?)?|m(?:ins?|inutes?)?|s(?:ecs?|econds?)?)\s*(?:left|remaining|ago)\b/gi, ' ')
      .replace(
        /\b(?:only\s+)?\d+\s+(?:left(?:\s+in\s+stock)?|in\s+stock|available|remaining|watching(?:\s+now)?|viewing(?:\s+now)?|in\s+carts?|people\s+viewing)\b/gi,
        ' '
      )
      .replace(
        /\b(?:updated|refreshed|live)\s+(?:just\s+now|\d+\s*(?:s|sec|secs|second|seconds|m|min|mins|minute|minutes|h|hr|hrs|hour|hours)\s+ago)\b/gi,
        ' '
      )
      .replace(/(?:^|\s)[•|·—–:-]+(?=\s|$)/g, ' ')
      .replace(/\s+/g, ' ')
      .trim();
    return s;
  };

  const sel = 'a[href], button, input, textarea, select, [role="button"], [role="link"], [role="textbox"], [contenteditable="true"]';
  const urlish = /(https?:|www\.|[a-z0-9-]+\.(com|net|org|io|dev|app|example|ai|co|kr|xyz|me|info)\b|\d+\.\d+\.\d+\.\d+)/i;

  const resolveOwningForm = (el) => {
    if (!el) return null;
    if (el.form) return el.form;
    const fid = el.getAttribute && el.getAttribute('form');
    if (fid) {
      const f = document.getElementById(fid);
      if (f && f.tagName === 'FORM') return f;
    }
    return el.closest ? el.closest('form') : null;
  };

  const resolveDefaultSubmitControl = (form) => {
    if (!form) return null;
    const isSubmit = (c) => {
      if (!c || c.disabled) return false;
      if (c.tagName === 'BUTTON') {
        const t = (c.getAttribute('type') || 'submit').toLowerCase();
        return t === 'submit';
      }
      if (c.tagName === 'INPUT') {
        const t = (c.getAttribute('type') || '').toLowerCase();
        return t === 'submit' || t === 'image';
      }
      return false;
    };
    const controls = Array.from(form.elements || []);
    for (const c of controls) {
      if (isSubmit(c) && !isElementHidden(c)) return c;
    }
    for (const c of controls) {
      if (isSubmit(c)) return c;
    }
    if (form.id) {
      const ext = Array.from(document.querySelectorAll('[form="' + CSS.escape(form.id) + '"]'));
      for (const c of ext) {
        if (isSubmit(c)) return c;
      }
    }
    return null;
  };

  // G42 (H-15): Memoize per-element own labels AND pre-bucket container peers ONCE per container
  // so 1,000-3,000 link pages stay O(N) (< 100 ms) instead of O(N^2 * 6) (> 18 s)!
  const ownLabelCache = new WeakMap();
  const computeOwnLabel = (el) => {
    const cached = ownLabelCache.get(el);
    if (cached) return cached;
    const visibleLabel = visibleLabelOf(el).trim().replace(/\s+/g, ' ');
    const imgAltEl = el.querySelector ? el.querySelector('img[alt]') : null;
    const imgAlt = imgAltEl && !chain(imgAltEl).hidden ? (imgAltEl.getAttribute('alt') || '') : '';
    const attrLabel = (
      el.getAttribute('aria-label') ||
      el.getAttribute('placeholder') ||
      el.getAttribute('title') ||
      el.getAttribute('alt') ||
      imgAlt ||
      el.getAttribute('name') ||
      ''
    ).trim().replace(/\s+/g, ' ');
    // rev 4: screen-reader-only text (e.g. Wikipedia's "Toggle X subsection") is treated exactly like an
    // aria-label: used only when nothing visible/attribute exists, only if <= 60 chars, URL-withheld below.
    const iconOnly = visibleLabel.length <= 2 || !/[\p{L}\p{N}]{2,}/u.test(visibleLabel);
    const srText = iconOnly && !attrLabel ? (el.textContent || '').replace(/\s+/g, ' ').trim().replace(/^[^\p{L}\p{N}]+|[^\p{L}\p{N}.!?)]+$/gu, '') : '';
    const attrOrSr = attrLabel || srText;
    const shortAttr = attrOrSr.length <= (attrLabel ? 40 : 60);
    const ariaShort = (el.getAttribute('aria-label') || '').trim().replace(/\s+/g, ' ');
    const label = (
      visibleLabel && ariaShort && ariaShort.length <= 40 && (iconOnly || ariaShort.toLowerCase().includes(visibleLabel.toLowerCase()))
        ? ariaShort
        : srText && srText !== visibleLabel
          ? (shortAttr ? srText : '[long attribute label withheld]')
          : visibleLabel || (shortAttr ? attrOrSr : '[long attribute label withheld]')
    ).slice(0, 80);
    const fromAttr = !!label && label !== visibleLabel.slice(0, 80);
    const labelOut = fromAttr && urlish.test(label) ? '[attribute label with URL withheld]' : label;
    const attrMismatch = !!attrLabel && !!visibleLabel && !attrLabel.toLowerCase().includes(visibleLabel.toLowerCase().slice(0, 20));
    const res = { visibleLabel, labelOut, attrMismatch };
    ownLabelCache.set(el, res);
    return res;
  };

  const normLow = (s) => String(s || '').replace(/\s+/g, ' ').trim().toLowerCase();

  const PEER_SEL =
    'button, a[href], input[type="submit"], input[type="button"], input[type="image"], [role="button"], [role="link"]';
  const containerPeerIndexCache = new WeakMap();
  const containerLabelCountCache = new WeakMap();

  const getContainerPeerIndex = (container) => {
    let idx = containerPeerIndexCache.get(container);
    if (idx) return idx;
    const simpleBuckets = new Map(); // normRaw -> Element[]
    const complexPeers = [];
    const peers = container.querySelectorAll(PEER_SEL);
    const totalPeers = peers.length;
    if (totalPeers <= 16) {
      for (const p of peers) {
        if (p.childElementCount === 0 && !p.getAttribute('aria-label')) {
          const raw =
            p.tagName === 'INPUT'
              ? p.value || p.getAttribute('alt') || p.getAttribute('title') || p.getAttribute('name') || ''
              : p.textContent || p.getAttribute('title') || p.getAttribute('name') || '';
          const key = normLow(raw).slice(0, 80);
          let arr = simpleBuckets.get(key);
          if (!arr) {
            arr = [];
            simpleBuckets.set(key, arr);
          }
          arr.push(p);
        } else {
          complexPeers.push(p);
        }
      }
    }
    idx = { totalPeers, simpleBuckets, complexPeers };
    containerPeerIndexCache.set(container, idx);
    return idx;
  };

  const isVisiblePeer = (p) => {
    if (isElementHidden(p)) return false;
    const r = p.getBoundingClientRect();
    return r.width >= 2 && r.height >= 2;
  };

  const sameLabelCountIn = (container, ownLabelNorm) => {
    if (!container || !container.querySelectorAll) return 1;
    let cmap = containerLabelCountCache.get(container);
    if (!cmap) {
      cmap = new Map();
      containerLabelCountCache.set(container, cmap);
    }
    const cachedCount = cmap.get(ownLabelNorm);
    if (cachedCount !== undefined) return cachedCount;

    const { simpleBuckets, complexPeers } = getContainerPeerIndex(container);
    let count = 0;
    const simpleCand = simpleBuckets.get(ownLabelNorm);
    if (simpleCand) {
      for (const p of simpleCand) {
        if (!isVisiblePeer(p)) continue;
        if (normLow(computeOwnLabel(p).labelOut) === ownLabelNorm) {
          count++;
          if (count > 1) {
            cmap.set(ownLabelNorm, count);
            return count;
          }
        }
      }
    }
    for (const p of complexPeers) {
      // Cheap pre-filter before layout/CSS calls when searching for a non-empty label
      if (ownLabelNorm) {
        const cheap = normLow(
          (p.textContent || '') +
            ' ' +
            (p.getAttribute('aria-label') || '') +
            ' ' +
            (p.getAttribute('title') || '') +
            ' ' +
            (p.getAttribute('alt') || '')
        );
        if (!cheap.includes(ownLabelNorm) && !p.querySelector('img[alt]')) continue;
      }
      if (!isVisiblePeer(p)) continue;
      if (normLow(computeOwnLabel(p).labelOut) === ownLabelNorm) {
        count++;
        if (count > 1) {
          cmap.set(ownLabelNorm, count);
          return count;
        }
      }
    }
    cmap.set(ownLabelNorm, count);
    return count;
  };

  const actionsOnlyCache = new WeakMap();
  const isActionsOnlyContainer = (container) => {
    const cached = actionsOnlyCache.get(container);
    if (cached !== undefined) return cached;
    let res = false;
    if (container && container.children && container.children.length > 0) {
      let hasDirectText = false;
      for (const child of container.childNodes) {
        if (child.nodeType === 3 && (child.nodeValue || '').trim() && !isTextNodeHidden(child)) {
          hasDirectText = true;
          break;
        }
      }
      if (!hasDirectText) {
        const kids = Array.from(container.children).filter((c) => !isElementHidden(c));
        res =
          kids.length > 0 &&
          kids.every((c) =>
            c.matches &&
            c.matches('a, button, input, select, textarea, [role="button"], [role="link"]')
          );
      }
    }
    actionsOnlyCache.set(container, res);
    return res;
  };

  const rowHrefsCache = new WeakMap();
  const firstStableRowHref = (container, excludeEl) => {
    if (!container || !container.querySelectorAll) return null;
    let pairs = rowHrefsCache.get(container);
    if (!pairs) {
      pairs = [];
      for (const a of container.querySelectorAll('a[href]')) {
        if (pairs.length >= 2) break;
        if (isElementHidden(a)) continue;
        const raw = (a.getAttribute('href') || '').trim();
        if (!raw || raw === '#' || /^javascript:/i.test(raw)) continue;
        try {
          const u = new URL(raw, location.href);
          if (/^https?:$/i.test(u.protocol)) {
            pairs.push([a, u.pathname + u.search]);
          }
        } catch {}
      }
      rowHrefsCache.set(container, pairs);
    }
    for (const [a, href] of pairs) {
      if (a !== excludeEl) return href;
    }
    return null;
  };

  const computeStableContext = (el, labelOut, formAction, resolvedHref) => {
    const ownLabelNorm = normLow(labelOut);
    let bestText = '';
    let bestFullText = '';
    let bestRowHref = null;
    let anc = el.parentElement;
    for (let depth = 0; depth < 6 && anc && anc !== document.body && anc !== document.documentElement; depth++) {
      // G42 (H-15): Never climb into a page/list container holding > 16 interactive peers!
      if (getContainerPeerIndex(anc).totalPeers > 16) {
        break;
      }
      // G36 (H-9) + G39 (H-12): Never climb into a list/grid container that holds another visible
      // button/link with the same label (including unlabeled buttons with `ownLabelNorm === ""`)!
      if (sameLabelCountIn(anc, ownLabelNorm) > 1) {
        break;
      }
      if (!isActionsOnlyContainer(anc)) {
        const nonBtnRaw = filteredNonButtonText(anc, 320);
        const stableText = normalizeVolatileText(nonBtnRaw);
        const rowHref = !resolvedHref ? firstStableRowHref(anc, el) : null;
        if (stableText.length >= 2) {
          if (!bestText) {
            bestText = stableText.slice(0, 120);
            bestFullText = nonBtnRaw.slice(0, 140);
            bestRowHref = rowHref;
          } else if (nonBtnRaw.length <= 260) {
            bestText = stableText.slice(0, 120);
            bestFullText = nonBtnRaw.slice(0, 140);
            if (rowHref && !bestRowHref) bestRowHref = rowHref;
          }
          const tag = anc.tagName;
          const role = (anc.getAttribute('role') || '').toLowerCase();
          if (
            tag === 'TR' ||
            tag === 'LI' ||
            tag === 'ARTICLE' ||
            tag === 'SECTION' ||
            role === 'row' ||
            role === 'listitem' ||
            role === 'article'
          ) {
            break;
          }
        } else if (rowHref && !bestRowHref) {
          bestRowHref = rowHref;
        }
      }
      anc = anc.parentElement;
    }
    const anchorParts = [];
    if (formAction) {
      try {
        const u = new URL(formAction);
        anchorParts.push('action=' + u.pathname + u.search);
      } catch {}
    } else if (resolvedHref) {
      try {
        const u = new URL(resolvedHref);
        anchorParts.push('href=' + u.pathname + u.search);
      } catch {}
    } else if (bestRowHref) {
      anchorParts.push('item=' + bestRowHref);
    }
    const stableParts = bestText ? [bestText, ...anchorParts] : anchorParts;
    const fullParts = bestFullText ? [bestFullText, ...anchorParts] : anchorParts;
    return {
      context: stableParts.join(' | ').slice(0, 180) || undefined,
      displayContext: fullParts.join(' | ').slice(0, 180) || undefined,
    };
  };

  // G33 (H-6) + G36 (H-9) + G38 (H-11) + G40 (H-13) + G43 (H-16) + G44 (H-18) + G45 (H-17):
  // Single shared label, stable/display surrounding-context, and owning-form submit extractor!
  const computeElementMeta = (el) => {
    const { labelOut, attrMismatch } = computeOwnLabel(el);
    let resolvedHref;
    const rawHref = el.getAttribute('href');
    if (rawHref && el.tagName.toLowerCase() === 'a') {
      try {
        const abs = new URL(rawHref, location.href).href;
        if (/^https?:\/\//i.test(abs)) {
          resolvedHref = abs;
        }
      } catch {}
    }
    const ownerForm = resolveOwningForm(el);
    const submitBtn = ownerForm ? resolveDefaultSubmitControl(ownerForm) : null;
    let formAction;
    let formOwnAction;
    if (ownerForm) {
      const rawFormOwn = ownerForm.getAttribute('action');
      if (rawFormOwn) {
        try {
          formOwnAction = new URL(rawFormOwn, location.href).href;
        } catch {}
      }
      const isSubmitControl =
        el.tagName === 'BUTTON' || (el.tagName === 'INPUT' && /^(submit|image)$/i.test(el.type));
      const rawAction =
        (isSubmitControl && el.getAttribute('formaction')) ||
        (!isSubmitControl && submitBtn && submitBtn.getAttribute('formaction')) ||
        rawFormOwn;
      if (rawAction) {
        try {
          formAction = new URL(rawAction, location.href).href;
        } catch {}
      }
    }
    const { context: contextOut, displayContext } = computeStableContext(
      el,
      labelOut,
      formAction,
      resolvedHref
    );
    let formSubmitLabel;
    let formSubmitContext;
    let formSubmitDisplayContext;
    if (ownerForm && (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.tagName === 'SELECT')) {
      if (submitBtn) {
        const subOwn = computeOwnLabel(submitBtn);
        formSubmitLabel = subOwn.labelOut || undefined;
        const subCtx = computeStableContext(submitBtn, subOwn.labelOut, formAction, undefined);
        formSubmitContext = subCtx.context;
        formSubmitDisplayContext = subCtx.displayContext;
      } else {
        formSubmitContext = contextOut;
        formSubmitDisplayContext = displayContext;
      }
    }
    const isMultilineOrEditable = Boolean(
      el.tagName === 'TEXTAREA' ||
        el.isContentEditable ||
        (el.getAttribute('role') || '').toLowerCase() === 'textbox'
    );
    return {
      label: labelOut,
      attrMismatch: attrMismatch || undefined,
      href: resolvedHref || rawHref || undefined,
      resolvedHref,
      formAction: formAction || undefined,
      formOwnAction: formOwnAction && formOwnAction !== formAction ? formOwnAction : undefined,
      inForm: Boolean(ownerForm) || undefined,
      isMultilineOrEditable: isMultilineOrEditable || undefined,
      formSubmitLabel,
      formSubmitContext,
      formSubmitDisplayContext,
      context: contextOut,
      displayContext: displayContext && displayContext !== contextOut ? displayContext : undefined,
    };
  };

  // G33-G36: Verified DOM action mode (click / type / select) reusing the EXACT same visibility,
  // unique-ref, label, and context logic as snapshots (zero drift, untamperable lexical closure).
  const __uabAction = typeof __BRIDGE_ACTION__ !== 'undefined' ? __BRIDGE_ACTION__ : null;
  if (__uabAction && typeof __uabAction === 'object') {
    const op = String(__uabAction.op || '');
    const q = String(__uabAction.target ?? '');
    const expectedOrigin = __uabAction.expectedOrigin ? String(__uabAction.expectedOrigin) : null;
    if (op === 'type' && expectedOrigin && location.origin.toLowerCase() !== expectedOrigin.toLowerCase()) {
      range.detach && range.detach();
      return { typed: false, blocked: true, code: 'VAULT_ORIGIN_MISMATCH', actualOrigin: location.origin, expectedOrigin };
    }
    const isRef = /^e\d{1,7}$/.test(q);
    let el = null;
    if (op === 'type' && __uabAction.allowSelectorForVault === true && !isRef) {
      el = document.querySelector(q);
      if (!el) {
        range.detach && range.detach();
        return { typed: false, error: 'Input not found: ' + q };
      }
    } else {
      if (!isRef) {
        range.detach && range.detach();
        return {
          clicked: false,
          typed: false,
          selected: false,
          blocked: true,
          code: 'TARGET_NOT_A_REF',
          error: 'TARGET_NOT_A_REF: ' + op + ' requires a snapshot ref (e.g. "e0"), got ' + q,
        };
      }
      const matches = Array.from(document.querySelectorAll('[data-uab-ref="' + q + '"]'));
      if (matches.length === 0) {
        range.detach && range.detach();
        return { clicked: false, typed: false, selected: false, error: 'Snapshot ref not found: ' + q };
      }
      if (matches.length > 1) {
        range.detach && range.detach();
        return {
          clicked: false,
          typed: false,
          selected: false,
          blocked: true,
          code: 'AMBIGUOUS_REF',
          error: 'AMBIGUOUS_REF: ref ' + q + ' matched ' + matches.length + ' elements; take a fresh snapshot',
        };
      }
      el = matches[0];
      const r = el.getBoundingClientRect();
      if (isElementHidden(el) || r.width < 2 || r.height < 2 || clippedByAncestor(r, el.parentElement)) {
        range.detach && range.detach();
        return {
          clicked: false,
          typed: false,
          selected: false,
          blocked: true,
          code: 'ELEMENT_HIDDEN',
          error: 'ELEMENT_HIDDEN: ref ' + q + ' is no longer visible',
        };
      }
    }
    const meta = computeElementMeta(el);
    const norm = (s) => String(s || '').replace(/\s+/g, ' ').trim().toLowerCase();
    if (__uabAction.expectedLabel) {
      const expNorm = norm(__uabAction.expectedLabel);
      const obsNorm = norm(meta.label);
      if (expNorm && obsNorm !== expNorm) {
        range.detach && range.detach();
        const code = op === 'click' ? 'CLICK_LABEL_MISMATCH' : 'TARGET_LABEL_MISMATCH';
        return {
          clicked: false,
          typed: false,
          selected: false,
          blocked: true,
          code,
          expectedLabel: __uabAction.expectedLabel,
          observedLabel: meta.label,
          error: code + ': target ' + q + ' changed before ' + op + ' (expected "' + __uabAction.expectedLabel + '", saw "' + meta.label + '")',
        };
      }
    }
    if (__uabAction.expectedContext) {
      const expCtx = norm(__uabAction.expectedContext);
      const obsCtx = norm(meta.context || '');
      if (expCtx && obsCtx !== expCtx) {
        range.detach && range.detach();
        return {
          clicked: false,
          typed: false,
          selected: false,
          blocked: true,
          code: 'CLICK_CONTEXT_MISMATCH',
          expectedContext: __uabAction.expectedContext,
          observedContext: meta.context || '',
          error: 'CLICK_CONTEXT_MISMATCH: surrounding row/context for ' + q + ' changed before ' + op,
        };
      }
    }
    if (op === 'click') {
      // R11 pre-click check: reject cross-origin form submissions before clicking
      if (el.form) {
        const rawAction = el.getAttribute('formaction') || el.form.getAttribute('action');
        if (rawAction) {
          try {
            const abs = new URL(rawAction, location.href);
            if (abs.origin !== location.origin) {
              range.detach && range.detach();
              return { clicked: false, blocked: true, code: 'PROVENANCE_FORM_DENIED', formAction: abs.href, error: 'Blocked cross-origin form submission to ' + abs.href };
            }
          } catch {}
        }
      }
      el.scrollIntoView({ block: 'center', inline: 'center' });
      el.click();
      range.detach && range.detach();
      return { clicked: true, tag: el.tagName.toLowerCase(), text: meta.label.slice(0, 80), context: meta.context };
    }
    if (op === 'type') {
      if (expectedOrigin && el.ownerDocument !== document) {
        range.detach && range.detach();
        return { typed: false, blocked: true, code: 'VAULT_ORIGIN_MISMATCH', error: 'Target element belongs to a different frame document' };
      }
      // G38 (H-11) + G44 (H-18): When pressEnter submits a form, check BOTH `form.action` AND
      // `submitBtn.formaction` against `location.origin`, verify submit button label/context, and
      // call `ownerForm.requestSubmit(submitBtn)` so the browser uses the verified submit control!
      const ownerForm = __uabAction.pressEnter ? resolveOwningForm(el) : null;
      const submitBtn = ownerForm ? resolveDefaultSubmitControl(ownerForm) : null;
      if (__uabAction.pressEnter && ownerForm) {
        const rawOwnAction = ownerForm.getAttribute('action');
        const rawBtnAction = submitBtn && submitBtn.getAttribute('formaction');
        let absAction = null;
        for (const cand of [rawBtnAction, rawOwnAction]) {
          if (!cand) continue;
          try {
            const abs = new URL(cand, location.href);
            if (!absAction) absAction = abs.href;
            if (abs.origin !== location.origin) {
              range.detach && range.detach();
              return {
                typed: false,
                blocked: true,
                code: 'PROVENANCE_FORM_DENIED',
                formAction: abs.href,
                error: 'PROVENANCE_FORM_DENIED: Blocked cross-origin form submission via pressEnter to ' + abs.href,
              };
            }
          } catch {}
        }
        if (__uabAction.expectedSubmitLabel) {
          const obsSubLabel = submitBtn ? computeOwnLabel(submitBtn).labelOut : '';
          if (norm(obsSubLabel) !== norm(__uabAction.expectedSubmitLabel)) {
            range.detach && range.detach();
            return {
              typed: false,
              blocked: true,
              code: 'SUBMIT_LABEL_MISMATCH',
              expectedSubmitLabel: __uabAction.expectedSubmitLabel,
              observedSubmitLabel: obsSubLabel,
              error: 'SUBMIT_LABEL_MISMATCH: form submit button changed before pressEnter',
            };
          }
        }
        if (__uabAction.expectedSubmitContext) {
          const obsSubLabel = submitBtn ? computeOwnLabel(submitBtn).labelOut : '';
          const obsSubCtx = submitBtn
            ? computeStableContext(submitBtn, obsSubLabel, absAction, undefined).context || ''
            : meta.context || '';
          if (norm(obsSubCtx) !== norm(__uabAction.expectedSubmitContext)) {
            range.detach && range.detach();
            return {
              typed: false,
              blocked: true,
              code: 'SUBMIT_CONTEXT_MISMATCH',
              expectedSubmitContext: __uabAction.expectedSubmitContext,
              observedSubmitContext: obsSubCtx,
              error: 'SUBMIT_CONTEXT_MISMATCH: form submit context changed before pressEnter',
            };
          }
        }
      }
      const val = String(__uabAction.text ?? '');
      el.scrollIntoView({ block: 'center' });
      el.focus();
      if ('value' in el) {
        const proto = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
        const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
        if (setter) setter.call(el, val); else el.value = val;
      } else if (el.isContentEditable) {
        el.textContent = val;
      }
      el.dispatchEvent(new Event('input', { bubbles: true }));
      el.dispatchEvent(new Event('change', { bubbles: true }));
      if (__uabAction.pressEnter) {
        el.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', code: 'Enter', bubbles: true }));
        el.dispatchEvent(new KeyboardEvent('keyup', { key: 'Enter', code: 'Enter', bubbles: true }));
        if (ownerForm && typeof ownerForm.requestSubmit === 'function') {
          if (submitBtn && submitBtn.form === ownerForm) {
            ownerForm.requestSubmit(submitBtn);
          } else {
            ownerForm.requestSubmit();
          }
        }
      }
      range.detach && range.detach();
      return { typed: true, tag: el.tagName.toLowerCase(), length: val.length };
    }
    if (op === 'select') {
      if (el.tagName !== 'SELECT') {
        range.detach && range.detach();
        return { selected: false, error: 'Select snapshot ref not found: ' + q };
      }
      const val = String(__uabAction.value ?? '');
      const opt = Array.from(el.options).find((o) => o.value === val || o.text.trim() === val);
      if (!opt) {
        range.detach && range.detach();
        return { selected: false, error: 'Option not found: ' + val };
      }
      el.value = opt.value;
      el.dispatchEvent(new Event('input', { bubbles: true }));
      el.dispatchEvent(new Event('change', { bubbles: true }));
      range.detach && range.detach();
      return { selected: true, value: opt.value, label: opt.text.trim() };
    }
    range.detach && range.detach();
    return { ok: false, error: 'Unsupported DOM action op: ' + op };
  }

  // G34 (H-7) + G37 (H-10): Support two snapshot modes:
  //  - Default (`preserveRefs !== true`): clears ALL stale `data-uab-ref` attributes first and assigns
  //    monotonically increasing refs starting at `refStart` so a ref ID is NEVER reused for another element.
  //  - Live pre-action inspection (`preserveRefs === true`): NEVER renumbers existing `data-uab-ref`
  //    attributes; reports ONLY elements carrying a unique, currently visible existing ref so Core can
  //    compare live DOM state against what the agent last saw!
  const __uabSnapOpts = typeof __BRIDGE_SNAPSHOT_OPTS__ !== 'undefined' ? __BRIDGE_SNAPSHOT_OPTS__ : null;
  const preserveRefs = Boolean(__uabSnapOpts && __uabSnapOpts.preserveRefs);
  const refStart =
    __uabSnapOpts && typeof __uabSnapOpts.refStart === 'number' && __uabSnapOpts.refStart >= 0
      ? Math.floor(__uabSnapOpts.refStart)
      : 0;

  const items = [];
  const linkSet = new Set();
  let nextRefId = refStart;

  if (preserveRefs) {
    const refNodes = Array.from(document.querySelectorAll('[data-uab-ref]'));
    const refCounts = new Map();
    for (const n of refNodes) {
      const r = n.getAttribute('data-uab-ref') || '';
      if (/^e\d{1,7}$/.test(r)) {
        refCounts.set(r, (refCounts.get(r) || 0) + 1);
      }
    }
    for (const el of refNodes) {
      if (items.length >= 120) break;
      const ref = el.getAttribute('data-uab-ref') || '';
      if (!/^e\d{1,7}$/.test(ref) || refCounts.get(ref) !== 1) continue;
      if (isElementHidden(el)) continue;
      const rect = el.getBoundingClientRect();
      if (rect.width < 2 || rect.height < 2) continue;
      if (clippedByAncestor(rect, el.parentElement)) continue;
      const meta = computeElementMeta(el);
      if (meta.resolvedHref) linkSet.add(meta.resolvedHref);
      items.push({
        ref,
        tag: el.tagName.toLowerCase(),
        type: el.getAttribute('type') || undefined,
        role: el.getAttribute('role') || undefined,
        label: meta.label,
        context: meta.context,
        displayContext: meta.displayContext,
        attrMismatch: meta.attrMismatch,
        href: meta.href,
        formAction: meta.formAction,
        formOwnAction: meta.formOwnAction,
        inForm: meta.inForm,
        isMultilineOrEditable: meta.isMultilineOrEditable,
        formSubmitLabel: meta.formSubmitLabel,
        formSubmitContext: meta.formSubmitContext,
        formSubmitDisplayContext: meta.formSubmitDisplayContext,
        x: Math.round(rect.x + rect.width / 2),
        y: Math.round(rect.y + rect.height / 2),
      });
    }
  } else {
    document.querySelectorAll('[data-uab-ref]').forEach((n) => n.removeAttribute('data-uab-ref'));
    const nodes = Array.from(document.querySelectorAll(sel));
    let count = 0;
    for (const el of nodes) {
      if (count >= 120) break;
      if (isElementHidden(el)) continue;
      const rect = el.getBoundingClientRect();
      if (rect.width < 2 || rect.height < 2) continue;
      if (clippedByAncestor(rect, el.parentElement)) continue;
      const ref = 'e' + (refStart + count);
      count++;
      el.setAttribute('data-uab-ref', ref);
      const meta = computeElementMeta(el);
      if (meta.resolvedHref) linkSet.add(meta.resolvedHref);
      items.push({
        ref,
        tag: el.tagName.toLowerCase(),
        type: el.getAttribute('type') || undefined,
        role: el.getAttribute('role') || undefined,
        label: meta.label,
        context: meta.context,
        displayContext: meta.displayContext,
        attrMismatch: meta.attrMismatch,
        href: meta.href,
        formAction: meta.formAction,
        formOwnAction: meta.formOwnAction,
        inForm: meta.inForm,
        isMultilineOrEditable: meta.isMultilineOrEditable,
        formSubmitLabel: meta.formSubmitLabel,
        formSubmitContext: meta.formSubmitContext,
        formSubmitDisplayContext: meta.formSubmitDisplayContext,
        x: Math.round(rect.x + rect.width / 2),
        y: Math.round(rect.y + rect.height / 2),
      });
    }
    nextRefId = refStart + count;
  }

  const visibleChunks = [];
  let hiddenNodesStripped = 0;
  let visibleLen = 0;
  if (document.body) {
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    let tNode;
    while ((tNode = walker.nextNode())) {
      const txt = (tNode.nodeValue || '').replace(/\s+/g, ' ').trim();
      if (!txt) continue;
      if (isTextNodeHidden(tNode)) {
        hiddenNodesStripped++;
        continue;
      }
      visibleChunks.push(txt);
      visibleLen += txt.length + 1;
      if (visibleLen > 2600) break; // rev 4 perf: textPreview is capped at 2500 chars anyway
    }
  }
  range.detach && range.detach();
  const textPreview = visibleChunks.join(' ').replace(/\s+/g, ' ').trim().slice(0, 2500);
  return {
    url: location.href,
    title: document.title,
    elementCount: items.length,
    nextRefId,
    elements: items,
    links: Array.from(linkSet),
    hiddenNodesStripped,
    textPreview,
  };
})();
