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
      const win = (el && el.ownerDocument && el.ownerDocument.defaultView) || window;
      st = win.getComputedStyle(el);
      styleCache.set(el, st);
    }
    return st;
  };
  // G96: Composed-tree parent traversal crossing open Shadow DOM (`ShadowRoot.host`, `<slot>`)
  // and same-origin `<iframe>` (`frameElement`) boundaries.
  const sameDocComposedParent = (node) => {
    if (!node) return null;
    if (node.assignedSlot) return node.assignedSlot;
    if (node.parentElement) return node.parentElement;
    const pn = node.parentNode;
    if (pn && pn.nodeType === 11 && pn.host) return pn.host;
    return null;
  };
  const ownerFrameOf = (doc) => {
    if (!doc || doc === document) return null;
    try {
      return (doc.defaultView && doc.defaultView.frameElement) || null;
    } catch {
      return null;
    }
  };
  const composedParent = (node) => {
    const p = sameDocComposedParent(node);
    if (p) return p;
    const doc = node && node.ownerDocument;
    if (doc && doc !== document) return ownerFrameOf(doc);
    return null;
  };
  const baseUrlOf = (el) => {
    try {
      const href = el && el.ownerDocument && el.ownerDocument.location && el.ownerDocument.location.href;
      if (href && /^https?:\/\//i.test(href)) return href;
    } catch {}
    return location.href;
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
      cur = composedParent(cur);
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

  // G73 + G96: Per-Document Ranges so `selectNodeContents` works cleanly on BOTH `display: contents`
  // boxes AND nodes inside same-origin `<iframe>` documents (never throwing `WrongDocumentError`).
  const createdRanges = [];
  const textRangesByDoc = new WeakMap();
  const elRangesByDoc = new WeakMap();
  const getTextRange = (doc) => {
    const d = doc || document;
    let r = textRangesByDoc.get(d);
    if (!r) {
      r = d.createRange();
      textRangesByDoc.set(d, r);
      createdRanges.push(r);
    }
    return r;
  };
  const getElRange = (doc) => {
    const d = doc || document;
    let r = elRangesByDoc.get(d);
    if (!r) {
      r = d.createRange();
      elRangesByDoc.set(d, r);
      createdRanges.push(r);
    }
    return r;
  };
  const detachAllRanges = () => {
    for (const r of createdRanges) {
      try {
        r.detach && r.detach();
      } catch {}
    }
    createdRanges.length = 0;
  };
  const visibleBoxOf = (el) => {
    if (el && el.nodeType === 1 && cs(el).display === 'contents') {
      try {
        const er = getElRange(el.ownerDocument || document);
        er.selectNodeContents(el);
        return er.getBoundingClientRect();
      } catch {}
    }
    return el.getBoundingClientRect();
  };
  const viewportCoordsOf = (el, rect) => {
    let x = rect.x + rect.width / 2;
    let y = rect.y + rect.height / 2;
    let doc = el && el.ownerDocument;
    let guard = 0;
    while (doc && doc !== document && guard++ < 8) {
      const fr = ownerFrameOf(doc);
      if (!fr) break;
      const frRect = fr.getBoundingClientRect();
      x += frRect.left;
      y += frRect.top;
      doc = fr.ownerDocument;
    }
    return { x: Math.round(x), y: Math.round(y) };
  };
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
      // G73 + G96: CSS `display: contents` generates no box of its own (0x0), AND unstyled custom
      // element shadow hosts (`<mdn-search>`, `<shop-card>`) default to `display: inline` which can
      // also measure 0x0 even while their block children inside `shadowRoot` render visibly.
      // Keep all non-box hiding checks above (hidden, aria-hidden, visibility, opacity, font-size,
      // filter) active, and let each descendant enforce its own visible box, contrast, and clipping!
      if (st.display === 'contents') return false;
      const rect = cur.getBoundingClientRect();
      if (clipPathHides(String(st.clipPath || ''), rect)) return true;
      const curDoc = cur.ownerDocument || document;
      const curWin = curDoc.defaultView || window;
      const curDocH = Math.max(
        (curDoc.documentElement && curDoc.documentElement.scrollHeight) || 0,
        curWin.innerHeight || 0
      );
      if (cur !== curDoc.body && cur !== curDoc.documentElement) {
        const inlineShadowHost = Boolean(cur.shadowRoot && st.display === 'inline');
        if (!inlineShadowHost && (rect.width < 1 || rect.height < 1)) return true;
        if (st.overflow === 'hidden' && (parseFloat(st.width) < 2 || parseFloat(st.height) < 2)) return true;
        if (!inlineShadowHost && (rect.right < -2 || rect.bottom < -2 || rect.left < -900 || rect.top < -900)) return true;
        if (/absolute|fixed/.test(st.position) && (rect.left > 5000 || rect.top > Math.max(curDocH, 20000) - 2)) return true;
        if (parseFloat(st.left) > 5000 || parseFloat(st.marginLeft) > 5000) return true;
      }
      return false;
    })();
    ownCache.set(cur, v);
    return v;
  };
  // Memoized ancestor chain: hidden if any composed ancestor (crossing Shadow DOM & same-origin iframes)
  // hides, compound opacity < 0.1, unslotted light-DOM child of a shadow host, or inside closed <details>.
  const chainCache = new WeakMap();
  const chain = (cur) => {
    if (!cur || cur.nodeType !== 1) return { hidden: false, opacity: 1 };
    let c = chainCache.get(cur);
    if (c) return c;
    // G96: Light DOM child of a shadow host with no assigned `<slot>` is NEVER rendered in the flat tree!
    if (cur.parentElement && cur.parentElement.shadowRoot && !cur.assignedSlot) {
      c = { hidden: true, opacity: 0 };
      chainCache.set(cur, c);
      return c;
    }
    const p = composedParent(cur);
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
    const curWin = (el.ownerDocument && el.ownerDocument.defaultView) || window;
    const SvgCtor = curWin.SVGElement || (typeof SVGElement !== 'undefined' ? SVGElement : null);
    const isSvgText = !!(SvgCtor && el instanceof SvgCtor);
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

  // rev 4 + G73 + G96: ancestor overflow clipping crossing Shadow DOM within the same document,
  // plus verifying any owning `<iframe>` itself is not clipped in its parent document!
  const clippedByAncestor = (rect, startEl) => {
    const area = Math.max(rect.width, 0) * Math.max(rect.height, 0);
    if (area <= 0) return true;
    const doc = (startEl && startEl.ownerDocument) || document;
    let cur = startEl;
    while (cur && cur.nodeType === 1 && cur !== doc.body && cur !== doc.documentElement) {
      const st = cs(cur);
      if (st.display === 'contents') {
        cur = sameDocComposedParent(cur);
        continue;
      }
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
      cur = sameDocComposedParent(cur);
    }
    if (doc !== document) {
      const frameEl = ownerFrameOf(doc);
      if (frameEl) {
        if (isElementHidden(frameEl)) return true;
        const frRect = visibleBoxOf(frameEl);
        if (frRect.width < 2 || frRect.height < 2) return true;
        if (clippedByAncestor(frRect, sameDocComposedParent(frameEl))) return true;
      }
    }
    return false;
  };

  const isTextNodeHidden = (tNode) => {
    const parent = tNode.parentElement;
    if (!parent) return true;
    // G96: Unslotted light-DOM text inside a shadow host is never rendered; slotted text inherits slot visibility!
    if (parent.shadowRoot) {
      if (!tNode.assignedSlot) return true;
      if (chain(tNode.assignedSlot).hidden) return true;
    }
    if (isElementHidden(parent)) return true;
    const r = getTextRange(tNode.ownerDocument || document);
    r.selectNodeContents(tNode);
    const rect =
      typeof r.getBoundingClientRect === 'function'
        ? r.getBoundingClientRect()
        : parent.getBoundingClientRect();
    if (rect.width < 1 || rect.height < 1) return true;
    const clipStart = parent.shadowRoot && tNode.assignedSlot ? tNode.assignedSlot : parent;
    return clippedByAncestor(rect, clipStart);
  };

  // G96: Discover open ShadowRoots & same-origin iframes ONCE per invocation, plus honestly record
  // visible cross-origin iframes (`unread: true`) so agents know unread embedded frames exist.
  const crossOriginFrames = [];
  const seenCrossOriginFrames = new WeakSet();
  const MAX_CROSS_ORIGIN_FRAMES = 32;
  const getSameOriginFrameDoc = (frameEl, recordCrossOrigin = true) => {
    if (!frameEl || (frameEl.tagName !== 'IFRAME' && frameEl.tagName !== 'FRAME')) return null;
    try {
      const fdoc = frameEl.contentDocument;
      if (fdoc && fdoc.documentElement) {
        const fHref = String((fdoc.location && fdoc.location.href) || '');
        const fOrigin = String((fdoc.location && fdoc.location.origin) || '');
        if (
          !fOrigin ||
          fOrigin === 'null' ||
          fOrigin === location.origin ||
          fHref === 'about:blank' ||
          fHref === 'about:srcdoc'
        ) {
          return fdoc;
        }
      }
    } catch {}
    if (
      recordCrossOrigin &&
      crossOriginFrames.length < MAX_CROSS_ORIGIN_FRAMES &&
      !seenCrossOriginFrames.has(frameEl) &&
      !isElementHidden(frameEl)
    ) {
      seenCrossOriginFrames.add(frameEl);
      const rawSrc = (frameEl.getAttribute('src') || '').trim();
      let origin;
      let resolvedSrc = rawSrc || undefined;
      if (rawSrc && !/^about:|^javascript:/i.test(rawSrc)) {
        try {
          const u = new URL(rawSrc, baseUrlOf(frameEl));
          origin = u.origin;
          resolvedSrc = u.href;
        } catch {}
      }
      const title = (frameEl.getAttribute('title') || frameEl.getAttribute('aria-label') || '')
        .replace(/\s+/g, ' ')
        .trim()
        .slice(0, 80);
      crossOriginFrames.push({
        src: resolvedSrc,
        origin,
        title: title || undefined,
        unread: true,
      });
    }
    return null;
  };

  const allRoots = [document];
  const seenRoots = new WeakSet([document]);
  const discoverNestedRoots = (root, depth) => {
    if (!root || depth > 8) return;
    let nodes;
    try {
      nodes = root.querySelectorAll('*');
    } catch {
      return;
    }
    for (let i = 0; i < nodes.length; i++) {
      const el = nodes[i];
      if (el.shadowRoot && !seenRoots.has(el.shadowRoot)) {
        seenRoots.add(el.shadowRoot);
        allRoots.push(el.shadowRoot);
        discoverNestedRoots(el.shadowRoot, depth + 1);
      }
      if (el.tagName === 'IFRAME' || el.tagName === 'FRAME') {
        const fdoc = getSameOriginFrameDoc(el, true);
        if (fdoc && !seenRoots.has(fdoc)) {
          seenRoots.add(fdoc);
          allRoots.push(fdoc);
          discoverNestedRoots(fdoc, depth + 1);
        }
      }
    }
  };
  discoverNestedRoots(document, 0);
  const hasDeepRoots = allRoots.length > 1;

  const queryAllAcrossAllRoots = (selector) => {
    if (!hasDeepRoots) return Array.from(document.querySelectorAll(selector));
    const out = [];
    const seen = new Set();
    for (const r of allRoots) {
      try {
        for (const el of r.querySelectorAll(selector)) {
          if (!seen.has(el)) {
            seen.add(el);
            out.push(el);
          }
        }
      } catch {}
    }
    return out;
  };

  const queryAllInContainer = (container, selector) => {
    if (!container || !container.querySelectorAll) return [];
    if (!hasDeepRoots) return Array.from(container.querySelectorAll(selector));
    const out = [];
    const seen = new Set();
    const visitRoot = (root, depth) => {
      if (!root || depth > 8) return;
      try {
        for (const el of root.querySelectorAll(selector)) {
          if (!seen.has(el)) {
            seen.add(el);
            out.push(el);
          }
        }
        for (const el of root.querySelectorAll('*')) {
          if (el.shadowRoot) visitRoot(el.shadowRoot, depth + 1);
        }
      } catch {}
    };
    if (container.shadowRoot) visitRoot(container.shadowRoot, 1);
    visitRoot(container, 0);
    return out;
  };

  // G96: Composed-tree recursive walker visiting nodes in exact visual order across open ShadowRoots,
  // `<slot>.assignedNodes()`, and same-origin `<iframe>`s without duplicating slotted light DOM nodes!
  const walkComposed = (rootNode, callbacks, opts = {}) => {
    const maxDepth = opts.maxDepth || 48;
    const includeFrames = opts.includeFrames !== false;
    const skipInteractiveSubtrees = Boolean(opts.skipInteractiveSubtrees);
    const visited = new WeakSet();
    let stopped = false;

    const visit = (node, depth) => {
      if (stopped || !node || depth > maxDepth) return;
      if (node.nodeType === 3) {
        if (visited.has(node)) return;
        visited.add(node);
        if (callbacks.onText && callbacks.onText(node) === false) stopped = true;
        return;
      }
      if (node.nodeType === 11) {
        for (let c = node.firstChild; c && !stopped; c = c.nextSibling) visit(c, depth + 1);
        return;
      }
      if (node.nodeType !== 1) return;
      if (visited.has(node)) return;
      visited.add(node);

      const tag = node.tagName;
      if (tag === 'SCRIPT' || tag === 'STYLE' || tag === 'NOSCRIPT' || tag === 'TEMPLATE') return;
      if (
        skipInteractiveSubtrees &&
        node !== rootNode &&
        (tag === 'BUTTON' ||
          tag === 'INPUT' ||
          tag === 'SELECT' ||
          tag === 'TEXTAREA' ||
          node.getAttribute('role') === 'button')
      ) {
        return;
      }

      if (callbacks.onElement && callbacks.onElement(node) === false) {
        stopped = true;
        return;
      }

      if (tag === 'DETAILS' && !node.open) {
        for (let c = node.firstChild; c && !stopped; c = c.nextSibling) {
          if (c.nodeType === 1 && c.tagName === 'SUMMARY') visit(c, depth + 1);
        }
        return;
      }

      if (includeFrames && (tag === 'IFRAME' || tag === 'FRAME')) {
        const fdoc = getSameOriginFrameDoc(node, true);
        if (fdoc && fdoc.body && !isElementHidden(node)) {
          visit(fdoc.body, depth + 1);
        }
        return;
      }

      if (node.shadowRoot) {
        for (let c = node.shadowRoot.firstChild; c && !stopped; c = c.nextSibling) {
          visit(c, depth + 1);
        }
        return;
      }

      if (tag === 'SLOT' && typeof node.assignedNodes === 'function') {
        const assigned = node.assignedNodes({ flatten: true });
        if (assigned && assigned.length > 0) {
          for (let i = 0; i < assigned.length && !stopped; i++) visit(assigned[i], depth + 1);
          return;
        }
      }

      for (let c = node.firstChild; c && !stopped; c = c.nextSibling) {
        visit(c, depth + 1);
      }
    };

    visit(rootNode, 0);
  };

  // rev 4 + G96: one filtered text walk used for BOTH labels and textPreview (fast TreeWalker on plain pages,
  // composed shadow/slot walk when deep roots exist).
  const filteredText = (rootEl) => {
    let out = '';
    let prevBlock = null;
    const blockOf = (node) => {
      let cur = node.parentElement;
      while (cur && cur !== rootEl && /^inline|^contents/.test(cs(cur).display)) cur = sameDocComposedParent(cur);
      return cur;
    };
    const appendText = (n) => {
      const raw = n.nodeValue || '';
      if (!raw.trim()) {
        out += ' ';
        return;
      }
      if (isTextNodeHidden(n)) return;
      const block = blockOf(n);
      if (out && block !== prevBlock) out += ' ';
      out += raw;
      prevBlock = block;
    };
    if (!hasDeepRoots) {
      const w = (rootEl.ownerDocument || document).createTreeWalker(rootEl, NodeFilter.SHOW_TEXT);
      let n;
      while ((n = w.nextNode())) appendText(n);
    } else {
      walkComposed(rootEl, { onText: appendText }, { includeFrames: false });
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

  // G36 (H-9) + G40 (H-13) + G42 (H-15) + G53 (H-26) + G96: Visible text walk excluding interactive button/input/select
  // subtrees, capped at `maxChars` (default 1200 so long rows keep tail prices/times!) and memoized per
  // ancestor in `nonBtnTextCache` so large lists (1,000-3,000 links) never run O(N^2) layout walks!
  const nonBtnTextCache = new WeakMap();
  const filteredNonButtonText = (rootEl, maxChars = 1200) => {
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
        cur = sameDocComposedParent(cur);
      }
      return false;
    };
    const blockOf = (node) => {
      let cur = node.parentElement;
      while (cur && cur !== rootEl && /^inline|^contents/.test(cs(cur).display)) cur = sameDocComposedParent(cur);
      return cur;
    };
    const appendText = (n) => {
      const raw = n.nodeValue || '';
      if (!raw.trim()) {
        if (out && !out.endsWith(' ')) out += ' ';
        return;
      }
      if (isInteractiveControl(n.parentElement)) return;
      if (isTextNodeHidden(n)) return;
      const block = blockOf(n);
      if (out && block !== prevBlock) out += ' ';
      out += raw;
      prevBlock = block;
      if (out.length >= maxChars) return false;
    };
    if (!hasDeepRoots) {
      const w = (rootEl.ownerDocument || document).createTreeWalker(rootEl, NodeFilter.SHOW_TEXT);
      let n;
      while ((n = w.nextNode())) {
        if (appendText(n) === false) break;
      }
    } else {
      walkComposed(rootEl, { onText: appendText }, { includeFrames: false, skipInteractiveSubtrees: true });
    }
    const clean = out.replace(/\s+/g, ' ').trim();
    nonBtnTextCache.set(rootEl, clean);
    return clean;
  };

  // G47 (H-20) + G53 (H-26): Fast deterministic 64-bit FNV-1a hex digest (two 32-bit lanes)
  // for hashing full row text and form/composer payloads without SubtleCrypto async overhead.
  const hashText = (str) => {
    const s = String(str || '');
    let h1 = 0x811c9dc5;
    let h2 = 0x9e3779b9;
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i);
      h1 ^= c;
      h1 = Math.imul(h1, 0x01000193) >>> 0;
      h2 ^= (c + i) & 0xffff;
      h2 = Math.imul(h2, 0x85ebca6b) >>> 0;
    }
    return h1.toString(16).padStart(8, '0') + h2.toString(16).padStart(8, '0');
  };

  // G53 (H-26): Extract visible prices and HH:MM times so long truncated cards ALWAYS retain them.
  const extractPricesAndTimes = (raw) => {
    const s = String(raw || '');
    const found = [];
    const seen = new Set();
    const push = (m) => {
      const t = m.replace(/\s+/g, ' ').trim();
      const k = t.toLowerCase();
      if (t && !seen.has(k)) {
        seen.add(k);
        found.push(t);
      }
    };
    const priceRe = /(?:[$€£¥₩]\s?\d[\d,]*(?:\.\d{1,2})?|\b\d[\d,]*(?:\.\d{1,2})?\s?(?:USD|EUR|GBP|KRW|JPY|원)\b)/gi;
    let m;
    while ((m = priceRe.exec(s)) !== null) push(m[0]);
    const timeRe = /\b\d{1,2}:\d{2}(?:\s?(?:AM|PM))?\b/gi;
    while ((m = timeRe.exec(s)) !== null) {
      // Skip the HH:MM prefix of a ticking HH:MM:SS timer
      const after = s.slice(m.index + m[0].length, m.index + m[0].length + 3);
      if (/^:\d{2}/.test(after)) continue;
      push(m[0]);
    }
    return found;
  };

  // G40 (H-13) + G45 (H-17) + G52 (H-25): Strip volatile countdown timers:
  //  - ANY ticking time with seconds (`HH:MM:SS`) — booking slots are `HH:MM`, never `HH:MM:SS`
  //  - ANY multi-unit countdown durations (`2d 4h 10m`, `02h 31m 10s`, `15m 20s`)
  //  - Countdown words ("ends in", "sale ends", "offer ends", "time left", "remaining", "countdown", "... left")
  //  - Relative timestamps and fluctuating stock/viewer counts.
  // NEVER strip bare 24-hour times like "10:30" or "14:00" (appointment/booking slots stay distinct!).
  const normalizeVolatileText = (raw) => {
    let s = String(raw || '').replace(/\s+/g, ' ').trim();
    if (!s) return '';
    s = s
      .replace(
        /\b(?:(?:sale|offer|deal|flash\s+sale|auction|promo(?:tion)?|discount)\s+)?(?:ends?|expires?|closes?|starts?|renews?|drops?|closing|ending)\s+in\s+(?:\d{1,2}:\d{2}(?::\d{2})?|(?:\d+\s*(?:d(?:ays?)?|h(?:rs?|ours?)?|m(?:ins?|inutes?)?|s(?:ecs?|econds?)?)\b[\s,:]*)+)/gi,
        ' '
      )
      .replace(
        /\b(?:sale|offer|deal|flash\s+sale|auction|promo(?:tion)?|discount)\s+(?:ends?|expires?|closes?|ending|closing)\s*:?\s*(?:\d{1,2}:\d{2}(?::\d{2})?|(?:\d+\s*(?:d(?:ays?)?|h(?:rs?|ours?)?|m(?:ins?|inutes?)?|s(?:ecs?|econds?)?)\b[\s,:]*)+)/gi,
        ' '
      )
      .replace(
        /\b(?:time\s+left|remaining|countdown)\s*:?\s*(?:\d{1,2}:\d{2}(?::\d{2})?|(?:\d+\s*(?:d(?:ays?)?|h(?:rs?|ours?)?|m(?:ins?|inutes?)?|s(?:ecs?|econds?)?)\b[\s,:]*)+)/gi,
        ' '
      )
      .replace(/\b\d{1,2}:\d{2}:\d{2}\b/g, ' ')
      .replace(
        /\b\d+\s*d(?:ays?)?\s+\d+\s*h(?:rs?|ours?)?(?:\s+\d+\s*m(?:ins?|inutes?)?)?(?:\s+\d+\s*s(?:ecs?|econds?)?)?\b/gi,
        ' '
      )
      .replace(
        /\b\d+\s*h(?:rs?|ours?)?\s+\d+\s*m(?:ins?|inutes?)?(?:\s+\d+\s*s(?:ecs?|econds?)?)?\b/gi,
        ' '
      )
      .replace(/\b\d+\s*m(?:ins?|inutes?)?\s+\d+\s*s(?:ecs?|econds?)?\b/gi, ' ')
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
      .replace(/\b(?:sale|offer|deal|flash\s+sale|auction)\s+(?:ends?|expires?|ending)\b/gi, ' ')
      .replace(/(?:^|\s)[•|·—–:-]+(?=\s|$)/g, ' ')
      .replace(/\s+/g, ' ')
      .trim();
    return s;
  };

  const sel = 'a[href], button, input, textarea, select, [role="button"], [role="link"], [role="textbox"], [contenteditable]:not([contenteditable="false"])';
  const urlish = /(https?:|www\.|[a-z0-9-]+\.(com|net|org|io|dev|app|example|ai|co|kr|xyz|me|info)\b|\d+\.\d+\.\d+\.\d+)/i;

  const resolveOwningForm = (el) => {
    if (!el) return null;
    if (el.form) return el.form;
    const fid = el.getAttribute && el.getAttribute('form');
    if (fid) {
      const root = (el.getRootNode && el.getRootNode()) || el.ownerDocument || document;
      const f = root.getElementById ? root.getElementById(fid) : null;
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
      const root = (form.getRootNode && form.getRootNode()) || form.ownerDocument || document;
      const ext = root.querySelectorAll
        ? Array.from(root.querySelectorAll('[form="' + CSS.escape(form.id) + '"]'))
        : [];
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
    let visibleLabel = visibleLabelOf(el).trim().replace(/\s+/g, ' ');
    // G129: For form inputs (<input>, <textarea>, <select>), read visible associated <label>
    // text (still filtered through R1 visibleLabelOf!) before falling back to placeholder so
    // `<label for="email">Email</label><input placeholder="you@example.com">` resolves to "Email".
    if (!visibleLabel && (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.tagName === 'SELECT')) {
      const lblParts = [];
      if (el.labels && el.labels.length) {
        for (const lbl of Array.from(el.labels)) {
          if (isElementHidden(lbl)) continue;
          const t = visibleLabelOf(lbl).trim().replace(/\s+/g, ' ');
          if (t) lblParts.push(t);
        }
      }
      if (lblParts.length) {
        visibleLabel = lblParts.join(' ').trim();
      }
    }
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
  const noSpaceLow = (s) => String(s || '').replace(/\s+/g, '').toLowerCase();

  // G48 (H-21): Ephemeral per-snapshot form identity keys so Core can recognize two submit buttons
  // belonging to the exact same DOM `<form>` (equivalent target, not ambiguous twins).
  const formKeyMap = new WeakMap();
  let formKeyCounter = 0;
  const getFormKey = (form) => {
    if (!form) return undefined;
    let k = formKeyMap.get(form);
    if (!k) {
      k = 'f' + formKeyCounter++;
      formKeyMap.set(form, k);
    }
    return k;
  };

  const PEER_SEL =
    'button, a[href], input[type="submit"], input[type="button"], input[type="image"], [role="button"], [role="link"]';
  const containerPeerIndexCache = new WeakMap();
  const containerLabelCountCache = new WeakMap();

  const getContainerPeerIndex = (container) => {
    let idx = containerPeerIndexCache.get(container);
    if (idx) return idx;
    const simpleBuckets = new Map(); // normRaw -> Element[]
    const complexPeers = [];
    const peers = queryAllInContainer(container, PEER_SEL);
    const totalPeers = peers.length;
    let linkPeers = 0;
    // G42 + G49 (H-22): Index up to 200 peers ONCE per container (pure string ops, < 0.5ms)
    // so product containers with 20-80 size/color buttons retain full product identity while
    // 1,000-3,000 link lists still skip indexing in O(1)!
    if (totalPeers <= 200) {
      for (const p of peers) {
        if (p.tagName === 'A') linkPeers++;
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
    } else {
      for (let i = 0; i < Math.min(peers.length, 32); i++) {
        if (peers[i].tagName === 'A') linkPeers++;
      }
    }
    idx = { totalPeers, linkPeers, simpleBuckets, complexPeers };
    containerPeerIndexCache.set(container, idx);
    return idx;
  };

  const isVisiblePeer = (p) => {
    if (isElementHidden(p)) return false;
    const r = visibleBoxOf(p);
    return r.width >= 2 && r.height >= 2;
  };

  // G48 (H-21): True when `p` is an equivalent submit button of the same `<form>` (same action + name/value)
  // or an `<a>` pointing to the exact same resolved URL as `el`.
  const isEquivalentPeer = (el, p) => {
    if (el === p) return true;
    if (el.tagName === 'A' && p.tagName === 'A') {
      const h1 = el.getAttribute('href');
      const h2 = p.getAttribute('href');
      if (h1 && h2) {
        try {
          const u1 = new URL(h1, location.href).href;
          const u2 = new URL(h2, location.href).href;
          if (/^https?:\/\//i.test(u1) && u1 === u2) return true;
        } catch {}
      }
    }
    const f1 = resolveOwningForm(el);
    if (f1 && f1 === resolveOwningForm(p)) {
      const isSub = (c) =>
        (c.tagName === 'BUTTON' && (c.getAttribute('type') || 'submit').toLowerCase() === 'submit') ||
        (c.tagName === 'INPUT' && /^(submit|image)$/i.test(c.type || ''));
      if (isSub(el) && isSub(p)) {
        const a1 = el.getAttribute('formaction') || f1.getAttribute('action') || '';
        const a2 = p.getAttribute('formaction') || f1.getAttribute('action') || '';
        const n1 = (el.getAttribute('name') || '') + '=' + (el.getAttribute('value') || '');
        const n2 = (p.getAttribute('name') || '') + '=' + (p.getAttribute('value') || '');
        if (a1 === a2 && n1 === n2) return true;
      }
    }
    return false;
  };

  const sameLabelCountIn = (container, ownLabelNorm, refEl = null) => {
    if (!container || !container.querySelectorAll) return 1;
    // Only use cache when no `refEl` equivalence exemption applies, or when container has <= 200 peers
    const idx = getContainerPeerIndex(container);
    if (idx.totalPeers > 200) {
      // Fast bounded scan ONLY when checking whether a giant container holds a second peer with the same label
      if (!ownLabelNorm) return 2;
      const ownNoSpace = noSpaceLow(ownLabelNorm);
      let count = 0;
      const peers = queryAllInContainer(container, PEER_SEL);
      for (const p of peers) {
        const cheap =
          (p.textContent || '') +
          ' ' +
          (p.getAttribute('aria-label') || '') +
          ' ' +
          (p.getAttribute('title') || '') +
          ' ' +
          (p.getAttribute('alt') || '') +
          ' ' +
          (p.tagName === 'INPUT' ? p.value || '' : '');
        if (!noSpaceLow(cheap).includes(ownNoSpace) && !p.querySelector('img[alt]')) continue;
        if (!isVisiblePeer(p)) continue;
        if (normLow(computeOwnLabel(p).labelOut) === ownLabelNorm) {
          if (refEl && isEquivalentPeer(refEl, p)) continue;
          count++;
          if (count > 1 || (refEl && count >= 1)) return 2;
        }
      }
      return refEl ? 1 : count;
    }

    let cmap = containerLabelCountCache.get(container);
    if (!cmap) {
      cmap = new Map();
      containerLabelCountCache.set(container, cmap);
    }
    let matchingPeers = cmap.get(ownLabelNorm);
    if (!matchingPeers) {
      matchingPeers = [];
      const { simpleBuckets, complexPeers } = idx;
      const simpleCand = simpleBuckets.get(ownLabelNorm);
      if (simpleCand) {
        for (const p of simpleCand) {
          if (!isVisiblePeer(p)) continue;
          if (normLow(computeOwnLabel(p).labelOut) === ownLabelNorm) {
            matchingPeers.push(p);
            if (matchingPeers.length >= 6) break;
          }
        }
      }
      if (matchingPeers.length < 6) {
        // G51 (H-24): Compare with whitespace stripped on BOTH sides so `<div>Buy</div><div>now</div>`
        // (`textContent === "Buynow"`) still matches visible label `"buy now"`!
        const ownLabelNoSpace = noSpaceLow(ownLabelNorm);
        for (const p of complexPeers) {
          if (ownLabelNoSpace) {
            const cheap =
              (p.textContent || '') +
              ' ' +
              (p.getAttribute('aria-label') || '') +
              ' ' +
              (p.getAttribute('title') || '') +
              ' ' +
              (p.getAttribute('alt') || '');
            if (!noSpaceLow(cheap).includes(ownLabelNoSpace) && !p.querySelector('img[alt]')) continue;
          }
          if (!isVisiblePeer(p)) continue;
          if (normLow(computeOwnLabel(p).labelOut) === ownLabelNorm) {
            matchingPeers.push(p);
            if (matchingPeers.length >= 6) break;
          }
        }
      }
      cmap.set(ownLabelNorm, matchingPeers);
    }
    if (!refEl) return matchingPeers.length;
    let nonEquiv = 0;
    for (const p of matchingPeers) {
      if (p === refEl || isEquivalentPeer(refEl, p)) continue;
      nonEquiv++;
      if (nonEquiv >= 1) return 2;
    }
    return 1;
  };

  // G49 (H-22): Cached nearest-heading + price fallback for dense product/checkout containers
  // that hit the peer cap so product identity ("Red Shoes $49.00") is NEVER lost!
  const headingFallbackCache = new WeakMap();
  const extractHeadingAndPriceFrom = (container) => {
    if (!container || !container.querySelectorAll) return '';
    const cached = headingFallbackCache.get(container);
    if (cached !== undefined) return cached;
    let headingText = '';
    for (const h of queryAllInContainer(container, 'h1, h2, h3, [role="heading"]')) {
      if (isElementHidden(h)) continue;
      const t = filteredText(h).replace(/\s+/g, ' ').trim();
      if (t.length >= 2) {
        headingText = t.slice(0, 100);
        break;
      }
    }
    const nonBtn = filteredNonButtonText(container, 400);
    const prices = extractPricesAndTimes(nonBtn).slice(0, 3);
    const parts = [];
    if (headingText) parts.push(headingText);
    for (const pt of prices) {
      if (!headingText.toLowerCase().includes(pt.toLowerCase())) parts.push(pt);
    }
    const res = parts.join(' ').trim();
    headingFallbackCache.set(container, res);
    return res;
  };

  // G59: Synchronous standard FIPS 180-4 SHA-256 (UTF-8) so pre-click DOM verification matches
  // Rust Core's `sha256_hex` byte-for-byte with cryptographic collision resistance.
  const SHA256_K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ];
  const utf8Bytes = (str) => {
    const s = String(str ?? '');
    if (typeof TextEncoder !== 'undefined') return new TextEncoder().encode(s);
    const out = [];
    for (let i = 0; i < s.length; i++) {
      let c = s.charCodeAt(i);
      if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) {
        const lo = s.charCodeAt(++i);
        c = 0x10000 + ((c - 0xd800) << 10) + (lo - 0xdc00);
      }
      if (c < 0x80) out.push(c);
      else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
      else if (c < 0x10000) out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
      else out.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 0x3f), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
    }
    return new Uint8Array(out);
  };
  const sha256Bytes = (data) => {
    const bitLenHi = Math.floor((data.length * 8) / 0x100000000);
    const bitLenLo = (data.length * 8) >>> 0;
    const padLen = ((data.length + 9 + 63) & ~63);
    const buf = new Uint8Array(padLen);
    buf.set(data);
    buf[data.length] = 0x80;
    const dv = new DataView(buf.buffer);
    dv.setUint32(padLen - 8, bitLenHi, false);
    dv.setUint32(padLen - 4, bitLenLo, false);
    let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
    let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
    const w = new Int32Array(64);
    for (let off = 0; off < padLen; off += 64) {
      for (let i = 0; i < 16; i++) w[i] = dv.getInt32(off + i * 4, false);
      for (let i = 16; i < 64; i++) {
        const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3);
        const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
      }
      let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (let i = 0; i < 64; i++) {
        const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        const ch = (e & f) ^ (~e & g);
        const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) | 0;
        const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) | 0;
        h = g; g = f; f = e; e = (d + t1) | 0;
        d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      h0 = (h0 + a) | 0; h1 = (h1 + b) | 0; h2 = (h2 + c) | 0; h3 = (h3 + d) | 0;
      h4 = (h4 + e) | 0; h5 = (h5 + f) | 0; h6 = (h6 + g) | 0; h7 = (h7 + h) | 0;
    }
    return [h0, h1, h2, h3, h4, h5, h6, h7].map((v) => (v >>> 0).toString(16).padStart(8, '0')).join('');
  };
  const sha256Hex = (str) => sha256Bytes(utf8Bytes(str));

  // G68: Count and slice Unicode scalar values (code points) so JS matches Rust's `str::chars().count()`
  // 1-to-1 on astral characters like emoji (e.g. "hello 😀" is 7 code points, not 8 UTF-16 code units).
  const countCodePoints = (str) => {
    const s = String(str ?? '');
    let n = 0;
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i);
      if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) {
        const lo = s.charCodeAt(i + 1);
        if (lo >= 0xdc00 && lo <= 0xdfff) i++;
      }
      n++;
    }
    return n;
  };
  const sliceCodePoints = (str, maxCp) => {
    const s = String(str ?? '');
    let n = 0;
    let i = 0;
    while (i < s.length && n < maxCp) {
      const c = s.charCodeAt(i);
      if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) {
        const lo = s.charCodeAt(i + 1);
        if (lo >= 0xdc00 && lo <= 0xdfff) i++;
      }
      i++;
      n++;
    }
    return s.slice(0, i);
  };

  // G63: Pre-hash attached `<input type="file">` byte contents (up to 25 MB per file) so swapping a
  // file's bytes while keeping the same filename invalidates approval. Fast-paths synchronously when
  // no files are attached so synchronous tests and file-free pages pay zero async overhead.
  const MAX_HASHABLE_FILE_BYTES = 25 * 1024 * 1024;
  let activeFileDigests = new WeakMap();
  const collectAttachedFileObjects = () => {
    const out = [];
    const inputs = queryAllAcrossAllRoots('input[type="file"]');
    for (const inp of inputs) {
      if (inp.files && inp.files.length > 0) {
        for (const f of inp.files) out.push(f);
      }
    }
    return out;
  };
  const computeFileDigestsAsync = async (files) => {
    const map = new WeakMap();
    for (const file of files) {
      const name = String(file && file.name ? file.name : 'file').trim() || 'file';
      const size = typeof file.size === 'number' ? file.size : 0;
      if (size > MAX_HASHABLE_FILE_BYTES) {
        map.set(file, { name, size, sha256: null, reason: 'exceeds 25 MB content-hash limit' });
        continue;
      }
      try {
        let bytes;
        if (typeof file.arrayBuffer === 'function') {
          bytes = new Uint8Array(await file.arrayBuffer());
        } else if (typeof FileReader !== 'undefined') {
          bytes = await new Promise((resolve, reject) => {
            const r = new FileReader();
            r.onload = () => resolve(new Uint8Array(r.result));
            r.onerror = () => reject(r.error || new Error('FileReader failed'));
            r.readAsArrayBuffer(file);
          });
        } else {
          map.set(file, { name, size, sha256: null, reason: 'file reading API unavailable' });
          continue;
        }
        map.set(file, { name, size: bytes.length, sha256: sha256Bytes(bytes), reason: null });
      } catch {
        map.set(file, { name, size, sha256: null, reason: 'failed to read file bytes' });
      }
    }
    return map;
  };

  // G47 (H-20) + G55 + G57 + G59: Collect current non-password field values (plus attached files and
  // hidden inputs for forms) from an owning `<form>` or nearest enclosing composer container.
  // - Never strips message text (no colon-prefix regex stripping!) and never truncates at 300 chars.
  // - Binds visible fields + attached files + hidden inputs into a canonical UTF-8 payload hashed
  //   with standard SHA-256 (matching Rust Core byte-for-byte).
  // - Flags `hasNonEmptyMessageBox` when a message/chat composer box contains non-empty text so
  //   clicking ANY submit button in that form (e.g. "Attach") is gated as a send (G55).
  const COMPOSER_FIELD_SEL =
    'textarea, input, select, [contenteditable]:not([contenteditable="false"]), [role="textbox"]';
  const SEARCH_FIELD_RE = /\b(search|filter|find|lookup|query|keyword|keywords)\b/i;
  const MESSAGE_FIELD_RE = /\b(message|msg|chat|reply|comment|post|compose|body|note|caption|status|dm|slack|channel|thread|feedback|review|memo)\b/i;
  const collectComposerPayload = (el, ownerForm, excludeEl = null) => {
    const empty = {
      preview: undefined,
      payload: undefined,
      hash: undefined,
      totalChars: undefined,
      truncated: false,
      attachedFiles: undefined,
      fileHashError: undefined,
      visibleFormSummary: undefined,
      hasNonEmptyMessageBox: false,
    };
    let scope = ownerForm;
    if (!scope) {
      const isBtnLike =
        el.tagName === 'BUTTON' ||
        (el.tagName === 'INPUT' && /^(submit|button|image)$/i.test(el.type || '')) ||
        (el.getAttribute('role') || '').toLowerCase() === 'button';
      if (!isBtnLike) return empty;
      const ownNorm = normLow(computeOwnLabel(el).labelOut);
      const elDoc = el.ownerDocument || document;
      let anc = sameDocComposedParent(el);
      for (let depth = 0; depth < 4 && anc && anc !== elDoc.body && anc !== elDoc.documentElement; depth++) {
        if (getContainerPeerIndex(anc).totalPeers > 32) break;
        if (sameLabelCountIn(anc, ownNorm, el) > 1) break;
        if (queryAllInContainer(anc, 'textarea, [contenteditable]:not([contenteditable="false"]), [role="textbox"], input[type="text"], input:not([type])').length > 0) {
          scope = anc;
          break;
        }
        anc = sameDocComposedParent(anc);
      }
    }
    if (!scope) return empty;
    const rawFields =
      scope.tagName === 'FORM'
        ? Array.from(scope.elements || [])
        : queryAllInContainer(scope, COMPOSER_FIELD_SEL);
    const visiblePairs = [];
    const hiddenPairs = [];
    const attachedFiles = [];
    const filePayloadParts = [];
    let fileHashError;
    const nonEmptyEntries = [];
    let hasNonEmptyMessageBox = false;
    for (const f of rawFields) {
      if (f === excludeEl) continue;
      if (!f || f.nodeType !== 1 || f.disabled) continue;
      const tag = f.tagName;
      if (tag === 'BUTTON' || tag === 'FIELDSET' || tag === 'OUTPUT') continue;
      const key = normLow(
        f.getAttribute('name') ||
          f.getAttribute('aria-label') ||
          f.getAttribute('placeholder') ||
          f.id ||
          tag.toLowerCase()
      ).slice(0, 48);
      if (tag === 'INPUT') {
        const itype = (f.getAttribute('type') || 'text').toLowerCase();
        if (itype === 'password' || /^(submit|button|image|reset)$/.test(itype)) continue;
        if (itype === 'hidden') {
          hiddenPairs.push([key, String(f.value ?? '')]);
          continue;
        }
        if (itype === 'file') {
          const fileObjs = Array.from(f.files || []);
          const tokenParts = [];
          if (fileObjs.length > 0) {
            for (const file of fileObjs) {
              const info = activeFileDigests.get(file);
              const fname = String(info?.name || file?.name || 'file').trim() || 'file';
              if (info && info.sha256) {
                attachedFiles.push(fname + ' (' + info.size + ' B, sha256:' + info.sha256.slice(0, 12) + ')');
                const tok = fname + ':' + info.size + ':' + info.sha256;
                filePayloadParts.push(tok);
                tokenParts.push(tok);
              } else {
                const reason = info?.reason || 'content hash unavailable';
                if (!fileHashError) fileHashError = 'Unable to hash attached file "' + fname + '" (' + reason + ')';
                attachedFiles.push(fname + ' (unhashable)');
                const tok = fname + ':unhashable';
                filePayloadParts.push(tok);
                tokenParts.push(tok);
              }
            }
          } else if (f.value) {
            const base = String(f.value).replace(/^.*[\\/]/, '').trim();
            if (base) {
              attachedFiles.push(base);
              const tok = base + ':no-filelist';
              filePayloadParts.push(tok);
              tokenParts.push(tok);
            }
          }
          visiblePairs.push([key || 'file', tokenParts.join(',')]);
          continue;
        }
      }
      if (isElementHidden(f)) continue;
      let val = '';
      if (tag === 'INPUT' && /^(checkbox|radio)$/i.test(f.type || '')) {
        if (!f.checked) continue;
        val = f.value || 'on';
      } else if (tag === 'SELECT') {
        const opt = f.selectedOptions && f.selectedOptions[0];
        val = (opt ? opt.textContent || opt.value : f.value) || '';
      } else if ('value' in f) {
        val = String(f.value ?? '');
      } else if (f.isContentEditable || (f.getAttribute('role') || '').toLowerCase() === 'textbox') {
        val = String(f.textContent ?? '');
      }
      visiblePairs.push([key, val]);
      const trimmed = val.trim();
      if (trimmed) {
        nonEmptyEntries.push({ key, val });
        const itype = tag === 'INPUT' ? (f.getAttribute('type') || 'text').toLowerCase() : '';
        const hints = [
          f.getAttribute('name') || '',
          f.getAttribute('aria-label') || '',
          f.getAttribute('placeholder') || '',
          f.id || '',
        ].join(' ');
        const isSearchLike = itype === 'search' || SEARCH_FIELD_RE.test(hints);
        const isEditableBox =
          tag === 'TEXTAREA' ||
          f.isContentEditable ||
          (f.getAttribute('role') || '').toLowerCase() === 'textbox';
        if (!isSearchLike && (isEditableBox || MESSAGE_FIELD_RE.test(hints))) {
          hasNonEmptyMessageBox = true;
        }
      }
    }
    if (visiblePairs.length === 0 && hiddenPairs.length === 0 && attachedFiles.length === 0) {
      return empty;
    }
    const payloadParts = [];
    for (const [k, v] of visiblePairs) payloadParts.push('v:' + k + '=' + v);
    if (filePayloadParts.length > 0) payloadParts.push('f:' + filePayloadParts.join('\u001e'));
    for (const [k, v] of hiddenPairs) payloadParts.push('h:' + k + '=' + v);
    const canonical = payloadParts.join('\u001f');
    // G63: Hash the ENTIRE untruncated payload (zero 65,536-char cutoff!), and send up to 2 MB
    // to Core (which strips raw payloads before returning snapshots to agents per G62).
    const fullHash = sha256Hex(canonical);
    const transportPayload = canonical.length <= 2 * 1024 * 1024 ? canonical : undefined;

    // G57 + G63 + G68: NEVER strip user text before colons! Preserve verbatim full message text up to
    // 16384 Unicode code points and report exact code-point count matching Rust's `.chars().count()`.
    let preview;
    let totalChars;
    let truncated = false;
    if (nonEmptyEntries.length === 1) {
      const fullVal = nonEmptyEntries[0].val;
      totalChars = countCodePoints(fullVal);
      truncated = totalChars > 16384;
      preview = truncated ? sliceCodePoints(fullVal, 16384) : fullVal;
    } else if (nonEmptyEntries.length > 1) {
      const joined = nonEmptyEntries
        .map((e) => (e.key ? e.key + ': ' + e.val : e.val))
        .join('\n');
      totalChars = countCodePoints(joined);
      truncated = totalChars > 16384;
      preview = truncated ? sliceCodePoints(joined, 16384) : joined;
    }

    const visibleFormSummary =
      nonEmptyEntries.length > 0
        ? nonEmptyEntries
            .map((e) => {
              const singleLine = e.val.replace(/\s+/g, ' ').trim();
              return e.key ? e.key + ': ' + singleLine : singleLine;
            })
            .join(' | ')
            .slice(0, 1200)
        : undefined;

    return {
      preview,
      payload: transportPayload,
      hash: fullHash,
      totalChars,
      truncated,
      attachedFiles: attachedFiles.length > 0 ? attachedFiles : undefined,
      fileHashError,
      visibleFormSummary,
      hasNonEmptyMessageBox,
    };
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
      for (const a of queryAllInContainer(container, 'a[href]')) {
        if (pairs.length >= 2) break;
        if (isElementHidden(a)) continue;
        const raw = (a.getAttribute('href') || '').trim();
        if (!raw || raw === '#' || /^javascript:/i.test(raw)) continue;
        try {
          const u = new URL(raw, baseUrlOf(a));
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

  const formatStableAndDisplayText = (stableText, nonBtnRaw) => {
    // G53 (H-26): Preserve full-row distinctiveness via a 64-bit hash when rows exceed 100 chars,
    // AND always keep any extracted prices & HH:MM times visible on both stable context and approval cards!
    let stableOut = stableText;
    if (stableText.length > 100) {
      const head = stableText.slice(0, 96).trimEnd();
      const tailTokens = extractPricesAndTimes(stableText).filter(
        (t) => !head.toLowerCase().includes(t.toLowerCase())
      );
      const tokenStr = tailTokens.length ? ' ' + tailTokens.slice(0, 4).join(' ') : '';
      stableOut = head + tokenStr + ' ~' + hashText(stableText.toLowerCase());
    }
    let displayOut = nonBtnRaw;
    if (nonBtnRaw.length > 200) {
      const head = nonBtnRaw.slice(0, 155).trimEnd();
      const tailTokens = extractPricesAndTimes(nonBtnRaw).filter(
        (t) => !head.toLowerCase().includes(t.toLowerCase())
      );
      displayOut = head + '…' + (tailTokens.length ? ' ' + tailTokens.slice(0, 5).join(' ') : '');
    }
    return { stableOut, displayOut };
  };

  const computeStableContext = (el, labelOut, formAction, resolvedHref) => {
    const ownLabelNorm = normLow(labelOut);
    const elDoc = el.ownerDocument || document;
    let bestStableFull = '';
    let bestRawFull = '';
    let bestRowHref = null;
    let stoppedByPeerCapAnc = null;
    let anc = sameDocComposedParent(el);
    for (let depth = 0; depth < 6 && anc && anc !== elDoc.body && anc !== elDoc.documentElement; depth++) {
      const pIdx = getContainerPeerIndex(anc);
      const ancTag = anc.tagName;
      // G42 + G49 (H-22): Stop climbing at giant page/link lists (> 200 peers, OR a link/nav/list
      // container with > 16 links), while ALLOWING product cards with 20+ size/color `<button>`s!
      const isLargeLinkList =
        pIdx.totalPeers > 200 ||
        (pIdx.linkPeers > 16 && (el.tagName === 'A' || ancTag === 'UL' || ancTag === 'OL' || ancTag === 'NAV' || ancTag === 'TBODY'));
      if (isLargeLinkList) {
        stoppedByPeerCapAnc = anc;
        break;
      }
      // G36 (H-9) + G39 (H-12) + G48 (H-21): Never climb into a list/grid container that holds another
      // non-equivalent visible button/link with the same label (equivalent same-form submits or same-href
      // links do NOT block climbing!).
      if (sameLabelCountIn(anc, ownLabelNorm, el) > 1) {
        break;
      }
      if (!isActionsOnlyContainer(anc)) {
        const nonBtnRaw = filteredNonButtonText(anc, 1200);
        const stableText = normalizeVolatileText(nonBtnRaw);
        const rowHref = !resolvedHref ? firstStableRowHref(anc, el) : null;
        if (stableText.length >= 2) {
          if (!bestStableFull) {
            bestStableFull = stableText;
            bestRawFull = nonBtnRaw;
            bestRowHref = rowHref;
          } else if (nonBtnRaw.length <= 420) {
            bestStableFull = stableText;
            bestRawFull = nonBtnRaw;
            if (rowHref && !bestRowHref) bestRowHref = rowHref;
          }
          const role = (anc.getAttribute('role') || '').toLowerCase();
          if (
            ancTag === 'TR' ||
            ancTag === 'LI' ||
            ancTag === 'ARTICLE' ||
            ancTag === 'SECTION' ||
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
      anc = sameDocComposedParent(anc);
    }
    // G49 (H-22): If a dense product/checkout container hit the peer cap and yielded no text,
    // recover the nearest heading + price when this control is unique in that container!
    if (!bestStableFull && stoppedByPeerCapAnc && el.tagName !== 'A') {
      if (sameLabelCountIn(stoppedByPeerCapAnc, ownLabelNorm, el) <= 1) {
        const fallbackRaw = extractHeadingAndPriceFrom(stoppedByPeerCapAnc);
        const fallbackStable = normalizeVolatileText(fallbackRaw);
        if (fallbackStable.length >= 2) {
          bestStableFull = fallbackStable;
          bestRawFull = fallbackRaw;
        }
      }
    }
    // G96: Inside a same-origin `<iframe>`, `elDoc.body` is itself a bounded sub-widget container;
    // when a control sits directly under `iframeDoc.body` with no duplicate same-label peers,
    // use the iframe body's visible non-button text so its price/context stays distinct from the parent page!
    if (!bestStableFull && elDoc !== document && elDoc.body && el.tagName !== 'A') {
      const fIdx = getContainerPeerIndex(elDoc.body);
      if (fIdx.totalPeers <= 60 && sameLabelCountIn(elDoc.body, ownLabelNorm, el) <= 1) {
        const frameRaw = filteredNonButtonText(elDoc.body, 400);
        const frameStable = normalizeVolatileText(frameRaw);
        if (frameStable.length >= 2) {
          bestStableFull = frameStable;
          bestRawFull = frameRaw;
        }
      }
    }
    const { stableOut, displayOut } = bestStableFull
      ? formatStableAndDisplayText(bestStableFull, bestRawFull)
      : { stableOut: '', displayOut: '' };
    const anchorParts = [];
    if (formAction) {
      try {
        const u = new URL(formAction);
        anchorParts.push(('action=' + u.pathname + u.search).slice(0, 90));
      } catch {}
    } else if (resolvedHref) {
      try {
        const u = new URL(resolvedHref);
        anchorParts.push(('href=' + u.pathname + u.search).slice(0, 90));
      } catch {}
    } else if (bestRowHref) {
      anchorParts.push(('item=' + bestRowHref).slice(0, 90));
    }
    const stableParts = stableOut ? [stableOut, ...anchorParts] : anchorParts;
    const fullParts = displayOut ? [displayOut, ...anchorParts] : anchorParts;
    return {
      context: stableParts.join(' | ').slice(0, 280) || undefined,
      displayContext: fullParts.join(' | ').slice(0, 320) || undefined,
    };
  };

  // G33 (H-6) + G36 (H-9) + G38 (H-11) + G40 (H-13) + G43 (H-16) + G44 (H-18) + G45 (H-17) + G47-G53:
  // Single shared label, stable/display surrounding-context, composer payload, and owning-form submit extractor!
  const computeElementMeta = (el) => {
    const { labelOut, attrMismatch } = computeOwnLabel(el);
    const elBaseUrl = baseUrlOf(el);
    let resolvedHref;
    const rawHref = el.getAttribute('href');
    if (rawHref && el.tagName.toLowerCase() === 'a') {
      try {
        const abs = new URL(rawHref, elBaseUrl).href;
        if (/^https?:\/\//i.test(abs)) {
          resolvedHref = abs;
        }
      } catch {}
    }
    const ownerForm = resolveOwningForm(el);
    const formKey = ownerForm ? getFormKey(ownerForm) : undefined;
    const submitBtn = ownerForm ? resolveDefaultSubmitControl(ownerForm) : null;
    let formAction;
    let formOwnAction;
    let formMethod;
    let formGetParams;
    let submitParam;
    let submitsForm = false;
    const inputName =
      el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.tagName === 'SELECT'
        ? el.getAttribute('name') || undefined
        : undefined;
    if (ownerForm) {
      const rawFormOwn = ownerForm.getAttribute('action');
      if (rawFormOwn) {
        try {
          formOwnAction = new URL(rawFormOwn, elBaseUrl).href;
        } catch {}
      }
      const btnType = (el.getAttribute('type') || '').toLowerCase();
      const isSubmitControl =
        (el.tagName === 'BUTTON' && btnType !== 'button' && btnType !== 'reset') ||
        (el.tagName === 'INPUT' && /^(submit|image)$/i.test(el.type));
      submitsForm = isSubmitControl;
      if (isSubmitControl) {
        const sn = el.getAttribute('name') || '';
        const sv = el.getAttribute('value') || '';
        if (sn || sv) submitParam = sn + '=' + sv;
      }
      const rawMethod =
        (isSubmitControl && el.getAttribute('formmethod')) ||
        (!isSubmitControl && submitBtn && submitBtn.getAttribute('formmethod')) ||
        ownerForm.getAttribute('method') ||
        'get';
      formMethod = String(rawMethod).trim().toLowerCase() || 'get';
      const rawAction =
        (isSubmitControl && el.getAttribute('formaction')) ||
        (!isSubmitControl && submitBtn && submitBtn.getAttribute('formaction')) ||
        rawFormOwn;
      if (rawAction) {
        try {
          formAction = new URL(rawAction, elBaseUrl).href;
        } catch {}
      }
      // G76: Collect Core-internal submittable `[name, value]` pairs for `<form method="get">`
      // (stripped by `strip_internal_snapshot_fields` before snapshots reach agents per G62).
      if (formMethod === 'get') {
        const pairs = [];
        for (const f of Array.from(ownerForm.elements || [])) {
          if (!f || f.disabled) continue;
          const fname = f.getAttribute && f.getAttribute('name');
          if (!fname) continue;
          const ftag = f.tagName;
          if (ftag === 'BUTTON') continue;
          if (ftag === 'INPUT') {
            const it = (f.getAttribute('type') || 'text').toLowerCase();
            if (it === 'password' || it === 'file' || /^(submit|button|image|reset)$/.test(it)) continue;
            if ((it === 'checkbox' || it === 'radio') && !f.checked) continue;
          }
          if (f === el && (ftag === 'INPUT' || ftag === 'TEXTAREA' || ftag === 'SELECT')) continue;
          const fval = 'value' in f ? String(f.value ?? '') : '';
          pairs.push([fname, fval.length > 4096 ? fval.slice(0, 4096) : fval]);
          if (pairs.length >= 24) break;
        }
        formGetParams = pairs;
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
    // G47 + G55 + G57 + G59: Capture live composer/form field values, attached files, hidden fields,
    // and message-box presence on button clicks AND on form text inputs (for Enter submit).
    let composerPreview;
    let composerPayload;
    let composerHash;
    let composerTotalChars;
    let composerTruncated = false;
    let attachedFiles;
    let fileHashError;
    let visibleFormSummary;
    let hasNonEmptyMessageBox = false;
    let otherFormFieldsPayload;
    let otherFormFieldsHash;
    const isButtonOrSubmit =
      el.tagName === 'BUTTON' ||
      (el.tagName === 'INPUT' && /^(submit|button|image)$/i.test(el.type || '')) ||
      (el.getAttribute('role') || '').toLowerCase() === 'button';
    if (isButtonOrSubmit) {
      const payload = collectComposerPayload(el, ownerForm, null);
      composerPreview = payload.preview;
      composerPayload = payload.payload;
      composerHash = payload.hash;
      composerTotalChars = payload.totalChars;
      composerTruncated = Boolean(payload.truncated);
      attachedFiles = payload.attachedFiles;
      fileHashError = payload.fileHashError;
      visibleFormSummary = payload.visibleFormSummary;
      hasNonEmptyMessageBox = Boolean(payload.hasNonEmptyMessageBox);
    } else if (ownerForm && (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.tagName === 'SELECT')) {
      const other = collectComposerPayload(el, ownerForm, el);
      otherFormFieldsPayload = other.payload;
      otherFormFieldsHash = other.hash;
      attachedFiles = other.attachedFiles;
      fileHashError = other.fileHashError;
      visibleFormSummary = other.visibleFormSummary;
    }
    return {
      label: labelOut,
      attrMismatch: attrMismatch || undefined,
      href: resolvedHref || rawHref || undefined,
      resolvedHref,
      formKey,
      submitParam,
      formAction: formAction || undefined,
      formOwnAction: formOwnAction && formOwnAction !== formAction ? formOwnAction : undefined,
      formMethod: formMethod || undefined,
      inputName,
      formGetParams: formGetParams && formGetParams.length > 0 ? formGetParams : undefined,
      inForm: Boolean(ownerForm) || undefined,
      submitsForm: submitsForm || undefined,
      hasNonEmptyMessageBox: hasNonEmptyMessageBox || undefined,
      isMultilineOrEditable: isMultilineOrEditable || undefined,
      formSubmitLabel,
      formSubmitContext,
      formSubmitDisplayContext,
      composerPreview,
      composerPayload,
      composerHash,
      composerTotalChars,
      composerTruncated: composerTruncated || undefined,
      attachedFiles,
      fileHashError,
      visibleFormSummary,
      otherFormFieldsPayload,
      otherFormFieldsHash,
      context: contextOut,
      displayContext: displayContext && displayContext !== contextOut ? displayContext : undefined,
    };
  };

  // Wrap main action/snapshot execution so attached File byte digests are awaited first ONLY when
  // at least one `<input type="file">` has selected files (preserving 100% sync execution otherwise).
  const executeBody = () => {
  // G33-G36 + G96: Verified DOM action mode (click / type / select / getAttribute) reusing the EXACT same
  // visibility, unique-ref (across open ShadowRoots & same-origin iframes), label, and context logic as snapshots.
  const __uabAction = typeof __BRIDGE_ACTION__ !== 'undefined' ? __BRIDGE_ACTION__ : null;
  if (__uabAction && typeof __uabAction === 'object') {
    const op = String(__uabAction.op || '');
    const q = String(__uabAction.target ?? '');
    const expectedOrigin = __uabAction.expectedOrigin ? String(__uabAction.expectedOrigin) : null;
    if (op === 'type' && expectedOrigin && location.origin.toLowerCase() !== expectedOrigin.toLowerCase()) {
      detachAllRanges();
      return { typed: false, blocked: true, code: 'VAULT_ORIGIN_MISMATCH', actualOrigin: location.origin, expectedOrigin };
    }
    const isRef = /^e\d{1,7}$/.test(q);
    if (op === 'getAttribute') {
      const attr = String(__uabAction.attribute ?? '').trim().toLowerCase();
      if (!isRef) {
        detachAllRanges();
        return { found: false, blocked: true, code: 'TARGET_NOT_A_REF', error: 'Snapshot ref required: ' + q };
      }
      const matches = queryAllAcrossAllRoots('[data-uab-ref="' + q + '"]');
      if (matches.length > 1) {
        detachAllRanges();
        return { found: false, blocked: true, code: 'AMBIGUOUS_REF', error: 'AMBIGUOUS_REF: ref ' + q + ' matched ' + matches.length + ' elements' };
      }
      const targetEl = matches[0] || null;
      detachAllRanges();
      if (!targetEl) return { found: false, error: 'Snapshot ref not found: ' + q };
      return { found: true, tag: targetEl.tagName.toLowerCase(), attribute: attr, value: targetEl.getAttribute(attr) };
    }
    let el = null;
    if (op === 'type' && __uabAction.allowSelectorForVault === true && !isRef) {
      el = document.querySelector(q);
      if (!el) {
        detachAllRanges();
        return { typed: false, error: 'Input not found: ' + q };
      }
      const r = visibleBoxOf(el);
      if (isElementHidden(el) || r.width < 2 || r.height < 2 || clippedByAncestor(r, sameDocComposedParent(el))) {
        detachAllRanges();
        return {
          typed: false,
          blocked: true,
          code: 'ELEMENT_HIDDEN',
          error: 'ELEMENT_HIDDEN: vault target ' + q + ' is not visible',
        };
      }
    } else {
      if (!isRef) {
        detachAllRanges();
        return {
          clicked: false,
          typed: false,
          selected: false,
          blocked: true,
          code: 'TARGET_NOT_A_REF',
          error: 'TARGET_NOT_A_REF: ' + op + ' requires a snapshot ref (e.g. "e0"), got ' + q,
        };
      }
      const matches = queryAllAcrossAllRoots('[data-uab-ref="' + q + '"]');
      if (matches.length === 0) {
        detachAllRanges();
        return { clicked: false, typed: false, selected: false, error: 'Snapshot ref not found: ' + q };
      }
      if (matches.length > 1) {
        detachAllRanges();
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
      const r = visibleBoxOf(el);
      if (isElementHidden(el) || r.width < 2 || r.height < 2 || clippedByAncestor(r, sameDocComposedParent(el))) {
        detachAllRanges();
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
        detachAllRanges();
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
        detachAllRanges();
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
      // G47 (H-20): Verify composer/form payload hash right before clicking "Send" so message swaps
      // between approval and click are refused in the live DOM too!
      if (__uabAction.expectedPayloadHash) {
        const obsHash = meta.composerHash || '';
        if (obsHash !== String(__uabAction.expectedPayloadHash)) {
          detachAllRanges();
          return {
            clicked: false,
            blocked: true,
            code: 'CLICK_PAYLOAD_MISMATCH',
            expectedPayloadHash: __uabAction.expectedPayloadHash,
            observedPayloadHash: obsHash,
            error: 'CLICK_PAYLOAD_MISMATCH: composer/form message text changed before click',
          };
        }
      }
      // R11 + G44 pre-click check: reject cross-origin form submissions (both formaction AND form.action)
      const clickForm = resolveOwningForm(el);
      if (clickForm) {
        const elBase = baseUrlOf(el);
        for (const rawAction of [el.getAttribute('formaction'), clickForm.getAttribute('action')]) {
          if (!rawAction) continue;
          try {
            const abs = new URL(rawAction, elBase);
            if (abs.origin !== location.origin) {
              detachAllRanges();
              return { clicked: false, blocked: true, code: 'PROVENANCE_FORM_DENIED', formAction: abs.href, error: 'Blocked cross-origin form submission to ' + abs.href };
            }
          } catch {}
        }
      }
      el.scrollIntoView({ block: 'center', inline: 'center' });
      el.click();
      detachAllRanges();
      return { clicked: true, tag: el.tagName.toLowerCase(), text: meta.label.slice(0, 80), context: meta.context };
    }
    if (op === 'type') {
      if (expectedOrigin && el.ownerDocument !== document) {
        detachAllRanges();
        return { typed: false, blocked: true, code: 'VAULT_ORIGIN_MISMATCH', error: 'Target element belongs to a different frame document' };
      }
      if (__uabAction.requirePasswordField === true) {
        const inputType = String(el.getAttribute('type') || el.type || '').trim().toLowerCase();
        if (el.tagName !== 'INPUT' || inputType !== 'password') {
          detachAllRanges();
          return {
            typed: false,
            blocked: true,
            code: 'VAULT_NOT_PASSWORD_FIELD',
            error:
              'VAULT_NOT_PASSWORD_FIELD: Blind Vault passwords can only be filled into visible <input type="password"> fields (got <' +
              String(el.tagName || '').toLowerCase() +
              (inputType ? ' type="' + inputType + '"' : '') +
              '>)',
          };
        }
      }
      // G38 (H-11) + G44 (H-18): When pressEnter submits a form, check BOTH `form.action` AND
      // `submitBtn.formaction` against `location.origin`, verify submit button label/context, and
      // call `ownerForm.requestSubmit(submitBtn)` so the browser uses the verified submit control!
      const ownerForm = __uabAction.pressEnter ? resolveOwningForm(el) : null;
      const submitBtn = ownerForm ? resolveDefaultSubmitControl(ownerForm) : null;
      if (__uabAction.pressEnter && ownerForm) {
        const elBase = baseUrlOf(el);
        const rawOwnAction = ownerForm.getAttribute('action');
        const rawBtnAction = submitBtn && submitBtn.getAttribute('formaction');
        let absAction = null;
        for (const cand of [rawBtnAction, rawOwnAction]) {
          if (!cand) continue;
          try {
            const abs = new URL(cand, elBase);
            if (!absAction) absAction = abs.href;
            if (abs.origin !== location.origin) {
              detachAllRanges();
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
            detachAllRanges();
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
            detachAllRanges();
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
      const elWin = (el.ownerDocument && el.ownerDocument.defaultView) || window;
      el.scrollIntoView({ block: 'center' });
      el.focus();
      if ('value' in el) {
        const proto = el.tagName === 'TEXTAREA' ? elWin.HTMLTextAreaElement.prototype : elWin.HTMLInputElement.prototype;
        const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
        if (setter) setter.call(el, val); else el.value = val;
      } else if (el.isContentEditable) {
        el.textContent = val;
      }
      // G118: Record vault-filled element in isolated-world Set (unforgeable by page JS) so
      // browser_screenshot always masks it, even if a page's "Show password" toggles type="text"!
      if (expectedOrigin) {
        try {
          if (!(globalThis.__uabVaultEls instanceof Set)) {
            globalThis.__uabVaultEls = new Set();
          }
          globalThis.__uabVaultEls.add(el);
        } catch {}
      }
      el.dispatchEvent(new elWin.Event('input', { bubbles: true, composed: true }));
      el.dispatchEvent(new elWin.Event('change', { bubbles: true, composed: true }));
      if (__uabAction.pressEnter) {
        el.dispatchEvent(new elWin.KeyboardEvent('keydown', { key: 'Enter', code: 'Enter', bubbles: true, composed: true }));
        el.dispatchEvent(new elWin.KeyboardEvent('keyup', { key: 'Enter', code: 'Enter', bubbles: true, composed: true }));
        if (ownerForm && typeof ownerForm.requestSubmit === 'function') {
          if (submitBtn && submitBtn.form === ownerForm) {
            ownerForm.requestSubmit(submitBtn);
          } else {
            ownerForm.requestSubmit();
          }
        }
      }
      detachAllRanges();
      return { typed: true, tag: el.tagName.toLowerCase(), length: val.length };
    }
    if (op === 'select') {
      if (el.tagName !== 'SELECT') {
        detachAllRanges();
        return { selected: false, error: 'Select snapshot ref not found: ' + q };
      }
      const val = String(__uabAction.value ?? '');
      const opt = Array.from(el.options).find((o) => o.value === val || o.text.trim() === val);
      if (!opt) {
        detachAllRanges();
        return { selected: false, error: 'Option not found: ' + val };
      }
      const elWin = (el.ownerDocument && el.ownerDocument.defaultView) || window;
      el.value = opt.value;
      el.dispatchEvent(new elWin.Event('input', { bubbles: true, composed: true }));
      el.dispatchEvent(new elWin.Event('change', { bubbles: true, composed: true }));
      detachAllRanges();
      return { selected: true, value: opt.value, label: opt.text.trim() };
    }
    detachAllRanges();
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
  // G74: Explicit pagination parameters with safe bounds & defaults.
  const textOffset =
    __uabSnapOpts && typeof __uabSnapOpts.textOffset === 'number' && __uabSnapOpts.textOffset > 0
      ? Math.floor(__uabSnapOpts.textOffset)
      : 0;
  const textLimitRaw =
    __uabSnapOpts && typeof __uabSnapOpts.textLimit === 'number' && __uabSnapOpts.textLimit > 0
      ? Math.floor(__uabSnapOpts.textLimit)
      : 2500;
  const textLimit = Math.max(100, Math.min(12000, textLimitRaw));
  const elementOffset =
    __uabSnapOpts && typeof __uabSnapOpts.elementOffset === 'number' && __uabSnapOpts.elementOffset > 0
      ? Math.floor(__uabSnapOpts.elementOffset)
      : 0;
  const elementLimitRaw =
    __uabSnapOpts && typeof __uabSnapOpts.elementLimit === 'number' && __uabSnapOpts.elementLimit > 0
      ? Math.floor(__uabSnapOpts.elementLimit)
      : 120;
  const elementLimit = Math.max(1, Math.min(200, elementLimitRaw));

  const items = [];
  const linkSet = new Set();
  let nextRefId = refStart;
  let elementsTruncated = false;
  let elementsTotal = null;

  const pushElementItem = (el, ref, rect) => {
    const meta = computeElementMeta(el);
    if (meta.resolvedHref) linkSet.add(meta.resolvedHref);
    const pt = viewportCoordsOf(el, rect);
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
      resolvedHref: meta.resolvedHref,
      formKey: meta.formKey,
      submitParam: meta.submitParam,
      formAction: meta.formAction,
      formOwnAction: meta.formOwnAction,
      formMethod: meta.formMethod,
      inputName: meta.inputName,
      formGetParams: meta.formGetParams,
      inForm: meta.inForm,
      submitsForm: meta.submitsForm,
      hasNonEmptyMessageBox: meta.hasNonEmptyMessageBox,
      isMultilineOrEditable: meta.isMultilineOrEditable,
      formSubmitLabel: meta.formSubmitLabel,
      formSubmitContext: meta.formSubmitContext,
      formSubmitDisplayContext: meta.formSubmitDisplayContext,
      composerPreview: meta.composerPreview,
      composerPayload: meta.composerPayload,
      composerHash: meta.composerHash,
      composerTotalChars: meta.composerTotalChars,
      composerTruncated: meta.composerTruncated,
      attachedFiles: meta.attachedFiles,
      fileHashError: meta.fileHashError,
      visibleFormSummary: meta.visibleFormSummary,
      otherFormFieldsPayload: meta.otherFormFieldsPayload,
      otherFormFieldsHash: meta.otherFormFieldsHash,
      x: pt.x,
      y: pt.y,
    });
  };

  if (preserveRefs) {
    const refNodes = queryAllAcrossAllRoots('[data-uab-ref]');
    const refCounts = new Map();
    for (const n of refNodes) {
      const r = n.getAttribute('data-uab-ref') || '';
      if (/^e\d{1,7}$/.test(r)) {
        refCounts.set(r, (refCounts.get(r) || 0) + 1);
      }
    }
    for (const el of refNodes) {
      if (items.length >= 500) {
        elementsTruncated = true;
        break;
      }
      const ref = el.getAttribute('data-uab-ref') || '';
      if (!/^e\d{1,7}$/.test(ref) || refCounts.get(ref) !== 1) continue;
      if (isElementHidden(el)) continue;
      const rect = visibleBoxOf(el);
      if (rect.width < 2 || rect.height < 2) continue;
      if (clippedByAncestor(rect, sameDocComposedParent(el))) continue;
      pushElementItem(el, ref, rect);
    }
    if (!elementsTruncated) elementsTotal = items.length;
  } else {
    queryAllAcrossAllRoots('[data-uab-ref]').forEach((n) => n.removeAttribute('data-uab-ref'));
    let nodes;
    if (!hasDeepRoots) {
      nodes = Array.from(document.querySelectorAll(sel));
    } else {
      nodes = [];
      if (document.body) {
        walkComposed(
          document.body,
          {
            onElement: (el) => {
              if (el.matches && el.matches(sel)) nodes.push(el);
            },
          },
          { includeFrames: true }
        );
      }
    }
    let visibleSeen = 0;
    let count = 0;
    for (const el of nodes) {
      if (isElementHidden(el)) continue;
      const rect = visibleBoxOf(el);
      if (rect.width < 2 || rect.height < 2) continue;
      if (clippedByAncestor(rect, sameDocComposedParent(el))) continue;
      if (visibleSeen < elementOffset) {
        visibleSeen++;
        continue;
      }
      if (count >= elementLimit) {
        elementsTruncated = true;
        break;
      }
      const ref = 'e' + (refStart + count);
      count++;
      visibleSeen++;
      el.setAttribute('data-uab-ref', ref);
      pushElementItem(el, ref, rect);
    }
    nextRefId = refStart + count;
    if (!elementsTruncated) {
      elementsTotal = visibleSeen;
    }
  }

  const visibleChunks = [];
  let hiddenNodesStripped = 0;
  let visibleLen = 0;
  let stoppedTextEarly = false;
  // G74: Walk far enough past `textOffset + textLimit` to know exact `textTruncated` without O(full-DOM) slowdown.
  const textStopThreshold = textOffset + textLimit + 200;
  if (document.body) {
    const consumeTextNode = (tNode) => {
      const txt = (tNode.nodeValue || '').replace(/\s+/g, ' ').trim();
      if (!txt) return;
      if (isTextNodeHidden(tNode)) {
        hiddenNodesStripped++;
        return;
      }
      visibleChunks.push(txt);
      visibleLen += txt.length + 1;
      if (visibleLen > textStopThreshold) {
        stoppedTextEarly = true;
        return false;
      }
    };
    if (!hasDeepRoots) {
      const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
      let tNode;
      while ((tNode = walker.nextNode())) {
        if (consumeTextNode(tNode) === false) break;
      }
    } else {
      walkComposed(document.body, { onText: consumeTextNode }, { includeFrames: true });
    }
  }
  detachAllRanges();
  const fullJoined = visibleChunks.join(' ').replace(/\s+/g, ' ').trim();
  const textPreview = fullJoined.slice(textOffset, textOffset + textLimit);
  const textTruncated = stoppedTextEarly || fullJoined.length > textOffset + textLimit;
  const nextTextOffset = textTruncated ? textOffset + textPreview.length : null;
  const textTotalChars = stoppedTextEarly ? null : fullJoined.length;
  const nextElementOffset = elementsTruncated ? elementOffset + items.length : null;
  return {
    url: location.href,
    title: document.title,
    elementCount: items.length,
    nextRefId,
    elements: items,
    links: Array.from(linkSet),
    crossOriginFrames: crossOriginFrames.length > 0 ? crossOriginFrames : undefined,
    hiddenNodesStripped,
    textPreview,
    truncated: Boolean(textTruncated || elementsTruncated),
    textOffset,
    textLimit,
    textReturnedChars: textPreview.length,
    textTruncated,
    nextTextOffset,
    textTotalChars,
    elementOffset,
    elementLimit,
    elementsTruncated,
    nextElementOffset,
    elementsTotal,
  };
  }; // end executeBody

  const attachedFileObjs = collectAttachedFileObjects();
  if (attachedFileObjs.length > 0) {
    return computeFileDigestsAsync(attachedFileObjs).then((digestMap) => {
      activeFileDigests = digestMap;
      return executeBody();
    });
  }
  return executeBody();
})();
