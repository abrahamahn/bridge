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

  const sel = 'a[href], button, input, textarea, select, [role="button"], [role="link"], [role="textbox"], [contenteditable="true"]';
  const urlish = /(https?:|www\.|[a-z0-9-]+\.(com|net|org|io|dev|app|example|ai|co|kr|xyz|me|info)\b|\d+\.\d+\.\d+\.\d+)/i;

  // G33 (H-6) + G36 (H-9): Single shared label & surrounding-context extractor used verbatim for BOTH
  // snapshots AND pre-action verification (click / type / select) so unchanged inputs, checkboxes,
  // radios, image buttons, and icon buttons ALWAYS match, while duplicate-label rows stay distinct!
  const computeElementMeta = (el) => {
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
    let formAction;
    if ((el.tagName === 'BUTTON' || (el.tagName === 'INPUT' && /^(submit|image)$/i.test(el.type))) && el.form) {
      const rawAction = el.getAttribute('formaction') || el.form.getAttribute('action');
      if (rawAction) {
        try {
          formAction = new URL(rawAction, location.href).href;
        } catch {}
      }
    }
    // G36 (H-9): Compute surrounding row/card/form context (strictly R1-filtered visible text + action/href)
    // so two identical-label buttons (e.g. "Buy now" for Item A vs Item B) produce distinct context fingerprints!
    const normLow = (s) => String(s || '').replace(/\s+/g, ' ').trim().toLowerCase();
    const selfNorm = normLow(visibleLabel || labelOut);
    let ctxText = '';
    let anc = el.parentElement;
    for (let depth = 0; depth < 4 && anc && anc !== document.body && anc !== document.documentElement; depth++) {
      const candidate = filteredText(anc).replace(/\s+/g, ' ').trim();
      const candNorm = normLow(candidate);
      if (candNorm && candNorm !== selfNorm) {
        ctxText = candidate.slice(0, 120);
        break;
      }
      anc = anc.parentElement;
    }
    const ctxParts = [];
    if (ctxText) ctxParts.push(ctxText);
    if (formAction) {
      try {
        const u = new URL(formAction);
        ctxParts.push('action=' + u.pathname + u.search);
      } catch {}
    } else if (resolvedHref) {
      try {
        const u = new URL(resolvedHref);
        ctxParts.push('href=' + u.pathname + u.search);
      } catch {}
    }
    const contextOut = ctxParts.join(' | ').slice(0, 180) || undefined;
    return {
      label: labelOut,
      attrMismatch: attrMismatch || undefined,
      href: resolvedHref || rawHref || undefined,
      resolvedHref,
      formAction: formAction || undefined,
      context: contextOut,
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
        if (el.form) el.form.requestSubmit?.();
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

  // G34 (H-7): Remove ALL stale data-uab-ref attributes BEFORE assigning fresh refs so hidden elements
  // can never retain old refs and collide with newly visible elements!
  document.querySelectorAll('[data-uab-ref]').forEach((n) => n.removeAttribute('data-uab-ref'));

  const nodes = Array.from(document.querySelectorAll(sel));
  const items = [];
  const linkSet = new Set();
  let idx = 0;
  for (const el of nodes) {
    if (idx >= 120) break;
    if (isElementHidden(el)) continue;
    const rect = el.getBoundingClientRect();
    if (rect.width < 2 || rect.height < 2) continue;
    if (clippedByAncestor(rect, el.parentElement)) continue;
    const ref = 'e' + idx++;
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
      attrMismatch: meta.attrMismatch,
      href: meta.href,
      formAction: meta.formAction,
      x: Math.round(rect.x + rect.width / 2),
      y: Math.round(rect.y + rect.height / 2),
    });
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
    elements: items,
    links: Array.from(linkSet),
    hiddenNodesStripped,
    textPreview,
  };
})();
