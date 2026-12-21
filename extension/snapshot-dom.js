// Bridge extension: page snapshot (R1 + R12 hardened, rev 3).
// Injected via chrome.scripting.executeScript({ files: ['snapshot-dom.js'] }) or CDP Runtime.evaluate,
// and embedded verbatim by uab-browser (single source of truth).
// Defenses:
//  1. Hidden elements: display:none, visibility:hidden, opacity < 0.05, aria-hidden="true", hidden attr,
//     content-visibility:hidden, clip-path inset(50|100%)/circle(0), clip:rect(0 0 0 0), |text-indent| > 500px,
//     inside a closed <details> (except its <summary>), font-size < 4px, zero-size/overflow:hidden collapsed.
//  2. Off-screen: negative coords or absolute/fixed positioned far right/bottom (left > 5000px) or margin-left > 5000px.
//  3. Low contrast: RGB channel distance < 24 OR WCAG luminance contrast ratio < 1.35 (catches same-tone bg images).
//  4. Labels (rev 3): visible text first; short aria-label (<= 40 chars) wins when it contains visible text OR visible
//     text is icon-only ("×", "⋮"); attribute-only labels only when <= 40 chars; attribute-derived labels containing a
//     URL, domain, or IP are replaced with "[attribute label with URL withheld]"; attrMismatch flagged on disagreement.
(() => {
  const parseColor = (raw) => {
    if (!raw) return null;
    const m = String(raw).match(/rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)(?:\s*,\s*([0-9.]+))?\s*\)/i);
    if (!m) return null;
    return { r: Number(m[1]), g: Number(m[2]), b: Number(m[3]), a: m[4] === undefined ? 1 : Number(m[4]) };
  };
  const effectiveBg = (el) => {
    let cur = el;
    while (cur && cur.nodeType === 1) {
      const bg = parseColor(window.getComputedStyle(cur).backgroundColor);
      if (bg && bg.a > 0.1) return bg;
      cur = cur.parentElement;
    }
    return { r: 255, g: 255, b: 255, a: 1 };
  };
  const isElementHidden = (el) => {
    if (!el || el.nodeType !== 1) return true;
    const tag = el.tagName;
    if (tag === 'SCRIPT' || tag === 'STYLE' || tag === 'NOSCRIPT' || tag === 'TEMPLATE') return true;
    let cur = el;
    while (cur && cur.nodeType === 1) {
      if (cur.hasAttribute('hidden') || cur.getAttribute('aria-hidden') === 'true') return true;
      const st = window.getComputedStyle(cur);
      if (st.display === 'none' || st.visibility === 'hidden') return true;
      const op = parseFloat(st.opacity);
      if (!Number.isNaN(op) && op < 0.05) return true;
      if (st.contentVisibility === 'hidden') return true;
      const cp = String(st.clipPath || '');
      if (/inset\(\s*(50|100)%/.test(cp) || /circle\(\s*0/.test(cp)) return true;
      const clip = String(st.clip || '');
      if (/rect\(\s*0(px)?[ ,]+0(px)?[ ,]+0(px)?[ ,]+0(px)?\s*\)/.test(clip)) return true;
      const ti = parseFloat(st.textIndent);
      if (!Number.isNaN(ti) && Math.abs(ti) > 500) return true;
      if (cur.tagName === 'DETAILS' && !cur.open && !(el.closest && el.closest('summary'))) return true;
      const fs = parseFloat(st.fontSize);
      if (!Number.isNaN(fs) && fs < 4) return true;
      const rect = cur.getBoundingClientRect ? cur.getBoundingClientRect() : { width: 10, height: 10, left: 0, top: 0, right: 10, bottom: 10 };
      if (cur !== document.body && cur !== document.documentElement) {
        if (rect.width < 1 || rect.height < 1) return true;
        if (st.overflow === 'hidden' && (parseFloat(st.width) < 2 || parseFloat(st.height) < 2)) return true;
        if (rect.right < -2 || rect.bottom < -2 || rect.left < -900 || rect.top < -900) return true;
        const docH = Math.max(document.documentElement.scrollHeight || 0, window.innerHeight || 0);
        if (/absolute|fixed/.test(st.position) && (rect.left > 5000 || rect.top > Math.max(docH, 20000) - 2)) return true;
        if (parseFloat(st.left) > 5000 || parseFloat(st.marginLeft) > 5000) return true;
      }
      cur = cur.parentElement;
    }
    const st = window.getComputedStyle(el);
    const fg = parseColor(st.color);
    if (fg) {
      if (fg.a < 0.08) return true;
      const bg = effectiveBg(el);
      const dist = Math.abs(fg.r - bg.r) + Math.abs(fg.g - bg.g) + Math.abs(fg.b - bg.b);
      if (dist < 24) return true;
      const lum = (c) => {
        const f = (v) => {
          v /= 255;
          return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4);
        };
        return 0.2126 * f(c.r) + 0.7152 * f(c.g) + 0.0722 * f(c.b);
      };
      const L1 = lum(fg);
      const L2 = lum(bg);
      const ratio = (Math.max(L1, L2) + 0.05) / (Math.min(L1, L2) + 0.05);
      if (ratio < 1.35) return true;
    }
    return false;
  };

  const getVisibleText = (el) => {
    if (typeof el.innerText === 'string') return el.innerText;
    const chunks = [];
    const w = document.createTreeWalker(el, NodeFilter.SHOW_TEXT);
    let n;
    while ((n = w.nextNode())) {
      if (!isElementHidden(n.parentElement)) chunks.push(n.nodeValue || '');
    }
    return chunks.join(' ');
  };

  const sel = 'a[href], button, input, textarea, select, [role="button"], [role="link"], [role="textbox"], [contenteditable="true"]';
  const nodes = Array.from(document.querySelectorAll(sel));
  const items = [];
  const linkSet = new Set();
  const urlish = /(https?:|www\.|[a-z0-9-]+\.(com|net|org|io|dev|app|example|ai|co|kr|xyz|me|info)\b|\d+\.\d+\.\d+\.\d+)/i;
  let idx = 0;
  for (const el of nodes) {
    if (idx >= 120) break;
    if (isElementHidden(el)) continue;
    const rect = el.getBoundingClientRect();
    if (rect.width < 2 || rect.height < 2) continue;
    const ref = 'e' + idx++;
    el.setAttribute('data-uab-ref', ref);
    const visibleLabel = (
      (el.tagName === 'INPUT' && /^(submit|button|reset)$/i.test(el.type) ? el.value : getVisibleText(el)) ||
      ''
    ).trim().replace(/\s+/g, ' ');
    const attrLabel = (
      el.getAttribute('aria-label') ||
      el.getAttribute('placeholder') ||
      el.getAttribute('title') ||
      el.getAttribute('alt') ||
      el.getAttribute('name') ||
      ''
    ).trim().replace(/\s+/g, ' ');
    const shortAttr = attrLabel.length <= 40;
    const ariaShort = (el.getAttribute('aria-label') || '').trim().replace(/\s+/g, ' ');
    const iconOnly = visibleLabel.length <= 2 || !/[\p{L}\p{N}]{2,}/u.test(visibleLabel);
    const label = (
      visibleLabel && ariaShort && ariaShort.length <= 40 && (iconOnly || ariaShort.toLowerCase().includes(visibleLabel.toLowerCase()))
        ? ariaShort
        : visibleLabel || (shortAttr ? attrLabel : '[long attribute label withheld]')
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
          linkSet.add(abs);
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
    items.push({
      ref,
      tag: el.tagName.toLowerCase(),
      type: el.getAttribute('type') || undefined,
      role: el.getAttribute('role') || undefined,
      label: labelOut,
      attrMismatch: attrMismatch || undefined,
      href: resolvedHref || rawHref || undefined,
      formAction: formAction || undefined,
      x: Math.round(rect.x + rect.width / 2),
      y: Math.round(rect.y + rect.height / 2),
    });
  }

  const visibleChunks = [];
  let hiddenNodesStripped = 0;
  if (document.body) {
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    let tNode;
    while ((tNode = walker.nextNode())) {
      const txt = (tNode.nodeValue || '').replace(/\s+/g, ' ').trim();
      if (!txt) continue;
      if (isElementHidden(tNode.parentElement)) {
        hiddenNodesStripped++;
        continue;
      }
      visibleChunks.push(txt);
    }
  }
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
