// Browser-side sanitized Markdown renderer for Bridge Control Center.
// Uses locally bundled markdown-it + DOMPurify (no CDN).
// Untrusted agent/relay/page text is rendered with raw HTML disabled,
// strict URI scheme allowlist (http/https/mailto only), safe link attributes,
// scrollable tables, copyable code blocks, and copyable local file-path chips.

const ALLOWED_SCHEMES = /^(?:https?:|mailto:)/i;

const LOCAL_PATH_RE =
  /([A-Za-z]:\\(?:[^\s`'"<>|)\]},;]+\\)*[^\s`'"<>|)\]},;]+|(?:\/mnt\/[a-z]|\/home|\/Users)\/[^\s`'"<>|)\]},;]+)/g;

function escapeAttr(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function getMarkdownIt(win) {
  const scope = win || globalThis;
  const MarkdownIt = scope.markdownit || scope.MarkdownIt;
  if (!MarkdownIt) return null;
  const md = MarkdownIt({
    html: false, // NEVER render raw HTML from untrusted messages
    linkify: true,
    breaks: true,
    typographer: false,
  });
  // Strictly allow only http:, https:, mailto: schemes in markdown links
  md.validateLink = (url) => ALLOWED_SCHEMES.test(String(url || '').trim());
  return md;
}

function getPurifier(win) {
  const scope = win || globalThis;
  if (scope.DOMPurify && typeof scope.DOMPurify.sanitize === 'function') {
    return scope.DOMPurify;
  }
  return null;
}

/**
 * Renders untrusted markdown text into strictly sanitized HTML.
 * Works both in the browser (using window.markdownit & window.DOMPurify)
 * and in Node/Vitest (passing a jsdom window + factory instances).
 */
export function renderSafeMarkdown(rawText, opts = {}) {
  const text = String(rawText ?? '');
  const win = opts.window || (typeof window !== 'undefined' ? window : globalThis);
  const md = opts.md || getMarkdownIt(win);
  const purify = opts.purify || getPurifier(win);

  if (!md || !purify) {
    // Safe fallback if vendor scripts somehow fail to load: pure escaped text
    return `<p>${escapeAttr(text).replace(/\n/g, '<br />')}</p>`;
  }

  const rawHtml = md.render(text);
  const cleanHtml = purify.sanitize(rawHtml, {
    USE_PROFILES: { html: true },
    ALLOW_DATA_ATTR: false,
    ALLOW_UNKNOWN_PROTOCOLS: false,
    ALLOWED_URI_REGEXP: ALLOWED_SCHEMES,
    FORBID_TAGS: [
      'script',
      'style',
      'iframe',
      'object',
      'embed',
      'form',
      'input',
      'textarea',
      'button',
      'select',
      'meta',
      'link',
      'base',
      'svg',
      'math',
      'img',
    ],
    FORBID_ATTR: [
      'style',
      'onerror',
      'onload',
      'onclick',
      'onmouseover',
      'onfocus',
      'srcdoc',
    ],
  });

  // Post-process in an inert template/DOM container to:
  // 1) Enforce safe link attributes (target=_blank, rel=noopener noreferrer, title=real URL)
  // 2) Wrap tables for horizontal scrolling
  // 3) Add copy button chrome to fenced code blocks
  // 4) Turn local file paths into copyable chips
  const doc = win.document;
  if (!doc) return cleanHtml;

  const tpl = doc.createElement('template');
  tpl.innerHTML = cleanHtml;
  const root = tpl.content;

  // 1. Links: verify protocol + force target/rel/title + U6 inline host chip when link text differs from URL host
  root.querySelectorAll('a').forEach((a) => {
    const href = (a.getAttribute('href') || '').trim();
    if (!ALLOWED_SCHEMES.test(href)) {
      const span = doc.createElement('span');
      span.textContent = a.textContent || href;
      a.replaceWith(span);
      return;
    }
    a.setAttribute('target', '_blank');
    a.setAttribute('rel', 'noopener noreferrer');
    a.setAttribute('title', href);
    if (/^https?:/i.test(href)) {
      try {
        const parsed = new URL(href);
        const host = parsed.host.toLowerCase();
        const visibleText = (a.textContent || '').trim().toLowerCase();
        if (host && visibleText && !visibleText.includes(host) && !visibleText.includes(parsed.hostname.toLowerCase())) {
          const hostChip = doc.createElement('span');
          hostChip.className = 'link-host-chip';
          hostChip.textContent = host;
          hostChip.title = `Destination host: ${host}`;
          a.insertAdjacentElement('afterend', hostChip);
        }
      } catch {
        // ignore unparseable URL
      }
    }
  });

  // 2. Wrap tables in scrollable containers
  root.querySelectorAll('table').forEach((table) => {
    const wrap = doc.createElement('div');
    wrap.className = 'md-table-wrap';
    table.parentNode.insertBefore(wrap, table);
    wrap.appendChild(table);
  });

  // 3. Enhance <pre><code> blocks with header + Copy button
  root.querySelectorAll('pre').forEach((pre) => {
    const code = pre.querySelector('code');
    const langMatch = (code?.className || '').match(/language-([a-z0-9_+-]+)/i);
    const lang = langMatch ? langMatch[1] : 'code';

    const box = doc.createElement('div');
    box.className = 'md-code-box';

    const bar = doc.createElement('div');
    bar.className = 'md-code-bar';

    const langEl = doc.createElement('span');
    langEl.className = 'md-code-lang';
    langEl.textContent = lang;

    const btn = doc.createElement('button');
    btn.type = 'button';
    btn.className = 'btn btn-xs md-copy-code';
    btn.textContent = 'Copy';

    bar.appendChild(langEl);
    bar.appendChild(btn);

    pre.parentNode.insertBefore(box, pre);
    box.appendChild(bar);
    box.appendChild(pre);
  });

  // 4. Convert inline <code> containing ONLY a local file path into copyable path chips,
  // and detect bare local file paths inside text nodes (skipping <pre>, <code>, <a>)
  root.querySelectorAll('code').forEach((code) => {
    if (code.closest('pre')) return;
    const txt = (code.textContent || '').trim();
    LOCAL_PATH_RE.lastIndex = 0;
    const m = LOCAL_PATH_RE.exec(txt);
    if (m && m[0] === txt) {
      const chip = doc.createElement('button');
      chip.type = 'button';
      chip.className = 'path-chip';
      chip.dataset.copyPath = txt;
      chip.title = `Copy path: ${txt}`;
      chip.textContent = txt;
      code.replaceWith(chip);
    }
  });

  const walker = doc.createTreeWalker(root, win.NodeFilter.SHOW_TEXT);
  const textNodes = [];
  let current;
  while ((current = walker.nextNode())) {
    const parent = current.parentElement;
    if (!parent || parent.closest('pre, code, a, button')) continue;
    LOCAL_PATH_RE.lastIndex = 0;
    if (LOCAL_PATH_RE.test(current.nodeValue || '')) {
      textNodes.push(current);
    }
  }

  for (const node of textNodes) {
    const val = node.nodeValue || '';
    LOCAL_PATH_RE.lastIndex = 0;
    const frag = doc.createDocumentFragment();
    let lastIdx = 0;
    let match;
    while ((match = LOCAL_PATH_RE.exec(val))) {
      const pathStr = match[0].replace(/[.,:;!?)]+$/, '');
      if (match.index > lastIdx) {
        frag.appendChild(doc.createTextNode(val.slice(lastIdx, match.index)));
      }
      const chip = doc.createElement('button');
      chip.type = 'button';
      chip.className = 'path-chip';
      chip.dataset.copyPath = pathStr;
      chip.title = `Copy path: ${pathStr}`;
      chip.textContent = pathStr;
      frag.appendChild(chip);
      lastIdx = match.index + pathStr.length;
    }
    if (lastIdx < val.length) {
      frag.appendChild(doc.createTextNode(val.slice(lastIdx)));
    }
    node.parentNode.replaceChild(frag, node);
  }

  const out = doc.createElement('div');
  out.appendChild(root);
  return out.innerHTML;
}
