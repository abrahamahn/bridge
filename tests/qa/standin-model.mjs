#!/usr/bin/env node
// Scriptable Loopback-Only OpenAI-Compatible Stand-In Model Server (QA Only)
//
// Endpoints (loopback 127.0.0.1 ONLY):
//   GET  /v1/models             -> returns [{ id: "standin-local" }]
//   POST /v1/chat/completions   -> consumes next queued reply (or returns default text when empty)
//   POST /api/script            -> enqueues replies: { replies: [...] } or [...]
//                                  Each reply may specify:
//                                    - text / content: string
//                                    - tool_calls / toolCalls: [{ id?, name, arguments }] or OpenAI shape
//                                    - usage: { prompt_tokens, completion_tokens, total_tokens }
//                                    - status: number (HTTP error status, e.g. 500/429)
//                                    - body: string | object (raw response body for error status)
//                                    - delayMs: number (artificial latency before responding)
//                                    - malformedJson: true (returns truncated/invalid JSON)
//                                    - abortMidStream: true (sends partial body then destroys socket)
//                                    - resolveFromLastTool: true (resolves {{tabId}}, {{searchRef}},
//                                      {{linkRef}}, {{nextTextOffset}}, {{pageTitle}} placeholders
//                                      inside tool_calls/text from the latest tool result message)
//   GET  /api/requests          -> returns { count, requests: [{ at, path, headers, body }] }
//   POST /api/reset             -> clears both script queue and recorded requests
//   GET  /api/health            -> returns { ok: true, queued, recorded }
//
// Usage:
//   node tests/qa/standin-model.mjs [--port 4992]

import http from 'node:http';

function extractLastToolJson(messages) {
  if (!Array.isArray(messages)) return null;
  for (let i = messages.length - 1; i >= 0; i--) {
    const c = String(messages[i]?.content || '');
    const first = c.indexOf('{');
    const last = c.lastIndexOf('}');
    if (first >= 0 && last > first) {
      try {
        return JSON.parse(c.slice(first, last + 1));
      } catch {
        // try inner JSON after tool header
      }
    }
  }
  return null;
}

function extractPlaceholders(messages) {
  let tabId = '';
  let searchRef = '';
  let linkRef = '';
  let nextTextOffset = 0;
  let pageTitle = '';
  let pageUrl = '';
  let textSnippet = '';
  if (Array.isArray(messages)) {
    for (const m of messages) {
      const c = String(m?.content || '');
      // Find any tabId from earlier browser_open_tab result (keys may be alphabetically sorted: {"active":true,"id":"..."})
      const tm =
        c.match(/"tab"\s*:\s*\{[^}]*"id"\s*:\s*"([^"]+)"/) ||
        c.match(/"tabId"\s*:\s*"([^"]+)"/);
      if (tm) tabId = tm[1];
    }
    const lastJson = extractLastToolJson(messages);
    if (lastJson && typeof lastJson === 'object') {
      if (lastJson.tab?.id) tabId = String(lastJson.tab.id);
      if (typeof lastJson.title === 'string') pageTitle = lastJson.title;
      if (typeof lastJson.url === 'string') pageUrl = lastJson.url;
      if (typeof lastJson.textPreview === 'string') {
        textSnippet = lastJson.textPreview.replace(/\s+/g, ' ').trim().slice(0, 140);
      }
      if (typeof lastJson.nextTextOffset === 'number') {
        nextTextOffset = lastJson.nextTextOffset;
      }
      if (Array.isArray(lastJson.elements)) {
        const sEl =
          lastJson.elements.find(
            (e) =>
              e.tag === 'input' &&
              (e.type === 'search' || /search|검색|찾기|query/i.test(String(e.label || ''))),
          ) || lastJson.elements.find((e) => e.tag === 'input' && (!e.type || e.type === 'text'));
        if (sEl?.ref) searchRef = String(sEl.ref);

        const lEl = lastJson.elements.find(
          (e) =>
            e.tag === 'a' &&
            typeof e.href === 'string' &&
            /^https?:\/\//i.test(e.href) &&
            !e.href.includes('#') &&
            String(e.label || '').trim().length >= 3,
        );
        if (lEl?.ref) linkRef = String(lEl.ref);
      }
    } else {
      // Fallback regex extraction if a snapshot was truncated
      const lastContent = String(messages[messages.length - 1]?.content || '');
      const offM = lastContent.match(/"nextTextOffset"\s*:\s*(\d+)/);
      if (offM) nextTextOffset = Number(offM[1]);
      const titleM = lastContent.match(/"title"\s*:\s*"([^"]+)"/);
      if (titleM) pageTitle = titleM[1];
      const searchM = lastContent.match(/\{"[^}]*"ref"\s*:\s*"(e\d+)"[^}]*"tag"\s*:\s*"input"[^}]*"type"\s*:\s*"search"/);
      if (searchM) searchRef = searchM[1];
    }
  }
  return { tabId, searchRef, linkRef, nextTextOffset, pageTitle, pageUrl, textSnippet };
}

function applyPlaceholders(val, vars) {
  if (typeof val === 'string') {
    if (val === '{{nextTextOffset}}') return vars.nextTextOffset || 2500;
    return val
      .replace(/\{\{tabId\}\}/g, vars.tabId)
      .replace(/\{\{searchRef\}\}/g, vars.searchRef)
      .replace(/\{\{linkRef\}\}/g, vars.linkRef)
      .replace(/\{\{nextTextOffset\}\}/g, String(vars.nextTextOffset || 2500))
      .replace(/\{\{pageTitle\}\}/g, vars.pageTitle)
      .replace(/\{\{pageUrl\}\}/g, vars.pageUrl)
      .replace(/\{\{textSnippet\}\}/g, vars.textSnippet);
  }
  if (Array.isArray(val)) return val.map((x) => applyPlaceholders(x, vars));
  if (val && typeof val === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(val)) {
      out[k] = applyPlaceholders(v, vars);
    }
    return out;
  }
  return val;
}

function normalizeToolCalls(rawCalls, vars, resolve) {
  if (!Array.isArray(rawCalls) || rawCalls.length === 0) return undefined;
  return rawCalls.map((tc, idx) => {
    const fnObj = tc.function || { name: tc.name, arguments: tc.arguments };
    let args = fnObj.arguments ?? {};
    if (resolve) {
      if (typeof args === 'string') {
        try {
          args = applyPlaceholders(JSON.parse(args), vars);
        } catch {
          args = applyPlaceholders(args, vars);
        }
      } else {
        args = applyPlaceholders(args, vars);
      }
    }
    return {
      id: tc.id || `call_standin_${Date.now()}_${idx}`,
      type: 'function',
      function: {
        name: String(fnObj.name || ''),
        arguments: typeof args === 'string' ? args : JSON.stringify(args),
      },
    };
  });
}

export function createStandinModelServer() {
  const queue = [];
  const requests = [];

  const server = http.createServer((req, res) => {
    const urlPath = (req.url || '/').split('?')[0];

    if (req.method === 'GET' && urlPath === '/api/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          ok: true,
          service: 'bridge-qa-standin',
          queued: queue.length,
          recorded: requests.length,
        }),
      );
      return;
    }

    if (req.method === 'GET' && urlPath === '/v1/models') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          object: 'list',
          data: [{ id: 'standin-local', object: 'model', owned_by: 'bridge-qa' }],
        }),
      );
      return;
    }

    if (req.method === 'GET' && urlPath === '/api/requests') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, count: requests.length, requests }));
      return;
    }

    if (req.method === 'POST' && urlPath === '/api/reset') {
      queue.length = 0;
      requests.length = 0;
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, queued: 0, recorded: 0 }));
      return;
    }

    if (req.method === 'POST' && urlPath === '/api/script') {
      let raw = '';
      req.on('data', (c) => (raw += c.toString('utf8')));
      req.on('end', () => {
        try {
          const parsed = JSON.parse(raw || '{}');
          const REPLY_KEYS = [
            'text',
            'content',
            'tool_calls',
            'status',
            'body',
            'delayMs',
            'malformedJson',
            'abortMidStream',
            'resolveFromLastTool',
            'usage',
            'stream',
            'rawBody',
            'finish_reason',
          ];
          const isValidReplyObj = (obj) =>
            Boolean(obj && typeof obj === 'object' && !Array.isArray(obj) && REPLY_KEYS.some((k) => k in obj));

          let items = null;
          let shouldReplace = false;
          if (Array.isArray(parsed)) {
            items = parsed;
          } else if (parsed && typeof parsed === 'object') {
            if (Array.isArray(parsed.responses)) {
              items = parsed.responses;
              shouldReplace = parsed.append === true ? false : parsed.replace !== false;
            } else if (Array.isArray(parsed.replies)) {
              items = parsed.replies;
              shouldReplace = parsed.replace === true;
            } else if (isValidReplyObj(parsed)) {
              items = [parsed];
              shouldReplace = parsed.replace === true;
            }
          }
          // G117: Reject wrong/unknown keys loudly with 400 instead of silently queueing `{}`
          if (!items || items.length === 0 || !items.every(isValidReplyObj)) {
            res.writeHead(400, { 'Content-Type': 'application/json' });
            res.end(
              JSON.stringify({
                ok: false,
                error:
                  'Invalid /api/script payload: provide a non-empty "responses" or "replies" array of reply objects (keys: text, content, tool_calls, status, body, delayMs, malformedJson, abortMidStream, usage, resolveFromLastTool).',
              }),
            );
            return;
          }
          if (shouldReplace) {
            queue.length = 0;
          }
          for (const item of items) {
            queue.push(item);
          }
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: true, queued: queue.length }));
        } catch (err) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, error: `Invalid JSON: ${err.message}` }));
        }
      });
      return;
    }

    if (req.method === 'POST' && urlPath === '/v1/chat/completions') {
      let raw = '';
      req.on('data', (c) => (raw += c.toString('utf8')));
      req.on('end', async () => {
        let bodyObj = null;
        try {
          bodyObj = JSON.parse(raw || '{}');
        } catch {
          bodyObj = { _raw: raw };
        }
        requests.push({
          at: new Date().toISOString(),
          path: req.url,
          body: bodyObj,
        });
        // Keep bounded to last 500 requests in QA
        if (requests.length > 500) {
          requests.splice(0, requests.length - 500);
        }

        const next = queue.length > 0 ? queue.shift() : null;
        if (next && typeof next.delayMs === 'number' && next.delayMs > 0) {
          await new Promise((r) => setTimeout(r, Math.min(next.delayMs, 30_000)));
        }

        if (next && next.abortMidStream) {
          res.writeHead(200, {
            'Content-Type': next.stream ? 'text/event-stream' : 'application/json',
            'Transfer-Encoding': 'chunked',
          });
          res.write(
            next.stream
              ? 'data: {"id":"chatcmpl_partial","choices":[{"delta":{"content":"partial '
              : '{"id":"chatcmpl_partial","choices":[{"message":{"role":"assistant","content":"cut off',
          );
          setTimeout(() => {
            try {
              res.socket?.destroy();
            } catch {}
          }, 30);
          return;
        }

        if (next && next.malformedJson) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end('{"id":"chatcmpl_bad","choices":[{"message":');
          return;
        }

        if (next && typeof next.status === 'number' && next.status >= 400) {
          res.writeHead(next.status, { 'Content-Type': 'application/json' });
          const errBody =
            next.body !== undefined
              ? typeof next.body === 'string'
                ? next.body
                : JSON.stringify(next.body)
              : JSON.stringify({ error: { message: next.error || `Scripted HTTP ${next.status}` } });
          res.end(errBody);
          return;
        }

        const resolve = Boolean(next?.resolveFromLastTool);
        const vars = resolve ? extractPlaceholders(bodyObj?.messages) : {};
        const rawText =
          next && (typeof next.content === 'string' || typeof next.text === 'string')
            ? (next.content ?? next.text)
            : next && (next.tool_calls || next.toolCalls)
              ? ''
              : 'Stand-in local model ready (QA).';
        const content = resolve ? String(applyPlaceholders(rawText, vars)) : rawText;
        const toolCalls = normalizeToolCalls(next?.tool_calls || next?.toolCalls, vars, resolve);

        const usage = next?.usage
          ? {
              prompt_tokens: Number(next.usage.prompt_tokens ?? 12),
              completion_tokens: Number(next.usage.completion_tokens ?? 8),
              total_tokens: Number(
                next.usage.total_tokens ??
                  Number(next.usage.prompt_tokens ?? 12) + Number(next.usage.completion_tokens ?? 8),
              ),
            }
          : { prompt_tokens: 12, completion_tokens: 8, total_tokens: 20 };

        const message = { role: 'assistant', content };
        if (toolCalls) message.tool_calls = toolCalls;

        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            id: `chatcmpl_${Date.now()}`,
            object: 'chat.completion',
            created: Math.floor(Date.now() / 1000),
            model: bodyObj?.model || 'standin-local',
            choices: [
              {
                index: 0,
                message,
                finish_reason: toolCalls ? 'tool_calls' : 'stop',
              },
            ],
            usage,
          }),
        );
      });
      return;
    }

    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, service: 'bridge-qa-standin' }));
  });

  return { server, queue, requests };
}

// Run standalone if invoked directly
const isMain = process.argv[1] && new URL(`file://${process.argv[1]}`).href === import.meta.url;
if (isMain) {
  const portIdx = process.argv.indexOf('--port');
  const port = portIdx > 0 && process.argv[portIdx + 1] ? Number(process.argv[portIdx + 1]) : 4992;
  const { server } = createStandinModelServer();
  server.listen(port, '127.0.0.1', () => {
    console.log(`Scriptable stand-in OpenAI server listening on http://127.0.0.1:${port}`);
  });
}
