import express from 'express';
import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { GoogleGenAI } from '@google/genai';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const HOST = '0.0.0.0';
const ENTRY_HTML = path.join(__dirname, 'Qwen_html_20261214_p8fhtl3rt.html');
const FIREBASE_CONFIG_PATH = path.join(__dirname, 'firebase-applet-config.json');

const firebaseConfig = JSON.parse(fs.readFileSync(FIREBASE_CONFIG_PATH, 'utf8'));

app.use(express.json({ limit: '512kb' }));
app.use(express.static(path.join(__dirname, 'public')));
app.use('/assets', express.static(path.join(__dirname, 'assets')));

// Cached Google x509 public certs for Firebase ID token verification
let certCache = { certs: null, expiresAt: 0 };
async function getGoogleCerts() {
  if (certCache.certs && Date.now() < certCache.expiresAt) return certCache.certs;
  const res = await fetch('https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com', {
    signal: AbortSignal.timeout(10000),
  });
  if (!res.ok) throw new Error('Unable to fetch Firebase public keys');
  const cc = res.headers.get('cache-control') || '';
  const match = cc.match(/max-age=(\d+)/);
  const maxAgeMs = match ? Number(match[1]) * 1000 : 3600_000;
  const certs = await res.json();
  certCache = { certs, expiresAt: Date.now() + maxAgeMs };
  return certs;
}

function b64urlDecode(str) {
  const pad = str.length % 4 === 0 ? '' : '='.repeat(4 - (str.length % 4));
  return Buffer.from(str.replace(/-/g, '+').replace(/_/g, '/') + pad, 'base64');
}

async function verifyFirebaseIdToken(token) {
  if (!token || typeof token !== 'string') throw new Error('Missing auth token');
  const parts = token.split('.');
  if (parts.length !== 3) throw new Error('Malformed token');
  const [headerB64, payloadB64, sigB64] = parts;
  const header = JSON.parse(b64urlDecode(headerB64).toString('utf8'));
  const payload = JSON.parse(b64urlDecode(payloadB64).toString('utf8'));
  if (header.alg !== 'RS256' || !header.kid) throw new Error('Invalid token algorithm');
  const certs = await getGoogleCerts();
  const cert = certs[header.kid];
  if (!cert) throw new Error('Unknown signing key');
  const verifier = crypto.createVerify('RSA-SHA256');
  verifier.update(`${headerB64}.${payloadB64}`);
  verifier.end();
  if (!verifier.verify(cert, b64urlDecode(sigB64))) throw new Error('Invalid token signature');
  const nowSec = Math.floor(Date.now() / 1000);
  if (payload.aud !== firebaseConfig.projectId) throw new Error('Token audience mismatch');
  if (payload.iss !== `https://securetoken.google.com/${firebaseConfig.projectId}`) throw new Error('Token issuer mismatch');
  if (!payload.sub || typeof payload.sub !== 'string') throw new Error('Invalid token subject');
  if (typeof payload.exp !== 'number' || payload.exp <= nowSec) throw new Error('Token expired');
  return payload;
}

async function requireFirebaseAuth(req, res, next) {
  try {
    const authHeader = req.headers.authorization || '';
    if (!authHeader.startsWith('Bearer ')) {
      return res.status(401).json({ error: 'Authentication required' });
    }
    const token = authHeader.slice(7).trim();
    req.firebaseUser = await verifyFirebaseIdToken(token);
    return next();
  } catch (err) {
    return res.status(401).json({ error: 'Invalid or expired session' });
  }
}

function isPrivateOrReservedIp(ip) {
  const lower = String(ip || '').toLowerCase();
  if (lower.startsWith('::ffff:')) {
    return isPrivateOrReservedIp(lower.slice(7));
  }
  const kind = net.isIP(lower);
  if (kind === 4) {
    const parts = lower.split('.').map(Number);
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 192 && b === 0) return true;
    if (a === 198 && (b === 18 || b === 19)) return true;
    if (a >= 224) return true;
    return false;
  }
  if (kind === 6) {
    if (lower === '::' || lower === '::1') return true;
    if (lower.startsWith('fe80:') || lower.startsWith('fc') || lower.startsWith('fd') || lower.startsWith('ff')) return true;
    return false;
  }
  return true;
}

async function assertSafeExternalUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl || '').trim());
  } catch {
    throw new Error('Invalid provider URL.');
  }
  if (parsed.protocol !== 'https:') {
    throw new Error('Provider URL must start with https://');
  }
  if (parsed.username || parsed.password) {
    throw new Error('Provider URL cannot embed credentials.');
  }
  const host = parsed.hostname.toLowerCase();
  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal')) {
    throw new Error('Local or internal provider URLs are not allowed.');
  }
  if (net.isIP(host)) {
    if (isPrivateOrReservedIp(host)) throw new Error('Private or reserved IP addresses are not allowed.');
    return parsed;
  }
  let records;
  try {
    records = await dns.lookup(host, { all: true });
  } catch {
    throw new Error('Could not resolve provider hostname.');
  }
  if (!records || !records.length || records.some((r) => isPrivateOrReservedIp(r.address))) {
    throw new Error('Provider host resolves to a restricted address.');
  }
  return parsed;
}

function tryParseJson(text) {
  const cleaned = String(text || '').trim().replace(/^```(?:json)?\s*/i, '').replace(/```\s*$/i, '').trim();
  try {
    return JSON.parse(cleaned);
  } catch {}
  const firstObj = cleaned.indexOf('{');
  const firstArr = cleaned.indexOf('[');
  const start = firstObj === -1 ? firstArr : firstArr === -1 ? firstObj : Math.min(firstObj, firstArr);
  const endObj = cleaned.lastIndexOf('}');
  const endArr = cleaned.lastIndexOf(']');
  const end = Math.max(endObj, endArr);
  if (start >= 0 && end > start) {
    const slice = cleaned.slice(start, end + 1).replace(/,\s*([}\]])/g, '$1');
    try {
      return JSON.parse(slice);
    } catch {}
  }
  return null;
}

app.post('/api/ai/chat', requireFirebaseAuth, async (req, res) => {
  const body = req.body || {};
  const provider = body.provider || {};
  const apiKey = typeof provider.apiKey === 'string' ? provider.apiKey.trim() : '';
  if (!apiKey || apiKey.length < 8 || apiKey.length > 512) {
    return res.status(400).json({ error: 'A valid API key is required in your settings.', code: 'ai-key-missing' });
  }

  const rawMessages = Array.isArray(body.messages) ? body.messages.slice(-14) : [];
  if (!rawMessages.length) {
    return res.status(400).json({ error: 'At least one message is required.' });
  }
  const cleanMessages = rawMessages
    .filter((m) => m && (m.role === 'user' || m.role === 'assistant') && typeof m.content === 'string')
    .map((m) => ({ role: m.role, content: m.content.slice(0, 14000) }));
  if (!cleanMessages.length) {
    return res.status(400).json({ error: 'Messages cannot be empty.' });
  }

  const level = typeof body.level === 'string' ? body.level.slice(0, 32) : 'Intermediate';
  const chunks = Array.isArray(body.context_chunks) ? body.context_chunks.slice(0, 24) : [];
  const docContext = chunks.length
    ? `\n\nAttached document excerpts (cite page numbers as p.N when referencing; if the document does not cover the question, state that clearly):\n` +
      chunks.map((c) => `[p.${Number(c.page) || 1}] ${String(c.content || '').slice(0, 1500)}`).join('\n---\n')
    : '';

  const wantJson = !!body.json || body.response_format?.mime_type === 'application/json';
  const customSys = typeof body.system === 'string' && body.system.trim() ? body.system.trim().slice(0, 4000) : '';
  const schema = body.schema && typeof body.schema === 'object' ? body.schema : null;

  let systemInstruction = customSys
    ? customSys + docContext
    : `You are LearnYourself AI Study Assistant. Explain concepts clearly at the ${level} level with concrete examples, key takeaways, and common pitfalls.` +
      (docContext ? ' Ground answers in the attached excerpts and cite page numbers where relevant.' : '') +
      docContext;

  if (wantJson && !/strict json/i.test(systemInstruction)) {
    systemInstruction += '\n\nRespond with STRICT valid JSON only (no markdown code fences or commentary outside JSON).';
  }

  const pType = String(provider.type || 'gemini');
  const model = typeof provider.model === 'string' && provider.model.trim()
    ? provider.model.trim().slice(0, 120)
    : (pType === 'gemini' ? 'gemini-4-hydrogen' : pType === 'anthropic' ? 'claude-3-5-sonnet-latest' : 'gpt-4o-mini');

  const extractGemReply = (interaction) => {
    const direct = (interaction?.output_text || '').trim();
    if (direct) return direct;
    const steps = Array.isArray(interaction?.steps) ? interaction.steps : [];
    const parts = [];
    for (const s of steps) {
      if (s?.type === 'model_output' && Array.isArray(s.content)) {
        for (const c of s.content) {
          if (c?.type === 'text' && c.text) parts.push(c.text);
        }
      }
    }
    return parts.join('\n').trim();
  };

  const extractGemErrMsg = (err) => {
    const rawBody = typeof err?.body === 'string' ? err.body : (err?.body ? JSON.stringify(err.body) : '');
    if (rawBody) {
      try {
        const parsed = JSON.parse(rawBody);
        const m = parsed?.error?.message || parsed?.message;
        if (m) return String(m);
      } catch {}
    }
    const rawMsg = String(err?.message || '');
    const nested = rawMsg.match(/"message"\s*:\s*"([^"]+)"/);
    if (nested) return nested[1];
    return rawMsg.replace(/\s*\{"httpMeta":[\s\S]*$/, '').trim() || 'Gemini request failed.';
  };

  try {
    if (pType === 'gemini') {
      let baseUrl;
      let parsedCustomOrigin = 'https://generativelanguage.googleapis.com';
      if (provider.baseUrl && String(provider.baseUrl).trim()) {
        const parsed = await assertSafeExternalUrl(provider.baseUrl);
        if (parsed.hostname.toLowerCase() !== 'generativelanguage.googleapis.com') {
          baseUrl = parsed.origin + parsed.pathname.replace(/\/$/, '');
          parsedCustomOrigin = baseUrl;
        }
      }
      const ai = new GoogleGenAI({
        apiKey,
        httpOptions: {
          ...(baseUrl ? { baseUrl } : {}),
          timeout: 45000,
          headers: { 'User-Agent': 'aistudio-build' },
        },
      });
      const input = cleanMessages.length === 1
        ? cleanMessages[0].content
        : cleanMessages.map((m) => ({
            type: m.role === 'assistant' ? 'model_output' : 'user_input',
            content: [{ type: 'text', text: m.content }],
          }));

      const buildCreateOpts = (useModel, useJsonFormat, useThinkingConfig) => {
        const opts = {
          model: useModel,
          input,
          system_instruction: systemInstruction,
          store: false,
        };
        if (useThinkingConfig && /^gemini-4-(hydrogen|neon|argon|carbon)$/i.test(useModel)) {
          opts.generation_config = { thinking_level: body.thinking_level === 'high' ? 'high' : 'low' };
        }
        if (useJsonFormat) {
          opts.response_format = schema
            ? { type: 'text', mime_type: 'application/json', schema }
            : { type: 'text', mime_type: 'application/json' };
        }
        return opts;
      };

      const isKeyOrQuotaErr = (st, msg) =>
        st === 401 ||
        st === 429 ||
        /API_KEY_INVALID|API key not valid|API key expired|RESOURCE_EXHAUSTED|quota exceeded/i.test(msg || '') ||
        (st === 403 && !/model|interactions|thinking|beta/i.test(msg || ''));
      const isTransientErr = (st, msg) =>
        st === 503 ||
        st === 502 ||
        st === 500 ||
        /high demand|unavailable|overloaded|try again later|temporarily|capacity|internal error/i.test(msg || '');
      const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

      const callGemRestFallback = async (useModel, useJsonMime, timeoutMs = 24000) => {
        const url = `${parsedCustomOrigin}/v1beta/models/${encodeURIComponent(useModel)}:generateContent`;
        const payload = {
          systemInstruction: { parts: [{ text: systemInstruction }] },
          contents: cleanMessages.map((m) => ({
            role: m.role === 'assistant' ? 'model' : 'user',
            parts: [{ text: m.content }],
          })),
        };
        if (useJsonMime) payload.generationConfig = { responseMimeType: 'application/json' };
        const up = await fetch(url, {
          method: 'POST',
          redirect: 'error',
          signal: AbortSignal.timeout(timeoutMs),
          headers: { 'Content-Type': 'application/json', 'x-goog-api-key': apiKey },
          body: JSON.stringify(payload),
        });
        const rawText = await up.text();
        let data = {};
        try { data = JSON.parse(rawText); } catch {}
        if (!up.ok) {
          const e = new Error(data?.error?.message || `Gemini returned HTTP ${up.status}`);
          e.status = up.status;
          throw e;
        }
        return (data?.candidates?.[0]?.content?.parts || []).map((p) => p.text || '').join('\n').trim();
      };

      const callGemRestWithRecovery = async (useModel) => {
        try {
          return await callGemRestFallback(useModel, wantJson, 24000);
        } catch (err) {
          const st = err?.status || err?.statusCode;
          const msg = extractGemErrMsg(err);
          if (isKeyOrQuotaErr(st, msg)) throw err;
          if (st === 400 && wantJson) {
            return await callGemRestFallback(useModel, false, 24000);
          }
          if (isTransientErr(st, msg)) {
            await sleep(450);
            return await callGemRestFallback(useModel, wantJson, 24000);
          }
          throw err;
        }
      };

      const tryInteractionsWithModel = async (useModel, timeoutMs = 22000) => {
        try {
          return await ai.interactions.create(buildCreateOpts(useModel, wantJson, true), { timeout: timeoutMs });
        } catch (err1) {
          const st1 = err1?.status || err1?.statusCode;
          const msg1 = extractGemErrMsg(err1);
          if (isKeyOrQuotaErr(st1, msg1)) throw err1;
          if ((st1 === 400 || st1 === 404) && /thinking_level|generation_config/i.test(msg1)) {
            return await ai.interactions.create(buildCreateOpts(useModel, wantJson, false), { timeout: timeoutMs });
          }
          if (st1 === 400 && wantJson && /response_format|schema|json/i.test(msg1)) {
            return await ai.interactions.create(buildCreateOpts(useModel, false, true), { timeout: timeoutMs });
          }
          throw err1;
        }
      };

      let activeModel = model;
      let reply = '';
      try {
        let interaction = null;
        try {
          interaction = await tryInteractionsWithModel(activeModel, 22000);
        } catch (err1) {
          const st1 = err1?.status || err1?.statusCode;
          const msg1 = extractGemErrMsg(err1);
          if (isKeyOrQuotaErr(st1, msg1)) throw err1;

          // Brief retry on the primary model for transient high-demand spikes
          if (isTransientErr(st1, msg1)) {
            await sleep(450);
            try {
              interaction = await tryInteractionsWithModel(activeModel, 18000);
            } catch (errRetry) {
              const stR = errRetry?.status || errRetry?.statusCode;
              const msgR = extractGemErrMsg(errRetry);
              if (isKeyOrQuotaErr(stR, msgR)) throw errRetry;
            }
          }

          // Fail over to gemini-2.5-flash (or REST generateContent) if primary model is unavailable/unsupported
          if (!interaction) {
            if (/^gemini-4-/i.test(activeModel)) {
              activeModel = 'gemini-2.5-flash';
              try {
                interaction = await tryInteractionsWithModel(activeModel, 20000);
              } catch (errFlash) {
                const stF = errFlash?.status || errFlash?.statusCode;
                const msgF = extractGemErrMsg(errFlash);
                if (isKeyOrQuotaErr(stF, msgF)) throw errFlash;
                try {
                  reply = await callGemRestWithRecovery('gemini-2.5-flash');
                } catch (errRest) {
                  const stRest = errRest?.status || errRest?.statusCode;
                  const msgRest = extractGemErrMsg(errRest);
                  if (isKeyOrQuotaErr(stRest, msgRest) || !isTransientErr(stRest, msgRest)) throw errRest;
                  activeModel = 'gemini-2.0-flash';
                  reply = await callGemRestWithRecovery('gemini-2.0-flash');
                }
              }
            } else {
              reply = await callGemRestWithRecovery(activeModel);
            }
          }
        }
        if (!reply && interaction) {
          reply = extractGemReply(interaction);
        }
        if (!reply) {
          const fallbackModel = /^gemini-4-/i.test(activeModel) ? 'gemini-2.5-flash' : activeModel;
          activeModel = fallbackModel;
          reply = await callGemRestWithRecovery(fallbackModel);
        }
      } catch (gemErr) {
        const cleaned = extractGemErrMsg(gemErr);
        const mapped = new Error(cleaned);
        mapped.status = gemErr?.status || gemErr?.statusCode;
        throw mapped;
      }

      if (!reply) {
        return res.status(502).json({ error: 'Gemini returned an empty response.' });
      }
      const parsedJson = wantJson ? tryParseJson(reply) : null;
      return res.json({
        reply,
        json: parsedJson,
        citations: Array.isArray(parsedJson?.citations) ? parsedJson.citations : [],
        follow_ups: Array.isArray(parsedJson?.follow_ups) ? parsedJson.follow_ups : [],
        model: activeModel,
      });
    }

    if (pType === 'anthropic') {
      const targetUrl = provider.baseUrl && String(provider.baseUrl).trim()
        ? await assertSafeExternalUrl(provider.baseUrl)
        : new URL('https://api.anthropic.com/v1/messages');
      let finalHref = targetUrl.href;
      if (!/\/messages\/?$/.test(targetUrl.pathname)) {
        finalHref = `${targetUrl.origin}${targetUrl.pathname.replace(/\/$/, '')}/messages`;
      }
      const upstream = await fetch(finalHref, {
        method: 'POST',
        redirect: 'error',
        signal: AbortSignal.timeout(40000),
        headers: {
          'Content-Type': 'application/json',
          'x-api-key': apiKey,
          'anthropic-version': '2023-06-01',
        },
        body: JSON.stringify({
          model,
          max_tokens: wantJson ? 4096 : 1600,
          system: systemInstruction,
          messages: cleanMessages,
        }),
      });
      const rawText = await upstream.text();
      let data = {};
      try { data = JSON.parse(rawText); } catch {}
      if (!upstream.ok) {
        const msg = data?.error?.message || `Provider returned HTTP ${upstream.status}`;
        return res.status(upstream.status >= 400 && upstream.status < 600 ? upstream.status : 502).json({ error: msg });
      }
      const reply = Array.isArray(data.content)
        ? data.content.filter((b) => b.type === 'text').map((b) => b.text).join('\n').trim()
        : '';
      if (!reply) {
        return res.status(502).json({ error: 'Provider returned an empty response.' });
      }
      const parsedJson = wantJson ? tryParseJson(reply) : null;
      return res.json({
        reply,
        json: parsedJson,
        citations: Array.isArray(parsedJson?.citations) ? parsedJson.citations : [],
        follow_ups: Array.isArray(parsedJson?.follow_ups) ? parsedJson.follow_ups : [],
        model,
      });
    }

    // Default custom provider: OpenAI-compatible chat completions endpoint
    const rawBase = String(provider.baseUrl || '').trim();
    if (!rawBase) {
      return res.status(400).json({ error: 'Custom provider URL is required.' });
    }
    const parsed = await assertSafeExternalUrl(rawBase);
    let finalHref = parsed.href;
    if (!/\/(chat\/completions|completions|responses)\/?$/i.test(parsed.pathname)) {
      finalHref = `${parsed.origin}${parsed.pathname.replace(/\/$/, '')}/chat/completions`;
    }
    const callOpenAiCompat = async (withJsonObject) => {
      const payload = {
        model,
        messages: [{ role: 'system', content: systemInstruction }, ...cleanMessages],
        temperature: wantJson ? 0.2 : 0.4,
      };
      if (withJsonObject) payload.response_format = { type: 'json_object' };
      return fetch(finalHref, {
        method: 'POST',
        redirect: 'error',
        signal: AbortSignal.timeout(40000),
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${apiKey}`,
        },
        body: JSON.stringify(payload),
      });
    };
    let upstream = await callOpenAiCompat(wantJson);
    if (!upstream.ok && upstream.status === 400 && wantJson) {
      upstream = await callOpenAiCompat(false);
    }
    const rawText = await upstream.text();
    let data = {};
    try { data = JSON.parse(rawText); } catch {}
    if (!upstream.ok) {
      const msg = data?.error?.message || data?.message || `Provider returned HTTP ${upstream.status}`;
      return res.status(upstream.status >= 400 && upstream.status < 600 ? upstream.status : 502).json({ error: msg });
    }
    const msgContent = data?.choices?.[0]?.message?.content;
    const reply = Array.isArray(msgContent)
      ? msgContent.map((p) => p?.text || '').join('\n').trim()
      : String(msgContent || data?.output_text || '').trim();
    if (!reply) {
      return res.status(502).json({ error: 'Custom provider returned an empty response.' });
    }
    const parsedJson = wantJson ? tryParseJson(reply) : null;
    return res.json({
      reply,
      json: parsedJson,
      citations: Array.isArray(parsedJson?.citations) ? parsedJson.citations : [],
      follow_ups: Array.isArray(parsedJson?.follow_ups) ? parsedJson.follow_ups : [],
      model,
    });
  } catch (err) {
    const status = err?.status || err?.statusCode;
    const rawMsg = err?.message || 'AI request failed.';
    if (err?.name === 'TimeoutError' || err?.name === 'AbortError' || /timed out|aborted/i.test(rawMsg)) {
      return res.status(504).json({ error: 'AI provider took too long to respond — please try again.' });
    }
    if (status === 429 || /RESOURCE_EXHAUSTED/i.test(rawMsg)) {
      return res.status(429).json({ error: rawMsg, code: 'rate-limited' });
    }
    if (status === 400 || status === 401 || status === 403 || /API_KEY_INVALID|PERMISSION_DENIED|API key not valid/i.test(rawMsg)) {
      return res.status(status || 400).json({ error: rawMsg, code: 'invalid-key' });
    }
    return res.status(status >= 400 && status < 600 ? status : 400).json({ error: rawMsg });
  }
});

app.get('/firebase-applet-config.json', (_req, res) => {
  res.json(firebaseConfig);
});

app.get(['/', '/index.html'], (_req, res) => {
  res.sendFile(ENTRY_HTML);
});

app.get('*', (req, res) => {
  if (req.path.startsWith('/api/')) {
    return res.status(404).json({ error: 'Not found' });
  }
  return res.sendFile(ENTRY_HTML);
});

app.listen(PORT, HOST, () => {
  console.log(`LearnYourself server listening on http://${HOST}:${PORT}`);
});
