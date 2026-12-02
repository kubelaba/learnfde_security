import { GoogleGenAI } from '@google/genai';

export const MODEL = 'gemini-3.8-flash';

let client = null;
let clientKey = null;

export function getClient(apiKey) {
  if (!apiKey) throw new Error('No Gemini API key set. Open Settings to add one.');
  if (!client || clientKey !== apiKey) {
    client = new GoogleGenAI({ apiKey });
    clientKey = apiKey;
  }
  return client;
}

/** Checks a key by fetching the model's metadata (cheap, no tokens used). */
export async function verifyKey(apiKey) {
  const ai = new GoogleGenAI({ apiKey });
  return ai.models.get({ model: MODEL });
}

/**
 * Streams a chat turn. `history` is [{role:'user'|'model', text}] and the
 * system instruction is per call, so the user can pivot experts mid-thread
 * and the new expert still sees the whole conversation.
 */
export async function streamChat({ apiKey, systemInstruction, history, useSearch, signal }, onText) {
  const ai = getClient(apiKey);
  const contents = history.map((m) => ({ role: m.role, parts: [{ text: m.text }] }));
  const config = { systemInstruction };
  if (useSearch) config.tools = [{ googleSearch: {} }];
  if (signal) config.abortSignal = signal;
  const stream = await ai.models.generateContentStream({ model: MODEL, contents, config });
  let text = '';
  const sources = new Map();
  for await (const chunk of stream) {
    if (chunk.text) {
      text += chunk.text;
      onText(text);
    }
    for (const g of chunk.candidates?.[0]?.groundingMetadata?.groundingChunks ?? []) {
      if (g.web?.uri && !sources.has(g.web.uri)) sources.set(g.web.uri, g.web.title || g.web.uri);
    }
  }
  return { text, sources: [...sources].map(([uri, title]) => ({ uri, title })) };
}

/** One-shot structured JSON generation. */
export async function generateJson({ apiKey, systemInstruction, prompt, schema, useSearch, signal }) {
  const ai = getClient(apiKey);
  const config = { systemInstruction, responseMimeType: 'application/json', responseJsonSchema: schema };
  if (useSearch) config.tools = [{ googleSearch: {} }];
  if (signal) config.abortSignal = signal;
  let res;
  try {
    res = await ai.models.generateContent({ model: MODEL, contents: prompt, config });
  } catch (err) {
    // Fall back without search if this model/key can't combine tools with JSON output.
    if (!useSearch || signal?.aborted || !/tool|search|INVALID_ARGUMENT|400/i.test(String(err?.message))) throw err;
    delete config.tools;
    res = await ai.models.generateContent({ model: MODEL, contents: prompt, config });
  }
  const sources = [];
  for (const g of res.candidates?.[0]?.groundingMetadata?.groundingChunks ?? []) {
    if (g.web?.uri && !sources.some((s) => s.uri === g.web.uri)) sources.push({ uri: g.web.uri, title: g.web.title || g.web.uri });
  }
  const raw = (res.text || '').replace(/^```(?:json)?\s*|\s*```$/g, '');
  try {
    return { data: JSON.parse(raw), sources };
  } catch {
    throw new Error('The model returned malformed JSON. Try again.');
  }
}

export function friendlyError(err) {
  const msg = String(err?.message || err);
  if (/abort/i.test(msg)) return 'Stopped.';
  if (/API key not valid|API_KEY_INVALID|401|PERMISSION_DENIED|403/i.test(msg)) return 'Your API key was rejected. Open Settings and check it.';
  if (/429|RESOURCE_EXHAUSTED|quota/i.test(msg)) return 'Rate limit or quota reached. Wait a moment and try again.';
  if (/404|not found/i.test(msg)) return `The model "${MODEL}" is not available for this key. ${msg}`;
  if (/SAFETY|blocked/i.test(msg)) return 'The response was blocked by Gemini safety filters. Rephrase the request with defensive context.';
  if (/Failed to fetch|NetworkError/i.test(msg)) return 'Network error reaching the Gemini API.';
  return msg;
}

/** Shared report schema for every sandbox module (Joe Sandbox-style report). */
export const REPORT_SCHEMA = {
  type: 'object',
  properties: {
    verdict: { type: 'string', enum: ['malicious', 'suspicious', 'benign', 'informational'] },
    score: { type: 'integer', minimum: 0, maximum: 100, description: 'Threat / risk score, 0 = clean, 100 = certainly malicious' },
    confidence: { type: 'string', enum: ['low', 'medium', 'high'] },
    title: { type: 'string', description: 'Short report headline, under 12 words' },
    summary: { type: 'string', description: 'Executive summary, 2-4 sentences' },
    findings: {
      type: 'array',
      items: {
        type: 'object',
        properties: {
          severity: { type: 'string', enum: ['critical', 'high', 'medium', 'low', 'info'] },
          title: { type: 'string' },
          detail: { type: 'string' },
        },
        required: ['severity', 'title', 'detail'],
      },
    },
    mitre: {
      type: 'array',
      items: {
        type: 'object',
        properties: { id: { type: 'string', description: 'ATT&CK technique id like T1059.001' }, name: { type: 'string' }, tactic: { type: 'string' } },
        required: ['id', 'name', 'tactic'],
      },
    },
    iocs: {
      type: 'array',
      items: {
        type: 'object',
        properties: { type: { type: 'string' }, value: { type: 'string' }, context: { type: 'string' } },
        required: ['type', 'value'],
      },
    },
    recommendations: { type: 'array', items: { type: 'string' } },
    analysis: { type: 'string', description: 'Detailed Markdown analysis. Use headings, bullet lists, tables and fenced code blocks (queries, rules) where useful.' },
  },
  required: ['verdict', 'score', 'confidence', 'title', 'summary', 'findings', 'mitre', 'iocs', 'recommendations', 'analysis'],
};
