import { NextResponse } from "next/server";
import { checkRateLimit, getClientIp } from "@/lib/rate-limit";

const MAX_PROMPT_CHARS = 1500;
const MAX_OUTPUT_TOKENS = 600;
const RATE_LIMIT_MAX = 10;
const RATE_LIMIT_WINDOW_MS = 10 * 60 * 1000;

interface GenerateRequest {
  provider?: "openrouter" | "groq";
  model?: string;
  prompt?: string;
}

const SYSTEM_PROMPT =
  "You are a concise coding assistant for a provenance demo. Return only clean source code with brief comments. Do not wrap in markdown fences unless requested.";

/**
 * POST /api/generate
 * Calls free-tier LLM providers server-side only:
 *   - OpenRouter (`OPENROUTER_API_KEY`, strictly `:free` models)
 *   - Groq (`GROQ_API_KEY`, free tier)
 */
export async function POST(request: Request) {
  const ip = getClientIp(request);
  const rl = checkRateLimit(`generate:${ip}`, RATE_LIMIT_MAX, RATE_LIMIT_WINDOW_MS);
  if (!rl.allowed) {
    return NextResponse.json(
      { error: `Rate limit exceeded. Retry in ${rl.retryAfterSec}s.` },
      { status: 429 },
    );
  }

  let body: GenerateRequest;
  try {
    body = (await request.json()) as GenerateRequest;
  } catch {
    return NextResponse.json({ error: "Invalid JSON body." }, { status: 400 });
  }

  const prompt = (body.prompt ?? "").trim();
  const provider = body.provider ?? "openrouter";
  const model = (body.model ?? "").trim();

  if (!prompt) {
    return NextResponse.json({ error: "Prompt is required." }, { status: 400 });
  }
  if (prompt.length > MAX_PROMPT_CHARS) {
    return NextResponse.json(
      { error: `Prompt exceeds ${MAX_PROMPT_CHARS} character demo limit.` },
      { status: 400 },
    );
  }
  if (!model) {
    return NextResponse.json({ error: "Model ID is required." }, { status: 400 });
  }

  if (provider === "openrouter") {
    // Hard $0 guardrail: reject any non-free OpenRouter model ID.
    if (!model.endsWith(":free")) {
      return NextResponse.json(
        { error: "Only ':free' OpenRouter models are permitted on this demo." },
        { status: 400 },
      );
    }
    const apiKey = process.env.OPENROUTER_API_KEY;
    if (!apiKey) {
      return NextResponse.json(
        { error: "OPENROUTER_API_KEY is not configured on the server." },
        { status: 503 },
      );
    }
    return callChatCompletions(
      "https://openrouter.ai/api/v1/chat/completions",
      apiKey,
      model,
      prompt,
      { "X-Title": "Lineage Provenance Demo" },
    );
  }

  if (provider === "groq") {
    const apiKey = process.env.GROQ_API_KEY;
    if (!apiKey) {
      return NextResponse.json(
        { error: "GROQ_API_KEY is not configured on the server." },
        { status: 503 },
      );
    }
    return callChatCompletions(
      "https://api.groq.com/openai/v1/chat/completions",
      apiKey,
      model,
      prompt,
    );
  }

  return NextResponse.json({ error: `Unsupported provider: ${provider}` }, { status: 400 });
}

async function callChatCompletions(
  url: string,
  apiKey: string,
  model: string,
  prompt: string,
  extraHeaders: Record<string, string> = {},
) {
  try {
    const resp = await fetch(url, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${apiKey}`,
        "Content-Type": "application/json",
        ...extraHeaders,
      },
      body: JSON.stringify({
        model,
        max_tokens: MAX_OUTPUT_TOKENS,
        messages: [
          { role: "system", content: SYSTEM_PROMPT },
          { role: "user", content: prompt },
        ],
      }),
    });

    if (!resp.ok) {
      const errText = await resp.text();
      return NextResponse.json(
        { error: `Upstream provider error (${resp.status}): ${errText.slice(0, 240)}` },
        { status: 502 },
      );
    }

    const data = (await resp.json()) as {
      choices?: Array<{ message?: { content?: string } }>;
      model?: string;
    };
    const code = data.choices?.[0]?.message?.content ?? "";
    return NextResponse.json({
      code: code.trim(),
      model: data.model ?? model,
    });
  } catch (err) {
    return NextResponse.json(
      { error: `Generation failed: ${err instanceof Error ? err.message : String(err)}` },
      { status: 502 },
    );
  }
}
