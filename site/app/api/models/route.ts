import { NextResponse } from "next/server";
import type { DemoModelOption } from "@/lib/types";

const CURATED_GROQ_MODELS: DemoModelOption[] = [
  {
    id: "llama-3.3-70b-versatile",
    label: "Llama 3.3 70B Versatile (Groq Free)",
    provider: "groq",
    vendor: "Meta",
    freeTier: true,
  },
  {
    id: "llama-3.1-8b-instant",
    label: "Llama 3.1 8B Instant (Groq Free)",
    provider: "groq",
    vendor: "Meta",
    freeTier: true,
  },
];

const CURATED_OPENROUTER_FALLBACK: DemoModelOption[] = [
  {
    id: "deepseek/deepseek-r1:free",
    label: "DeepSeek R1 (OpenRouter :free)",
    provider: "openrouter",
    vendor: "DeepSeek",
    freeTier: true,
  },
  {
    id: "meta-llama/llama-3.3-70b-instruct:free",
    label: "Llama 3.3 70B Instruct (OpenRouter :free)",
    provider: "openrouter",
    vendor: "Meta",
    freeTier: true,
  },
  {
    id: "google/gemini-2.0-flash-exp:free",
    label: "Gemini 2.0 Flash (OpenRouter :free)",
    provider: "openrouter",
    vendor: "Google",
    freeTier: true,
  },
  {
    id: "qwen/qwen-2.5-coder-32b-instruct:free",
    label: "Qwen 2.5 Coder 32B (OpenRouter :free)",
    provider: "openrouter",
    vendor: "Alibaba",
    freeTier: true,
  },
];

interface OpenRouterModel {
  id?: string;
  name?: string;
}

/**
 * GET /api/models — returns strictly free-tier demo models (OpenRouter `:free` + Groq free tier)
 * and server flags (e.g. whether live Rekor anchoring is permitted).
 */
export async function GET() {
  const models: DemoModelOption[] = [];
  const hasOpenRouter = Boolean(process.env.OPENROUTER_API_KEY);
  const hasGroq = Boolean(process.env.GROQ_API_KEY);
  const rekorAllowed = process.env.LINEAGE_DEMO_ENABLE_REKOR === "true";

  if (hasOpenRouter) {
    try {
      const resp = await fetch("https://openrouter.ai/api/v1/models", {
        headers: { Authorization: `Bearer ${process.env.OPENROUTER_API_KEY}` },
        next: { revalidate: 3600 },
      });
      if (resp.ok) {
        const json = (await resp.json()) as { data?: OpenRouterModel[] };
        const freeModels = (json.data ?? [])
          .filter((m): m is { id: string; name?: string } => typeof m.id === "string" && m.id.endsWith(":free"))
          .slice(0, 6)
          .map<DemoModelOption>((m) => ({
            id: m.id,
            label: `${m.name ?? m.id} (OpenRouter :free)`,
            provider: "openrouter",
            vendor: m.id.split("/")[0] ?? "openrouter",
            freeTier: true,
          }));
        models.push(...freeModels);
      }
    } catch {
      // Fall back to curated :free entries if live listing fails.
    }
    if (models.length === 0) {
      models.push(...CURATED_OPENROUTER_FALLBACK);
    }
  }

  if (hasGroq) {
    models.push(...CURATED_GROQ_MODELS);
  }

  if (models.length === 0) {
    models.push(...CURATED_OPENROUTER_FALLBACK, ...CURATED_GROQ_MODELS);
  }

  return NextResponse.json({
    models,
    providersConfigured: { openrouter: hasOpenRouter, groq: hasGroq },
    rekorAllowed,
  });
}
