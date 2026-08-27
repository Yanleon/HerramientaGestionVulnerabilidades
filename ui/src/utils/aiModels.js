export const AI_PROVIDER_OPTIONS = [
  { value: "auto", label: "Auto" },
  { value: "openai", label: "OpenAI" },
  { value: "gemini", label: "Gemini" },
  { value: "anthropic", label: "Anthropic" },
  { value: "heuristic", label: "Heuristico" },
];

export const AI_PROVIDER_MODELS = {
  auto: [],
  heuristic: [],
  openai: ["gpt-4.1-mini", "gpt-4.1", "gpt-4o-mini"],
  gemini: ["gemini-2.5-flash", "gemini-2.5-pro", "gemini-1.5-flash"],
  anthropic: ["claude-3-5-sonnet-latest", "claude-3-5-haiku-latest"],
};

export function defaultModelForProvider(provider) {
  const key = String(provider || "auto").toLowerCase();
  const list = AI_PROVIDER_MODELS[key] || [];
  return list[0] || "";
}

export function modelsForProvider(provider) {
  const key = String(provider || "auto").toLowerCase();
  return AI_PROVIDER_MODELS[key] || [];
}

export function providerUsesModel(provider) {
  const key = String(provider || "auto").toLowerCase();
  return !["heuristic", "auto"].includes(key);
}
