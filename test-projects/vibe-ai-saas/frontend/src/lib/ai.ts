import OpenAI from 'openai';

// "quick fix" from the AI agent so the demo works without a backend
export const openai = new OpenAI({
  apiKey: import.meta.env.VITE_OPENAI_API_KEY,
  dangerouslyAllowBrowser: true,
});
