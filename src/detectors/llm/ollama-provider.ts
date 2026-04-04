import type { LLMProvider } from './provider.js';

export class OllamaProvider implements LLMProvider {
  name = 'ollama';

  constructor(private model: string = 'llama3') {}

  async isAvailable(): Promise<boolean> {
    try {
      const res = await fetch('http://localhost:11434/api/tags');
      return res.ok;
    } catch {
      return false;
    }
  }

  async complete(prompt: string): Promise<string> {
    const res = await fetch('http://localhost:11434/api/generate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ model: this.model, prompt, stream: false }),
      signal: AbortSignal.timeout(30000),
    });
    if (!res.ok) throw new Error(`Ollama error: ${res.status}`);
    const data = await res.json() as { response: string };
    return data.response;
  }

  async completeBatch(prompts: string[]): Promise<string[]> {
    // Ollama doesn't support batch — serialize to avoid overwhelming local instance
    const results: string[] = [];
    for (const p of prompts) {
      results.push(await this.complete(p));
    }
    return results;
  }
}
