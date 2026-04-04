import type { LLMProvider } from './provider.js';

export class ApiProvider implements LLMProvider {
  name = 'api';

  constructor(
    private apiKey: string,
    private model: string = 'claude-3-haiku-20240307',
    private baseUrl: string = 'https://api.anthropic.com/v1/messages',
  ) {}

  async isAvailable(): Promise<boolean> {
    return !!this.apiKey;
  }

  async complete(prompt: string): Promise<string> {
    const res = await fetch(this.baseUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-api-key': this.apiKey,
        'anthropic-version': '2023-06-01',
      },
      body: JSON.stringify({
        model: this.model,
        max_tokens: 1024,
        messages: [{ role: 'user', content: prompt }],
      }),
      signal: AbortSignal.timeout(30000),
    });
    if (!res.ok) throw new Error(`API error: ${res.status}`);
    const data = await res.json() as { content: Array<{ text: string }> };
    return data.content[0]?.text ?? '';
  }

  async completeBatch(prompts: string[]): Promise<string[]> {
    return Promise.all(prompts.map(p => this.complete(p)));
  }
}
