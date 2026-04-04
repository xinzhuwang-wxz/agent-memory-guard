export interface LLMProvider {
  complete(prompt: string): Promise<string>;
  completeBatch(prompts: string[]): Promise<string[]>;
  isAvailable(): Promise<boolean>;
  name: string;
}
