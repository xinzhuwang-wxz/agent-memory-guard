/**
 * External inversion provider interface.
 *
 * Implementations can wrap third-party embedding inversion services
 * (e.g., vec2text) for Stage 4 deep inversion verification.
 */
export interface ExternalInversionProvider {
  /** Human-readable name of the provider */
  readonly name: string;

  /**
   * Attempt to invert an embedding vector back to text.
   * Returns the reconstructed text, or null if inversion failed.
   */
  invert(vector: number[], dimensions: number): Promise<string | null>;

  /** Check if the provider service is reachable */
  healthCheck(): Promise<boolean>;
}
