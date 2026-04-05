/** Generates sequential finding IDs with a given prefix. */
export class FindingIdGenerator {
  private counter = 0;

  constructor(private prefix: string) {}

  next(): string {
    return `${this.prefix}-${++this.counter}`;
  }

  reset(): void {
    this.counter = 0;
  }
}
