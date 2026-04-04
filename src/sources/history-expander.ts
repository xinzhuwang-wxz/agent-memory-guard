/**
 * Expand [Pasted text #N] references in Claude Code conversation history.
 *
 * Claude Code stores pasted content separately and replaces it with
 * placeholder tokens like "[Pasted text #1]" in the conversation JSONL.
 * This module resolves those references so scanners see the full content.
 */

/**
 * Replace [Pasted text #N] tokens with the actual content from the paste store.
 * Unresolved references are left as-is.
 */
export function expandPasteReferences(text: string, pasteStore: Map<string, string>): string {
  return text.replace(/\[Pasted text #(\d+)\]/g, (_match, id: string) => {
    return pasteStore.get(id) ?? _match;
  });
}

/** Shape of a paste event in Claude Code's JSONL format */
interface PasteEvent {
  type?: string;
  event?: string;
  pasteId?: string | number;
  id?: string | number;
  content?: string;
  text?: string;
  data?: string;
}

/**
 * Build a paste store from conversation JSONL lines.
 *
 * Recognises these patterns:
 *   {"type":"paste","pasteId":1,"content":"..."}
 *   {"event":"paste","id":2,"text":"..."}
 *   {"type":"pastedContent","id":"3","data":"..."}
 */
export function buildPasteStore(lines: string[]): Map<string, string> {
  const store = new Map<string, string>();

  for (const raw of lines) {
    const line = raw.trim();
    if (!line) continue;

    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch {
      continue;
    }

    if (typeof parsed !== 'object' || parsed === null) continue;
    const obj = parsed as PasteEvent;

    const isPaste =
      obj.type === 'paste' ||
      obj.type === 'pastedContent' ||
      obj.event === 'paste';

    if (!isPaste) continue;

    const rawId = obj.pasteId ?? obj.id;
    if (rawId === undefined || rawId === null) continue;

    const id = String(rawId);
    const content = obj.content ?? obj.text ?? obj.data;

    if (typeof content === 'string' && content.length > 0) {
      store.set(id, content);
    }
  }

  return store;
}
