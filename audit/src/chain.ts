/**
 * The audit-chain writer.
 *
 * The work is split: the database enforces linkage,
 * ordering and fork-freedom, and deliberately does not compute the hash. This
 * is the half that computes it. The consequence of that split — that a chain
 * can link perfectly and still not verify — is not a gap to be closed; it is
 * why the verifier exists and why the export cannot claim more than it does.
 *
 * Every audit event the product writes goes through here. Nothing else may
 * compute a hash: two writers is two formats, and the second one is discovered
 * by a customer running the verifier over an export.
 */
import { CHAINED_FIELDS, hashEvent, chainFormatVersion, assertV2RecordKeys,
  type ChainFields, type ChainedField, type ChainFormatMetadata } from './canonical.ts';

export type { ChainFields, ChainedField, ChainFormatMetadata } from './canonical.ts';
export { CHAINED_FIELDS, canonicalize, hashEvent, formatTimestamp } from './canonical.ts';

/** Explicit capability: an older loaded writer cannot silently hash a v2 input as v1. */
export const CHAIN_FORMAT_VERSIONS: readonly number[] = Object.freeze([1, 2]);

/** What a caller supplies. Everything not named is absent. */
export type EventDraft = Partial<Record<ChainedField, string | number | null>> & ChainFormatMetadata;

export interface LinkedEvent {
  fields: ChainFields;
  hash: string;
}

/**
 * Link one event to its predecessor.
 *
 * `prevHash` is null only for the genesis record of a chain. Passing null for a
 * chain that already has records produces a second genesis — which the database
 * refuses (`audit_event_genesis` ties `seq = 0` to `prev_hash IS NULL`), so the
 * mistake surfaces as a constraint violation rather than as a fork. That is the
 * enforcement split working in the direction it was designed for.
 */
export function linkEvent(prevHash: string | null, draft: EventDraft): LinkedEvent {
  const version = chainFormatVersion(draft);
  if (version === 2) {
    assertV2RecordKeys(draft);
    for (const field of CHAINED_FIELDS) {
      if (Object.hasOwn(draft, field) && draft[field] === undefined) throw new Error(`undefined draft field: ${field}`);
    }
  }
  const fields = Object.fromEntries(
    CHAINED_FIELDS.map((f) => [f, f === 'prev_hash' ? prevHash : draft[f] ?? null]),
  ) as Record<ChainedField, string | number | null>;
  // Preserve presence, including invalid explicit undefined, rather than silently
  // discarding a supplied discriminator/evidence while filling optional v1 slots.
  for (const key of ['chain_format_version', 'evidence'] as const) {
    if (Object.hasOwn(draft, key)) Object.defineProperty(fields, key, { value: draft[key], enumerable: true });
  }
  return { fields, hash: hashEvent(fields) };
}

/**
 * Head state per chain key.
 *
 * A chain key is a cluster id where the event has one and the tenant id
 * otherwise (`audit_event_chain_key_matches`), so one writer serves many
 * chains and must never mix their heads. Keeping them in one map rather than
 * one writer per chain is what makes that a visible property of the type
 * instead of a convention someone has to remember.
 */
export interface ChainHead { seq: number; hash: string }

export class ChainWriter {
  private readonly heads = new Map<string, ChainHead>();

  /** Seed from what the database already holds, before writing anything. */
  adopt(chainKey: string, head: ChainHead | null): void {
    if (head === null) this.heads.delete(chainKey);
    else this.heads.set(chainKey, head);
  }

  head(chainKey: string): ChainHead | null {
    return this.heads.get(chainKey) ?? null;
  }

  /**
   * Produce the next event on a chain. Does NOT write it — the caller owns the
   * transaction, and the head only advances once `committed` is called, so a
   * rolled-back statement cannot leave the writer one ahead of the database.
   */
  next(chainKey: string, draft: EventDraft): LinkedEvent & { seq: number } {
    if (chainFormatVersion(draft) === 2) assertV2RecordKeys(draft);
    const head = this.heads.get(chainKey) ?? null;
    const seq = head === null ? 0 : head.seq + 1;
    const linked = linkEvent(head?.hash ?? null, { ...draft, chain_key: chainKey, seq });
    return { ...linked, seq };
  }

  /** Advance the head, after the insert has actually landed. */
  committed(chainKey: string, event: { seq: number; hash: string }): void {
    this.heads.set(chainKey, { seq: event.seq, hash: event.hash });
  }
}
