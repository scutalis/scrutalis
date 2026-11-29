import { hmac } from '@noble/hashes/hmac.js'
import { sha256 } from '@noble/hashes/sha2.js'

/**
 * Every cryptographic draw of the browser goes through [randomBytes] (décision du 2026-11-29): its own
 * Web Crypto output XORed with a stream derived from a seed the server served for this operation
 * (`POST /api/entropy`, `api/entropy.ts`). When the browser generator is sound, the XOR keeps the draws
 * uniform whatever the server sent, and the server learns nothing of them: never weaker than Web Crypto alone.
 *
 * What it covers: a faulty browser generator, against a third party who gets the data later without having
 * seen the seeds go by — the public ballot registry and its exports, a leak of the database (guardians' key
 * pieces, envelopes). Seeds are never stored nor logged.
 *
 * LIMIT — what it does NOT cover: Scrutalis itself. The server knows the seed it sends, and so does whoever
 * controls it or reads the traffic behind TLS termination. With a faulty browser generator, that party could
 * recompute a ballot's nonces (and link it to the voter) or a guardian's coefficients (and rebuild the tally
 * key, which CNIL 3-04 forbids the server to hold). Against Scrutalis, security rests on the browser generator
 * alone. Never present this mixing as a protection against the operator (page de conformité, ANSSI R3).
 *
 * The stream is HMAC-SHA256(seed, label ‖ counter): the seed is used up 32 bytes at a time, never twice
 * the same block, however many draws an operation makes (a ballot's nonces, rejection sampling).
 *
 * Without a seed, nothing is drawn: [EntropyUnavailableError], never a fallback to the browser alone.
 */
export const SERVER_SEED_BYTES = 32
const STREAM_LABEL = new TextEncoder().encode('scrutalis-entropy-v1')

export class EntropyUnavailableError extends Error {
  constructor() {
    super('server entropy unavailable')
    this.name = 'EntropyUnavailableError'
  }
}

interface Stream {
  readonly seed: Uint8Array
  counter: number
}

/** What [installServerSeed] returns: only good to hand back to [releaseServerSeed]. */
export type ServerSeedHandle = Readonly<Pick<Stream, 'seed'>>

let current: Stream | null = null

/** A seed for the operations that follow, until [releaseServerSeed] with the same value; returns that value. */
export function installServerSeed(seed: Uint8Array): ServerSeedHandle {
  if (seed.length !== SERVER_SEED_BYTES) throw new EntropyUnavailableError()
  const stream: Stream = { seed: Uint8Array.from(seed), counter: 0 }
  current = stream
  return stream
}

/** Forgets the seed [installServerSeed] returned [handle] for, unless a later operation replaced it. */
export function releaseServerSeed(handle: ServerSeedHandle) {
  if (current?.seed !== handle.seed) return
  handle.seed.fill(0)
  current = null
}

function streamBlock(stream: Stream): Uint8Array {
  const counter = new Uint8Array(4)
  new DataView(counter.buffer).setUint32(0, stream.counter++)
  const message = new Uint8Array(STREAM_LABEL.length + counter.length)
  message.set(STREAM_LABEL)
  message.set(counter, STREAM_LABEL.length)
  return hmac(sha256, stream.seed, message)
}

/** [length] random bytes: Web Crypto XOR the server stream. */
export function randomBytes(length: number): Uint8Array<ArrayBuffer> {
  const stream = current
  if (!stream) throw new EntropyUnavailableError()
  const bytes = globalThis.crypto.getRandomValues(new Uint8Array(length))
  for (let offset = 0; offset < length; offset += 32) {
    const block = streamBlock(stream)
    for (let i = 0; i < block.length && offset + i < length; i++) bytes[offset + i] ^= block[i]
  }
  return bytes
}
