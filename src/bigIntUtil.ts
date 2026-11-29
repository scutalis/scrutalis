/**
 * Modular exponentiation via square-and-multiply — native BigInt has no built-in modPow. Its running time
 * depends on the exponent's bits: only for PUBLIC exponents (proof checks, subgroup checks). A secret exponent
 * goes through [secretModPow].
 */
export function modPow(base: bigint, exponent: bigint, modulus: bigint): bigint {
  if (modulus === 1n) return 0n
  let result = 1n
  let b = base % modulus
  let e = exponent
  while (e > 0n) {
    if (e & 1n) result = (result * b) % modulus
    e >>= 1n
    b = (b * b) % modulus
  }
  return result
}

const WINDOW_BITS = 4
const WINDOW_SIZE = 1 << WINDOW_BITS
const DIGIT_MASK = BigInt(WINDOW_SIZE - 1)
/** Bits of the random multiple of the group order added to a secret exponent ([secretModPow]). */
export const BLINDING_BITS = 64

/** `-1n` (all ones) when `a === b`, `0n` otherwise, computed without a branch on either (both in [0, 16)). */
function equalMask(a: number, b: number): bigint {
  return -BigInt(((a ^ b) - 1) >>> 31)
}

/** `table[digit]`, read by touching every entry the same way whatever `digit` is. */
function selectEntry(table: ReadonlyArray<bigint>, digit: number): bigint {
  let selected = 0n
  for (let j = 0; j < table.length; j++) selected |= table[j] & equalMask(j, digit)
  return selected
}

/**
 * Fixed-window exponentiation over exactly [exponentBits] bits: the same sequence of squarings and
 * multiplications whatever the exponent — a zero digit still multiplies (by `table[0] = 1`) and leading zero
 * bits are processed like any other. [mulMod] is injectable so the tests can record that sequence.
 */
export function fixedWindowModPow(
  base: bigint,
  exponent: bigint,
  modulus: bigint,
  exponentBits: number,
  mulMod: (a: bigint, b: bigint) => bigint = (a, b) => (a * b) % modulus
): bigint {
  if (exponent < 0n || exponent >> BigInt(exponentBits) !== 0n) throw new Error('exponent does not fit in the given bits')
  const b = base % modulus
  const table = [1n % modulus]
  for (let j = 1; j < WINDOW_SIZE; j++) table.push(mulMod(table[j - 1], b))
  let result = 1n % modulus
  for (let w = Math.ceil(exponentBits / WINDOW_BITS) - 1; w >= 0; w--) {
    for (let s = 0; s < WINDOW_BITS; s++) result = mulMod(result, result)
    const digit = Number((exponent >> BigInt(w * WINDOW_BITS)) & DIGIT_MASK)
    result = mulMod(result, selectEntry(table, digit))
  }
  return result
}

/** A uniform integer of [bits] bits from Web Crypto — see [secretModPow] for why not the mixed stream. */
function randomBlinding(bits: number): bigint {
  const bytes = new Uint8Array(Math.ceil(bits / 8))
  crypto.getRandomValues(bytes)
  let value = 0n
  for (const byte of bytes) value = (value << 8n) | BigInt(byte)
  return value
}

/**
 * `base^exponent mod modulus` for a SECRET exponent (décision du 2026-11-29) : a ballot nonce, a guardian's
 * polynomial coefficient or share, a proof nonce. Two counter-measures against timing side channels:
 * - exponent blinding: `exponent + k·order` with a fresh random `k` of [BLINDING_BITS] bits, so two
 *   exponentiations with the same secret never run on the same bits;
 * - a fixed-window ladder over a fixed number of bits with a branch-free table read ([fixedWindowModPow]).
 *
 * Requires `base^order = 1` (an element of the order-`order` subgroup: g, the scrutin key, a ballot's pad),
 * without which the blinding changes the result. `k` comes straight from Web Crypto, not from the stream mixed
 * with the server's seed (entropy.ts): it never shows in any output and only hides timings, so a weak `k`
 * cannot weaken a result, while drawing it from that stream would shift every draw that follows.
 *
 * LIMIT: JavaScript BigInt multiplication and reduction are not constant-time themselves (their cost can follow
 * the operands' size), and the engine is out of reach. This removes the exponent's bits from the timing, the
 * main leak of square-and-multiply; it is not a constant-time guarantee at the machine level.
 */
export function secretModPow(base: bigint, exponent: bigint, modulus: bigint, order: bigint): bigint {
  const blinded = exponent + randomBlinding(BLINDING_BITS) * order
  return fixedWindowModPow(base, blinded, modulus, order.toString(2).length + BLINDING_BITS + 1)
}

/** Modular multiplicative inverse of `value` mod a prime `modulus`, via Fermat's little theorem. */
export function modInversePrime(value: bigint, modulus: bigint): bigint {
  return modPow(value, modulus - 2n, modulus)
}

/** True modulo (always non-negative), since bigint `%` keeps the sign of the dividend. */
export function mod(value: bigint, modulus: bigint): bigint {
  const m = value % modulus
  return m >= 0n ? m : m + modulus
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map(b => b.toString(16).padStart(2, '0'))
    .join('')
}

/**
 * Strict: anything but pairs of hexadecimal digits is refused. `parseInt` alone would read `"0g"`
 * as 0, `" f"` as 15 and `"zz"` as NaN (stored as 0) — a malformed hash from the server would then
 * silently become other bytes. Same strictness as `BigInt('0x' + hex)` in `group.ts`.
 */
export function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0) throw new Error('hex string must have an even length')
  if (!/^[0-9a-fA-F]*$/.test(hex)) throw new Error('hex string must contain only hexadecimal digits')
  const bytes = new Uint8Array(hex.length / 2)
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = Number.parseInt(hex.substring(i * 2, i * 2 + 2), 16)
  }
  return bytes
}

/** Fixed-width big-endian encoding, zero-padded — mirrors the backend's `BigInteger.toFixedBytes`. */
export function toFixedBytes(value: bigint, nbytes: number): Uint8Array {
  let hex = value.toString(16)
  if (hex.length % 2 !== 0) hex = '0' + hex
  const raw = hexToBytes(hex)
  if (raw.length > nbytes) throw new Error(`value does not fit in ${nbytes} bytes`)
  const padded = new Uint8Array(nbytes)
  padded.set(raw, nbytes - raw.length)
  return padded
}

/** Fixed 4-byte big-endian encoding of a non-negative integer (spec section 5.1.3, assumes < 2^31). */
export function intToFourBytesBigEndian(value: number): Uint8Array {
  if (value < 0) throw new Error('value must be non-negative')
  return new Uint8Array([(value >>> 24) & 0xff, (value >>> 16) & 0xff, (value >>> 8) & 0xff, value & 0xff])
}

export function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  const total = arrays.reduce((sum, a) => sum + a.length, 0)
  const result = new Uint8Array(total)
  let offset = 0
  for (const a of arrays) {
    result.set(a, offset)
    offset += a.length
  }
  return result
}
