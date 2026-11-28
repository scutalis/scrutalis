/** Modular exponentiation via square-and-multiply — native BigInt has no built-in modPow. */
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
