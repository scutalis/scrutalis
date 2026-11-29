import { G as GENERATOR, P, P_BYTE_LENGTH, Q, Q_BYTE_LENGTH } from './electionGuardParams'
import { mod, modPow, secretModPow, toFixedBytes } from './bigIntUtil'
import { randomBytes } from './entropy'

/** An element of Z_p (the 4096-bit modulus group). Mirrors the backend's `ElementModP`. */
export class ElementModP {
  readonly value: bigint

  constructor(value: bigint) {
    if (value < 0n || value >= P) throw new Error('value out of range for mod p')
    this.value = value
  }

  byteArray(): Uint8Array {
    return toFixedBytes(this.value, P_BYTE_LENGTH)
  }

  /** `this^exponent` for a PUBLIC exponent (proof checks): fast, its timing follows the exponent. */
  powP(exponent: ElementModQ): ElementModP {
    return new ElementModP(modPow(this.value, exponent.value, P))
  }

  /**
   * `this^exponent` for a SECRET exponent — nonce, coefficient, share: blinded fixed-window ladder
   * ([secretModPow]). `this` must belong to the order-Q subgroup (g, the scrutin key, a pad).
   */
  powSecret(exponent: ElementModQ): ElementModP {
    return new ElementModP(secretModPow(this.value, exponent.value, P, Q))
  }

  /** Verification that this element is a valid member of the order-Q subgroup (spec 3.1.2). */
  isValidResidue(): boolean {
    return modPow(this.value, Q, P) === 1n
  }

  times(other: ElementModP): ElementModP {
    return new ElementModP((this.value * other.value) % P)
  }

  static readonly ONE = new ElementModP(1n)
  static readonly G = new ElementModP(GENERATOR)
}

/** An element of Z_q (the 256-bit exponent/scalar field). Mirrors the backend's `ElementModQ`. */
export class ElementModQ {
  readonly value: bigint

  constructor(value: bigint) {
    if (value < 0n || value >= Q) throw new Error('value out of range for mod q')
    this.value = value
  }

  byteArray(): Uint8Array {
    return toFixedBytes(this.value, Q_BYTE_LENGTH)
  }

  isZero(): boolean {
    return this.value === 0n
  }

  plus(other: ElementModQ): ElementModQ {
    return new ElementModQ((this.value + other.value) % Q)
  }

  minus(other: ElementModQ): ElementModQ {
    return this.plus(other.negate())
  }

  times(other: ElementModQ): ElementModQ {
    return new ElementModQ((this.value * other.value) % Q)
  }

  negate(): ElementModQ {
    return this.isZero() ? this : new ElementModQ(Q - this.value)
  }

  static readonly ZERO = new ElementModQ(0n)

  static of(value: bigint): ElementModQ {
    return new ElementModQ(((value % Q) + Q) % Q)
  }

  static fromNumber(i: number): ElementModQ {
    if (i < 0) throw new Error('negative values are not representable directly, use negate()')
    return ElementModQ.of(BigInt(i))
  }

  /**
   * Cryptographically random element of Z_q, optionally excluding [0, minimum). Rejection
   * sampling, not `% Q` — mirrors the backend's `ElementModQ.random` (security-audit finding,
   * 2026-08-03): a naive mod is slightly biased since Q is a 256-bit prime very close to 2^256.
   * Bytes from [randomBytes]: Web Crypto mixed with the server's randomness (décision du 2026-11-29).
   */
  static random(minimum = 0): ElementModQ {
    while (true) {
      const bytes = randomBytes(Q_BYTE_LENGTH)
      let candidate = 0n
      for (const b of bytes) candidate = (candidate << 8n) | BigInt(b)
      if (candidate >= Q) continue
      if (candidate >= BigInt(minimum)) return new ElementModQ(candidate)
    }
  }
}

/** `g^exponent` for a PUBLIC exponent (proof checks). */
export function gPowP(exponent: ElementModQ): ElementModP {
  return ElementModP.G.powP(exponent)
}

/** `g^exponent` for a SECRET exponent — see [ElementModP.powSecret]. */
export function gPowSecret(exponent: ElementModQ): ElementModP {
  return ElementModP.G.powSecret(exponent)
}

export function elementModQFromHex(hex: string): ElementModQ {
  return ElementModQ.of(BigInt('0x' + hex))
}

export function elementModPFromHex(hex: string): ElementModP {
  return new ElementModP(mod(BigInt('0x' + hex), P))
}

export function elementModPToHex(value: ElementModP): string {
  return value.value.toString(16)
}

export function elementModQToHex(value: ElementModQ): string {
  return value.value.toString(16)
}
