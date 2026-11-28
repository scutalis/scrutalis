import type { HashElement } from './hash'
import { bytesToElementModQ, hashFunction } from './hash'
import { ElementModQ } from './group'

/**
 * Deterministic sequence of pseudo-random [ElementModQ] values derived from a seed and a
 * disambiguating label. Same seed + same label always yields the same sequence — faithful port of
 * the backend's `com.ballot.evoting.crypto.Nonces`.
 */
export class Nonces {
  private readonly internalSeed: Uint8Array

  constructor(seed: ElementModQ, ...headers: HashElement[]) {
    this.internalSeed = headers.length > 0 ? hashFunction(seed.byteArray(), ...headers) : seed.byteArray()
  }

  get(index: number): ElementModQ {
    return bytesToElementModQ(hashFunction(this.internalSeed, index))
  }

  take(n: number): ElementModQ[] {
    return Array.from({ length: n }, (_, i) => this.get(i))
  }
}
