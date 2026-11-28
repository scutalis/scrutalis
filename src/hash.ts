import { hmac } from '@noble/hashes/hmac.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { concatBytes, intToFourBytesBigEndian } from './bigIntUtil'
import { ElementModP, ElementModQ } from './group'

export type HashElement = Uint8Array | number | string | ElementModP | ElementModQ | HashElement[]

/**
 * The hash function H used throughout ElectionGuard: HMAC-SHA-256, used as a general-purpose
 * random oracle rather than a MAC. `key` is always a fixed 32-byte value, and `elements` are the
 * domain-separated values being hashed — see spec 2.0.0 eq 105. Faithful port of the backend's
 * `com.ballot.evoting.crypto.hashFunction` — must stay byte-for-byte identical to it.
 */
export function hashFunction(key: Uint8Array, ...elements: HashElement[]): Uint8Array {
  const parts: Uint8Array[] = []
  const addElement = (element: HashElement): void => {
    if (Array.isArray(element)) {
      element.forEach(addElement)
    } else if (element instanceof Uint8Array) {
      parts.push(element)
    } else if (typeof element === 'number') {
      parts.push(intToFourBytesBigEndian(element))
    } else if (typeof element === 'string') {
      parts.push(new TextEncoder().encode(element))
    } else if (element instanceof ElementModP || element instanceof ElementModQ) {
      parts.push(element.byteArray())
    } else {
      throw new Error(`unsupported type in hashFunction: ${typeof element}`)
    }
  }
  elements.forEach(addElement)
  return hmac(sha256, key, concatBytes(...parts))
}

export function bytesToElementModQ(bytes: Uint8Array): ElementModQ {
  let value = 0n
  for (const b of bytes) value = (value << 8n) | BigInt(b)
  return ElementModQ.of(value)
}
