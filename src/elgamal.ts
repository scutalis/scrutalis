import { ElementModP, ElementModQ, gPowSecret } from './group'

/**
 * "Exponential ElGamal" as used by ElectionGuard 2.0 — faithful port of the backend's
 * `com.ballot.evoting.crypto.ElGamalCiphertext`/`encrypt`. Only encryption is ported here: the
 * browser never needs to decrypt (only the server, after collecting a quorum of guardian shares,
 * ever does).
 */
export interface ElGamalCiphertext {
  readonly pad: ElementModP
  readonly data: ElementModP
}

/**
 * Encrypts a small non-negative integer (0 or 1 for a referendum selection indicator) under
 * `publicKey`. Enc(m, ξ) = (g^ξ mod p, K^(ξ+m) mod p) — spec 2.0.0 eq 24.
 */
export function encrypt(plaintext: number, publicKey: ElementModP, nonce: ElementModQ): ElGamalCiphertext {
  if (plaintext < 0) throw new Error('cannot encrypt a negative value')
  if (nonce.isZero()) throw new Error('encryption nonce must not be zero')
  const pad = gPowSecret(nonce)
  const data = publicKey.powSecret(nonce.plus(ElementModQ.fromNumber(plaintext)))
  return { pad, data }
}

/** Homomorphically "adds" two ciphertexts by piecewise multiplication (mod p) — mirrors the backend's `ElGamalCiphertext.plus`. */
export function addCiphertexts(a: ElGamalCiphertext, b: ElGamalCiphertext): ElGamalCiphertext {
  return { pad: a.pad.times(b.pad), data: a.data.times(b.data) }
}
