import { ElementModP, ElementModQ, elementModQToHex, gPowP, gPowSecret } from './group'
import { bytesToElementModQ, hashFunction } from './hash'
import type { ElGamalCiphertext } from './elgamal'
import { Nonces } from './nonces'

export interface ChaumPedersenProof {
  readonly c: ElementModQ
  readonly r: ElementModQ
}

export interface ChaumPedersenRangeProof {
  readonly proofs: ChaumPedersenProof[]
}

/** Wire shape expected by the backend's `com.ballot.evoting.dto.ChaumPedersenProofJson`. */
export interface ChaumPedersenProofJson {
  readonly challenge: string
  readonly response: string
}

export function proofToJson(proof: ChaumPedersenRangeProof): ChaumPedersenProofJson[] {
  return proof.proofs.map(p => ({ challenge: elementModQToHex(p.c), response: elementModQToHex(p.r) }))
}

const RANGE_PROOF_SEPARATOR = new Uint8Array([0x21])

/**
 * Distinct from `RANGE_PROOF_SEPARATOR` on purpose — see the backend's
 * `com.ballot.evoting.crypto.AGGREGATE_RANGE_PROOF_SEPARATOR` for why: domain-separates the
 * per-answer proof from the per-question selection-limit proof so one can never be replayed as
 * the other.
 */
export const AGGREGATE_RANGE_PROOF_SEPARATOR = new Uint8Array([0x22])

/**
 * Proves that `ciphertext` encrypts `vote` (0..`limit`), given the encryption `nonce` used to
 * produce it. Faithful port of the backend's `com.ballot.evoting.crypto.makeChaumPedersenProof` —
 * must stay byte-for-byte identical to it, since the server verifies this proof without any
 * secret, purely from its own recomputation of the same hash.
 */
export function makeChaumPedersenProof(
  ciphertext: ElGamalCiphertext,
  vote: number,
  limit: number,
  nonce: ElementModQ,
  publicKey: ElementModP,
  extendedBaseHash: Uint8Array,
  separator: Uint8Array = RANGE_PROOF_SEPARATOR
): ChaumPedersenRangeProof {
  if (vote < 0 || vote > limit) throw new Error(`vote ${vote} must be in 0..${limit}`)
  if (nonce.isZero()) throw new Error('nonce must not be zero')

  const randomU = new Nonces(nonce, 'range-chaum-pedersen-proof').take(limit + 1)
  const randomC = new Nonces(nonce, 'range-chaum-pedersen-proof-constants').take(limit + 1)

  const { pad: alpha, data: beta } = ciphertext

  const aList = randomU.map(u => gPowSecret(u))
  const bList = randomU.map((u, j) => {
    if (j === vote) return publicKey.powSecret(u)
    const diff = vote >= j ? ElementModQ.fromNumber(vote - j) : ElementModQ.fromNumber(j - vote).negate()
    return publicKey.powSecret(diff.times(randomC[j]).plus(u))
  })
  const abList = aList.flatMap((a, i) => [a, bList[i]])

  const c = bytesToElementModQ(hashFunction(extendedBaseHash, separator, publicKey, alpha, beta, abList))

  const cVote = randomC.reduce((acc, cj, j) => (j === vote ? acc : acc.minus(cj)), c)

  const proofs = randomU.map((u, j) => {
    const cj = j === vote ? cVote : randomC[j]
    return { c: cj, r: u.minus(cj.times(nonce)) }
  })

  return { proofs }
}

/**
 * Verifies a [ChaumPedersenRangeProof] against the (public) ciphertext — no secret material
 * needed. Not used by the production vote-casting flow (the server is the one that verifies, for
 * real security — see `com.ballot.evoting.service.EncryptedBallotService`); ported here purely so
 * this module's own test suite can check itself without depending on a live backend. Faithful port
 * of the backend's `ChaumPedersenRangeProof.verify`.
 */
export function verifyChaumPedersenProof(
  proof: ChaumPedersenRangeProof,
  ciphertext: ElGamalCiphertext,
  publicKey: ElementModP,
  extendedBaseHash: Uint8Array,
  limit: number,
  separator: Uint8Array = RANGE_PROOF_SEPARATOR
): boolean {
  if (proof.proofs.length !== limit + 1) return false

  const { pad: alpha, data: beta } = ciphertext
  if (!alpha.isValidResidue() || !beta.isValidResidue()) return false

  const abList = proof.proofs.flatMap((p, j) => {
    const a = gPowP(p.r).times(alpha.powP(p.c))
    const w = p.r.minus(ElementModQ.fromNumber(j).times(p.c))
    const b = publicKey.powP(w).times(beta.powP(p.c))
    return [a, b]
  })

  const c = bytesToElementModQ(hashFunction(extendedBaseHash, separator, publicKey, alpha, beta, abList))
  const cSum = proof.proofs.reduce((acc, p) => acc.plus(p.c), ElementModQ.ZERO)
  return cSum.value === c.value
}
