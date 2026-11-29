import { modInversePrime, hexToBytes } from './bigIntUtil'
import { Q } from './electionGuardParams'
import { ElementModP, ElementModQ, elementModPFromHex, elementModPToHex, elementModQFromHex, elementModQToHex, gPowP, gPowSecret } from './group'
import { bytesToElementModQ, hashFunction } from './hash'

/**
 * Vérification du dépouillement dans le navigateur (ANSSI R64/R73, décision du 2026-11-27) — miroir exact de
 * `com.ballot.evoting.crypto.DecryptionProof` (même hachage, même séparateur, même vecteur de test). Pour chaque
 * réponse : chaque déchiffrement partiel `M_i = A^(s_i)` prouve `log_g(K_i) = log_A(M_i)`, où `K_i` se recalcule à
 * partir des engagements publics des garants, puis `B = (Π M_i^(λ_i)) · K^t` pour le résultat publié `t`.
 */
const DECRYPTION_PROOF_SEPARATOR = new Uint8Array([0x30])

/** Les données publiques reçues (forme de `TallyVerificationDto`), en hexadécimal. */
/** Le total chiffré à déchiffrer n'est pas dans le sous-groupe d'ordre Q : la part n'y est pas appliquée. */
export class InvalidTallyError extends Error {
  constructor() {
    super('tally pad is not in the order-Q subgroup')
    this.name = 'InvalidTallyError'
  }
}

export interface TallyVerificationData {
  jointPublicKey: string
  extendedBaseHash: string
  quorum: number
  guardians: ReadonlyArray<{ guardianIndex: number; coefficientCommitments: ReadonlyArray<string> }>
  answers: ReadonlyArray<AnswerDecryptionData>
}

export interface AnswerDecryptionData {
  answer: string
  pad: string
  data: string
  result: number
  partials: ReadonlyArray<{ guardianIndex: number; share: string; challenge: string; response: string }>
}

/** `verified` : résultat prouvé ; `invalid` : une preuve ou le résultat ne tient pas ; `unproved` : scrutin dépouillé avant les preuves. */
export type AnswerCheck = 'verified' | 'invalid' | 'unproved'

interface Guardian {
  index: number
  commitments: ElementModP[]
}

interface ProvedShare {
  guardianIndex: number
  share: ElementModP
  c: ElementModQ
  r: ElementModQ
}

const toQ = (i: number) => ElementModQ.fromNumber(i)

/** `K_i = Π_j Π_t K_jt^(i^t)` : `g^(s_i)`, d'après les seuls engagements publics (Horner dans le groupe). */
export function guardianShareKey(guardianIndex: number, guardians: ReadonlyArray<Guardian>): ElementModP {
  const x = toQ(guardianIndex)
  return guardians
    .map(g => [...g.commitments].reverse().reduce((acc, k) => acc.powP(x).times(k), ElementModP.ONE))
    .reduce((a, b) => a.times(b), ElementModP.ONE)
}

/** `λ_i = Π_{j≠i} (0 - j) / (i - j) mod q`, comme `lagrangeCoefficientAtZero` côté serveur. */
export function lagrangeCoefficientAtZero(index: number, otherIndices: ReadonlyArray<number>): ElementModQ {
  return otherIndices.reduce((acc, j) => {
    const numerator = ElementModQ.of(BigInt(-j))
    const denominator = ElementModQ.of(BigInt(index - j))
    return acc.times(ElementModQ.of(numerator.value * modInversePrime(denominator.value, Q)))
  }, ElementModQ.of(1n))
}

function challenge(he: Uint8Array, p: ProvedShare, shareKey: ElementModP, pad: ElementModP, data: ElementModP, a: ElementModP, b: ElementModP) {
  return bytesToElementModQ(hashFunction(he, DECRYPTION_PROOF_SEPARATOR, p.guardianIndex, shareKey, pad, data, a, b, p.share))
}

/** Un déchiffrement partiel et sa preuve, en hexadécimal (forme de `PartialDecryptionJson`). */
export interface PartialDecryptionJson {
  guardianIndex: number
  share: string
  challenge: string
  response: string
}

/**
 * Déchiffrement partiel prouvé, calculé dans le navigateur du garant (CNIL 3-04, ANSSI R73 — décision du
 * 2026-11-28) : `M = A^s` et la preuve de Chaum-Pedersen `log_g(K_i) = log_A(M)`, exactement comme
 * `partialDecryptionWithProof` côté serveur. Seuls `M` et la preuve quittent le navigateur, jamais `s`.
 */
export function provePartialDecryption(
  guardianIndex: number,
  secretShare: ElementModQ,
  shareKey: ElementModP,
  ciphertext: { pad: ElementModP; data: ElementModP },
  he: Uint8Array,
  nonce: ElementModQ = ElementModQ.random(1)
): PartialDecryptionJson {
  // Un total hors du sous-groupe d'ordre Q ferait fuir des bits de la part (petit sous-groupe) et fausserait le masquage.
  if (!ciphertext.pad.isValidResidue()) throw new InvalidTallyError()
  const share = ciphertext.pad.powSecret(secretShare)
  const proved = { guardianIndex, share, c: ElementModQ.ZERO, r: ElementModQ.ZERO }
  const c = challenge(he, proved, shareKey, ciphertext.pad, ciphertext.data, gPowSecret(nonce), ciphertext.pad.powSecret(nonce))
  return { guardianIndex, share: elementModPToHex(share), challenge: elementModQToHex(c), response: elementModQToHex(nonce.minus(c.times(secretShare))) }
}

function partialVerifies(he: Uint8Array, p: ProvedShare, shareKey: ElementModP, pad: ElementModP, data: ElementModP): boolean {
  if (!p.share.isValidResidue()) return false
  const a = gPowP(p.r).times(shareKey.powP(p.c))
  const b = pad.powP(p.r).times(p.share.powP(p.c))
  return challenge(he, p, shareKey, pad, data, a, b).value === p.c.value
}

function wellFormed(indices: number[], quorum: number, guardians: ReadonlyArray<Guardian>, result: number): boolean {
  const known = new Set(guardians.map(g => g.index))
  return result >= 0 && indices.length >= quorum && new Set(indices).size === indices.length && indices.every(i => known.has(i))
}

/** Vérifie un total publié avec les seules données publiques. */
export function checkAnswer(answer: AnswerDecryptionData, context: { key: ElementModP; he: Uint8Array; quorum: number; guardians: Guardian[] }): AnswerCheck {
  if (answer.partials.length === 0) return 'unproved'
  const pad = elementModPFromHex(answer.pad)
  const data = elementModPFromHex(answer.data)
  const partials: ProvedShare[] = answer.partials.map(p => ({
    guardianIndex: p.guardianIndex,
    share: elementModPFromHex(p.share),
    c: elementModQFromHex(p.challenge),
    r: elementModQFromHex(p.response),
  }))
  const indices = partials.map(p => p.guardianIndex)
  if (!wellFormed(indices, context.quorum, context.guardians, answer.result) || !pad.isValidResidue() || !data.isValidResidue()) return 'invalid'
  if (!partials.every(p => partialVerifies(context.he, p, guardianShareKey(p.guardianIndex, context.guardians), pad, data))) return 'invalid'
  const combined = partials
    .map(p => p.share.powP(lagrangeCoefficientAtZero(p.guardianIndex, indices.filter(i => i !== p.guardianIndex))))
    .reduce((a, b) => a.times(b), ElementModP.ONE)
  return data.value === combined.times(context.key.powP(toQ(answer.result))).value ? 'verified' : 'invalid'
}

/** Vérifie chaque réponse ; le résultat est indexé par identifiant public de réponse. */
export function checkTally(tally: TallyVerificationData): Map<string, AnswerCheck> {
  const context = {
    key: elementModPFromHex(tally.jointPublicKey),
    he: hexToBytes(tally.extendedBaseHash),
    quorum: tally.quorum,
    guardians: tally.guardians.map(g => ({ index: g.guardianIndex, commitments: g.coefficientCommitments.map(elementModPFromHex) })),
  }
  return new Map(tally.answers.map(a => [a.answer, checkAnswer(a, context)]))
}
