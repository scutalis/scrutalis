import { hexToBytes } from './bigIntUtil'
import { proofToJson, makeChaumPedersenProof, AGGREGATE_RANGE_PROOF_SEPARATOR } from './chaumPedersen'
import type { ChaumPedersenProofJson } from './chaumPedersen'
import { addCiphertexts, encrypt } from './elgamal'
import type { ElGamalCiphertext } from './elgamal'
import { ElementModQ, elementModPFromHex, elementModPToHex, elementModQToHex } from './group'

/** La clé publique du scrutin n'est pas dans le sous-groupe d'ordre Q : rien n'est chiffré avec elle. */
export class InvalidScrutinKeyError extends Error {
  constructor() {
    super('scrutin key is not in the order-Q subgroup')
    this.name = 'InvalidScrutinKeyError'
  }
}

export interface EncryptedAnswer {
  answerId: string
  pad: string
  data: string
  proof: ChaumPedersenProofJson[]
}

export interface QuestionSelectionProof {
  questionId: string
  proof: ChaumPedersenProofJson[]
}

export interface EncryptedBallot {
  answers: EncryptedAnswer[]
  questionProofs: QuestionSelectionProof[]
}

/** L'aléa d'un chiffré : gardé en mémoire jusqu'au dépôt (puis oublié) ou à la vérification (puis révélé). */
export interface AnswerNonce {
  answerId: string
  nonce: string
}

/** Un bulletin chiffré et ses aléas, que seul [encryptBallotWithNonces] rend (défi de Benaloh). */
export interface SealedBallot {
  ballot: EncryptedBallot
  nonces: AnswerNonce[]
}

export interface QuestionSelections {
  questionId: string
  answers: { answerId: string; chosen: boolean }[]
}

/**
 * Encrypts an entire ballot client-side — one ciphertext + Chaum-Pedersen proof per answer of
 * every question on the referendum (not just the chosen ones: a real ballot always covers every
 * possible answer, encrypting 1 for the one selected and 0 for the rest, otherwise which answer
 * even *got* a ciphertext would trivially reveal the choice), plus one additional aggregate proof
 * per question: that the homomorphic sum of that question's answer ciphertexts also encodes 0 or
 * 1. A per-answer proof alone only shows *that one answer* is 0 or 1 — nothing stops several
 * answers of the same single-choice question all encoding 1 — the aggregate proof is what closes
 * that gap (security-audit finding, 2026-08-03). This is the only place a voter's selection is
 * ever expressed as a plaintext integer — it never leaves this function, let alone the browser.
 * See `com.ballot.evoting.service.EncryptedBallotService` on the backend, which verifies both
 * kinds of proof, never sees a plaintext choice.
 */
export function encryptBallot(questions: QuestionSelections[], jointPublicKeyHex: string, extendedBaseHashHex: string): EncryptedBallot {
  return encryptBallotWithNonces(questions, jointPublicKeyHex, extendedBaseHashHex).ballot
}

/**
 * [encryptBallot], en gardant l'aléa de chaque chiffré (défi de Benaloh, décision du 2026-11-29) : le votant peut
 * vérifier ce bulletin avant de le déposer. Les aléas révélés, il est annulé et un nouveau est chiffré, avec de nouveaux
 * aléas ; ceux du bulletin déposé ne quittent jamais le navigateur (absence de reçu, ANSSI R30).
 */
export function encryptBallotWithNonces(questions: QuestionSelections[], jointPublicKeyHex: string, extendedBaseHashHex: string): SealedBallot {
  const publicKey = elementModPFromHex(jointPublicKeyHex)
  // La clé du scrutin est un produit d'engagements g^a : hors du sous-groupe d'ordre Q, elle est fausse.
  if (!publicKey.isValidResidue()) throw new InvalidScrutinKeyError()
  const extendedBaseHash = hexToBytes(extendedBaseHashHex)

  const answers: EncryptedAnswer[] = []
  const nonces: AnswerNonce[] = []
  const questionProofs: QuestionSelectionProof[] = []

  for (const question of questions) {
    let aggregateCiphertext: ElGamalCiphertext | null = null
    let aggregateNonce = ElementModQ.ZERO
    let selectedCount = 0

    for (const { answerId, chosen } of question.answers) {
      const plaintext = chosen ? 1 : 0
      const nonce = ElementModQ.random(1)
      const ciphertext = encrypt(plaintext, publicKey, nonce)
      const proof = makeChaumPedersenProof(ciphertext, plaintext, 1, nonce, publicKey, extendedBaseHash)
      answers.push({
        answerId,
        pad: elementModPToHex(ciphertext.pad),
        data: elementModPToHex(ciphertext.data),
        proof: proofToJson(proof),
      })
      nonces.push({ answerId, nonce: elementModQToHex(nonce) })

      aggregateCiphertext = aggregateCiphertext ? addCiphertexts(aggregateCiphertext, ciphertext) : ciphertext
      aggregateNonce = aggregateNonce.plus(nonce)
      selectedCount += plaintext
    }

    if (aggregateCiphertext) {
      const questionProof = makeChaumPedersenProof(
        aggregateCiphertext,
        selectedCount,
        1,
        aggregateNonce,
        publicKey,
        extendedBaseHash,
        AGGREGATE_RANGE_PROOF_SEPARATOR
      )
      questionProofs.push({ questionId: question.questionId, proof: proofToJson(questionProof) })
    }
  }

  return { ballot: { answers, questionProofs }, nonces }
}
