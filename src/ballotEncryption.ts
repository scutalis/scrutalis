import { hexToBytes } from './bigIntUtil'
import { proofToJson, makeChaumPedersenProof, AGGREGATE_RANGE_PROOF_SEPARATOR } from './chaumPedersen'
import type { ChaumPedersenProofJson } from './chaumPedersen'
import { addCiphertexts, encrypt } from './elgamal'
import type { ElGamalCiphertext } from './elgamal'
import { ElementModQ, elementModPFromHex, elementModPToHex } from './group'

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
export function encryptBallot(
  questions: QuestionSelections[],
  jointPublicKeyHex: string,
  extendedBaseHashHex: string
): EncryptedBallot {
  const publicKey = elementModPFromHex(jointPublicKeyHex)
  const extendedBaseHash = hexToBytes(extendedBaseHashHex)

  const answers: EncryptedAnswer[] = []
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

  return { answers, questionProofs }
}
