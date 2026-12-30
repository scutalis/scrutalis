import { ballotFingerprintOf } from './ballotFingerprint'
import type { BallotCiphertext } from './ballotFingerprint'
import { P, Q } from './electionGuardParams'
import { ElementModP, ElementModQ, elementModPToHex, gPowP } from './group'

/**
 * Vérificateur d'un bulletin contesté (défi de Benaloh, décision du 2026-11-29, document/ANALYSE-BENALOH.md).
 *
 * Le votant a demandé à vérifier un bulletin que la page de vote venait de chiffrer et d'engager auprès du serveur ;
 * elle a révélé l'aléa de chaque chiffré. Ici, sur un autre appareil et une autre origine, tout est recalculé sans
 * faire confiance ni à la page de vote ni au serveur :
 *
 * 1. l'empreinte des chiffrés est celle que la page a affichée (sinon, ce n'est pas le bulletin engagé) ;
 * 2. pour chaque chiffré (pad, data) d'aléa r, soit (g^r, K^r) : il contient 0, soit (g^r, K^(r+1)) : il contient 1
 *    (ElGamal exponentiel d'ElectionGuard 2.0, Enc(m, r) = (g^r, K^(r+m))) ; tout autre chiffré trahit une page
 *    modifiée ;
 * 3. au plus une réponse choisie par question (aucune : vote blanc).
 *
 * Le choix ainsi lu est affiché en clair, avec les libellés publiés : au votant de le comparer avec le sien.
 */
export interface ChallengedAnswer extends BallotCiphertext {
  nonce: string
}

export interface ChallengedQuestion {
  id: string
  text?: string | null
  answers: { id: string; label?: string | null }[]
}

export interface ChallengedBallot {
  questions: ChallengedQuestion[]
  jointPublicKey: string
  ballotFingerprint: string
  answers: ChallengedAnswer[]
}

/** Le choix lu pour une question : la réponse choisie, ou null pour un vote blanc. */
export interface ReadChoice {
  questionId: string
  question: string
  answer: string | null
}

/** Pourquoi le bulletin ne prouve rien : la page de vote qui l'a chiffré n'est pas digne de confiance. */
export type ChallengeFailure =
  | 'fingerprint' // les chiffrés ne sont pas ceux dont la page a affiché l'empreinte
  | 'key' // clé du scrutin hors du sous-groupe d'ordre Q
  | 'answers' // réponses manquantes, en double ou étrangères au scrutin
  | 'nonce' // aléa hors de Z_q, ou chiffré qui n'est ni Enc(0, r) ni Enc(1, r)
  | 'overvote' // plusieurs réponses choisies à une même question

export type ChallengeVerdict = { ok: true; choices: ReadChoice[] } | { ok: false; failure: ChallengeFailure }

const HEX = /^[0-9a-f]+$/

/** Un entier hexadécimal canonique (minuscules, sans zéro de tête) strictement entre 0 et [bound], sinon null. */
function canonical(hex: string, bound: bigint): bigint | null {
  if (!HEX.test(hex) || (hex.length > 1 && hex.startsWith('0'))) return null
  const value = BigInt('0x' + hex)
  return value > 0n && value < bound ? value : null
}

/** 0 ou 1 si [answer] est bien le chiffrement de cette valeur avec son aléa, sinon null. */
function plaintextOf(answer: ChallengedAnswer, key: ElementModP): 0 | 1 | null {
  const r = canonical(answer.nonce, Q)
  if (r === null) return null
  const nonce = new ElementModQ(r)
  if (elementModPToHex(gPowP(nonce)) !== answer.pad) return null
  const keyPowR = key.powP(nonce)
  if (elementModPToHex(keyPowR) === answer.data) return 0
  return elementModPToHex(keyPowR.times(key)) === answer.data ? 1 : null
}

/** Les réponses lues de chaque question, ou l'échec qui les rend illisibles. */
function readChoices(ballot: ChallengedBallot, key: ElementModP): ChallengeVerdict {
  const byAnswer = new Map(ballot.answers.map(a => [a.answerId, a]))
  const expected = ballot.questions.flatMap(q => q.answers.map(a => a.id))
  if (byAnswer.size !== ballot.answers.length || expected.length !== byAnswer.size || expected.some(id => !byAnswer.has(id))) {
    return { ok: false, failure: 'answers' }
  }
  const choices: ReadChoice[] = []
  for (const question of ballot.questions) {
    const chosen: string[] = []
    for (const answer of question.answers) {
      const ciphertext = byAnswer.get(answer.id)
      const value = ciphertext ? plaintextOf(ciphertext, key) : null
      if (value === null) return { ok: false, failure: 'nonce' }
      if (value === 1) chosen.push(answer.label ?? '')
    }
    if (chosen.length > 1) return { ok: false, failure: 'overvote' }
    choices.push({ questionId: question.id, question: question.text ?? '', answer: chosen[0] ?? null })
  }
  return { ok: true, choices }
}

/**
 * 128 bits de l'empreinte. Avec 64, une page malhonnête pouvait préparer d'avance deux bulletins au même code, l'un juste
 * et l'autre truqué, montrer le premier à qui vérifie et déposer le second (test d'intrusion du 2026-12-29).
 */
export const LOOKUP_LENGTH = 32

/**
 * Vérifie le bulletin contesté [ballot]. [expected] : l'empreinte complète lue dans le QR code, ou les [LOOKUP_LENGTH] caractères
 * saisis par le votant — les chiffrés reçus doivent avoir cette empreinte.
 */
export function verifyChallengedBallot(ballot: ChallengedBallot, expected: string): ChallengeVerdict {
  const fingerprint = ballotFingerprintOf(ballot.answers)
  const wanted = expected.toLowerCase()
  if (fingerprint !== ballot.ballotFingerprint || wanted.length < LOOKUP_LENGTH || !fingerprint.startsWith(wanted)) return { ok: false, failure: 'fingerprint' }
  const keyValue = canonical(ballot.jointPublicKey, P)
  const key = keyValue === null ? null : new ElementModP(keyValue)
  if (key?.isValidResidue() !== true) return { ok: false, failure: 'key' }
  return readChoices(ballot, key)
}

/** Les [LOOKUP_LENGTH] premiers caractères de l'empreinte, par groupes de 4, tels que le votant les lit et les saisit. */
export const lookupCodeOf = (fingerprint: string) => (fingerprint.slice(0, LOOKUP_LENGTH).toUpperCase().match(/.{1,4}/g) ?? []).join(' ')
