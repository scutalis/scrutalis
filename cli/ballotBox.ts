/**
 * Vérification de l'urne chiffrée d'un scrutin dépouillé (format « scrutalis-ballot-box-v1 »), étape par étape, comme
 * la décrit la page « Spécification de vérification » de Scrutalis (ANSSI R66). Aucune donnée secrète n'est
 * nécessaire : seulement le fichier exporté par l'équipe ou un garant, ou `urne.json` de l'archive scellée.
 */
import { hexToBytes } from '../src/bigIntUtil'
import { verifyChaumPedersenProof } from '../src/chaumPedersen'
import { checkAnswer } from '../src/decryptionProof'
import type { AnswerCheck } from '../src/decryptionProof'
import { ElementModP, elementModPFromHex, elementModQFromHex } from '../src/group'

export const FORMAT = 'scrutalis-ballot-box-v1'

interface Ciphertext {
  pad: string
  data: string
}

interface ExportedAnswer {
  answer: string
  label: string | null
  encryptedTally: Ciphertext | null
  result: number | null
  decryption: { guardianIndex: number; share: string; challenge: string; response: string }[]
  ballots: (Ciphertext & { proof: { challenge: string; response: string }[] })[]
}

export interface BallotBoxExport {
  format: string
  referendum: string
  jointPublicKey: string | null
  extendedBaseHash: string | null
  quorum: number | null
  guardians: { guardianIndex: number; coefficientCommitments: string[] }[]
  questions: { question: string; text: string | null; answers: ExportedAnswer[] }[]
}

/** Le contrôle d'une réponse : chaque étape de la spécification, et le résultat publié. */
export interface AnswerReport {
  label: string
  result: number | null
  ballots: number
  /** Étape 1 : bulletins dont la preuve « 0 ou 1 » ne tient pas. */
  invalidBallots: number
  /** Étape 2 : le produit des bulletins est le total chiffré publié. */
  tallyMatches: boolean
  /** Étapes 3 et 4 : déchiffrement prouvé du total ; `unproved` pour un scrutin dépouillé avant les preuves. */
  decryption: AnswerCheck
}

export interface QuestionReport {
  text: string
  answers: AnswerReport[]
  /** Étape 5 : même nombre de bulletins pour chaque réponse, et total des résultats au plus ce nombre. */
  consistent: boolean
  /** Bulletins de la question (le nombre de votants) ; les blancs sont ceux qui ne comptent pour aucune réponse. */
  voters: number
}

export interface BallotBoxReport {
  /** §4 : la clé du scrutin est le produit des premiers engagements des garants. */
  keyMatchesGuardians: boolean
  questions: QuestionReport[]
}

/** Le fichier n'est pas une urne exportée de ce format : rien n'est vérifié. */
export class UnreadableExportError extends Error {}

/** Un élément du groupe hors de [1, p), mal écrit ou hors du sous-groupe d'ordre q : `null`. */
function element(hex: string): ElementModP | null {
  try {
    const value = elementModPFromHex(hex)
    return value.value !== 0n && value.isValidResidue() ? value : null
  } catch {
    return null
  }
}

/** Un chiffré lu tel quel, sans contrôle d'appartenance au sous-groupe (fait par la preuve) : `null` s'il est mal écrit. */
function ciphertext(ballot: Ciphertext): { pad: ElementModP; data: ElementModP } | null {
  try {
    return { pad: elementModPFromHex(ballot.pad), data: elementModPFromHex(ballot.data) }
  } catch {
    return null
  }
}

/** Étape 1 : la preuve vérifie aussi que le chiffré est dans le sous-groupe d'ordre q (`verifyChaumPedersenProof`). */
function ballotIsValid(ballot: ExportedAnswer['ballots'][number], parsed: { pad: ElementModP; data: ElementModP } | null, key: ElementModP, he: Uint8Array): boolean {
  if (!parsed || parsed.pad.value === 0n || parsed.data.value === 0n || !Array.isArray(ballot.proof)) return false
  try {
    const proofs = ballot.proof.map(p => ({ c: elementModQFromHex(p.challenge), r: elementModQFromHex(p.response) }))
    return verifyChaumPedersenProof({ proofs }, parsed, key, he, 1)
  } catch {
    return false
  }
}

/** Étape 2 : produit, composante par composante, de tous les chiffrés de la réponse. */
function productMatches(answer: ExportedAnswer, parsed: ({ pad: ElementModP; data: ElementModP } | null)[]): boolean {
  if (!answer.encryptedTally) return false
  let pad = ElementModP.ONE
  let data = ElementModP.ONE
  for (const ct of parsed) {
    if (!ct) return false
    pad = pad.times(ct.pad)
    data = data.times(ct.data)
  }
  return pad.value === BigInt(`0x${answer.encryptedTally.pad}`) && data.value === BigInt(`0x${answer.encryptedTally.data}`)
}

function decryptionOf(answer: ExportedAnswer, context: Parameters<typeof checkAnswer>[1]): AnswerCheck {
  if (!answer.encryptedTally || answer.result === null) return 'invalid'
  try {
    return checkAnswer({ answer: answer.answer, ...answer.encryptedTally, result: answer.result, partials: answer.decryption }, context)
  } catch {
    return 'invalid'
  }
}

function readExport(value: unknown): BallotBoxExport {
  const box = value as Partial<BallotBoxExport> | null
  if (box?.format !== FORMAT || !Array.isArray(box.questions) || !Array.isArray(box.guardians)) {
    throw new UnreadableExportError(`ce fichier n’est pas une urne exportée au format ${FORMAT}`)
  }
  if (!box.jointPublicKey || !box.extendedBaseHash || !box.quorum) {
    throw new UnreadableExportError('clé du scrutin, empreinte de l’élection ou quorum absents : scrutin pas dépouillé')
  }
  return box as BallotBoxExport
}

/**
 * Refait chaque vérification de la spécification. [onProgress] reçoit chaque réponse vérifiée : les bulletins se
 * vérifient un à un (quelques millisecondes chacun), ce qui prend plusieurs minutes pour une grande urne.
 */
export function verifyBallotBox(json: unknown, onProgress: (done: number, total: number) => void = () => undefined): BallotBoxReport {
  const box = readExport(json)
  const key = element(box.jointPublicKey ?? '')
  if (!key) throw new UnreadableExportError('la clé du scrutin n’est pas un élément valide du groupe')
  const he = hexToBytes(box.extendedBaseHash ?? '')
  const guardians = box.guardians.map(g => ({ index: g.guardianIndex, commitments: g.coefficientCommitments.map(elementModPFromHex) }))
  const firstCommitments = guardians.map(g => g.commitments[0] ?? ElementModP.ONE).reduce((a, b) => a.times(b), ElementModP.ONE)
  const context = { key, he, quorum: box.quorum ?? 0, guardians }
  const total = box.questions.reduce((n, q) => n + q.answers.length, 0)
  let done = 0
  const questions = box.questions.map(question => {
    const answers = question.answers.map(answer => {
      const parsed = answer.ballots.map(ciphertext)
      const report: AnswerReport = {
        label: answer.label ?? answer.answer,
        result: answer.result,
        ballots: answer.ballots.length,
        invalidBallots: answer.ballots.filter((b, i) => !ballotIsValid(b, parsed[i], key, he)).length,
        tallyMatches: productMatches(answer, parsed),
        decryption: decryptionOf(answer, context),
      }
      onProgress(++done, total)
      return report
    })
    const voters = answers[0]?.ballots ?? 0
    const counted = answers.reduce((sum, a) => sum + (a.result ?? 0), 0)
    const consistent = answers.every(a => a.ballots === voters) && counted <= voters
    return { text: question.text ?? question.question, answers, consistent, voters }
  })
  return { keyMatchesGuardians: guardians.length > 0 && firstCommitments.value === key.value, questions }
}

/** Tout est vérifié ; `partial` : rien de faux, mais le déchiffrement n'a pas de preuve (scrutin dépouillé avant). */
export function verdictOf(report: BallotBoxReport): 'verified' | 'partial' | 'failed' {
  const answers = report.questions.flatMap(q => q.answers)
  const failed =
    !report.keyMatchesGuardians ||
    report.questions.some(q => !q.consistent) ||
    answers.some(a => a.invalidBallots > 0 || !a.tallyMatches || a.decryption === 'invalid')
  if (failed) return 'failed'
  return answers.some(a => a.decryption === 'unproved') ? 'partial' : 'verified'
}
