import { sha256 } from '@noble/hashes/sha2.js'
import { bytesToHex } from './bigIntUtil'

/**
 * ANSSI R58 (décision du 2026-11-25) : l'empreinte d'un bulletin chiffré. SHA-256 (hexadécimal) du format puis d'une
 * ligne `réponse:pad:data` par chiffré, dans l'ordre d'envoi — le même texte que `BallotFingerprint.kt` côté serveur.
 * Ne dépend que des chiffrés : ni identité, ni heure. Sert aussi au vérificateur d'un bulletin contesté.
 */
export const BALLOT_FORMAT = 'scrutalis-ballot-v1'

export interface BallotCiphertext {
  answerId: string
  pad: string
  data: string
}

export function ballotFingerprintOf(answers: readonly BallotCiphertext[]): string {
  const text = [BALLOT_FORMAT, ...answers.map(a => `${a.answerId}:${a.pad}:${a.data}`)].join('\n')
  return bytesToHex(sha256(new TextEncoder().encode(text)))
}
