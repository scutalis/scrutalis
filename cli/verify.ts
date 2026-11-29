/**
 * Vérification d'un bulletin contesté (défi de Benaloh) hors de tout navigateur : la même vérification que la page
 * https://verifier.scrutalis.com, faite par ce code, sur la machine de l'auditeur.
 *
 *   npm run verify -- <code> [--api https://app.scrutalis.com]
 *
 * <code> : le code du bulletin affiché par la page de vote après « Vérifier ce bulletin (il sera remplacé) » (16 caractères,
 * espaces permis), ou l'empreinte complète (64 caractères) lue dans l'adresse du QR code, après le #. Avec
 * l'empreinte complète, la vérification contrôle en plus que le serveur a rendu exactement ce bulletin.
 *
 * Seuls les 16 premiers caractères partent au serveur, dans l'en-tête X-Ballot-Code. Rien n'est écrit sur disque.
 * Code de sortie : 0 si le bulletin est cohérent (au votant de comparer le choix lu avec le sien), 1 sinon, 2 si
 * l'appel a échoué.
 */
import { lookupCodeOf, verifyChallengedBallot } from '../src/challengeVerification'
import type { ChallengedBallot } from '../src/challengeVerification'

const DEFAULT_API = 'https://app.scrutalis.com'

const FAILURES: Record<string, string> = {
  fingerprint: 'les chiffrés rendus ne sont pas ceux dont la page de vote a affiché l’empreinte',
  key: 'la clé du scrutin n’appartient pas au sous-groupe d’ordre Q',
  answers: 'réponses manquantes, en double ou étrangères au scrutin',
  nonce: 'un chiffré n’est ni Enc(0, r) ni Enc(1, r) avec l’aléa révélé',
  overvote: 'plusieurs réponses choisies à une même question',
}

function parseArgs(argv: string[]): { expected: string; api: string } {
  const args = [...argv]
  let api = DEFAULT_API
  const at = args.indexOf('--api')
  if (at >= 0) {
    api = args[at + 1] ?? ''
    args.splice(at, 2)
  }
  const expected = args.join('').replace(/[\s-]/g, '').toLowerCase()
  if (!/^[0-9a-f]{16}([0-9a-f]{48})?$/.test(expected) || !/^https:\/\/[^/]+$|^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(api)) {
    console.error('usage : npm run verify -- <code de 16 caractères ou empreinte de 64> [--api https://app.scrutalis.com]')
    process.exit(2)
  }
  return { expected, api }
}

async function main() {
  const { expected, api } = parseArgs(process.argv.slice(2))
  const response = await fetch(`${api}/api/vote/challenged-ballot`, { headers: { 'X-Ballot-Code': expected.slice(0, 16), Accept: 'application/json' } })
  if (!response.ok) {
    const body = (await response.json().catch(() => ({}))) as { code?: string; message?: string }
    console.error(`Le serveur a répondu ${response.status}${body.code ? ` (${body.code})` : ''}${body.message ? ` : ${body.message}` : ''}`)
    process.exit(2)
  }
  const ballot = (await response.json()) as ChallengedBallot & { referendumTitle?: string }
  const verdict = verifyChallengedBallot(ballot, expected)
  console.log(`Bulletin ${lookupCodeOf(ballot.ballotFingerprint)}${ballot.referendumTitle ? ` — ${ballot.referendumTitle}` : ''}`)
  console.log(`Empreinte : ${ballot.ballotFingerprint}`)
  if (!verdict.ok) {
    console.log(`INCOHÉRENT : ${FAILURES[verdict.failure]}.`)
    console.log('La page de vote qui a chiffré ce bulletin n’est pas digne de confiance.')
    process.exit(1)
  }
  console.log('Cohérent : chaque chiffré a été refait avec son aléa. Ce bulletin contenait :')
  for (const choice of verdict.choices) console.log(`  - ${choice.question} → ${choice.answer ?? 'aucune réponse (vote blanc)'}`)
  console.log('Au votant de comparer ce choix avec celui qu’il avait fait.')
}

main().catch((error: unknown) => {
  console.error(`Échec de l’appel : ${error instanceof Error ? error.message : String(error)}`)
  process.exit(2)
})
