/**
 * Nouveau décompte de l'urne chiffrée d'un scrutin dépouillé, hors de Scrutalis (ANSSI R63 à R66) :
 *
 *   npm run recount -- urne.json
 *
 * Le fichier est l'export de l'urne (espace du scrutin ou lien « Contrôler le scrutin » d'un garant), ou `urne.json`
 * de l'archive scellée à la clôture. Aucun secret, aucun appel réseau : la commande refait sur cette machine chaque
 * vérification de la page « Spécification de vérification » et affiche, réponse par réponse, le résultat ainsi
 * vérifié.
 *
 * Code de sortie : 0 si tout est vérifié, 1 si une vérification échoue (urne modifiée ou décompte faux), 2 si le
 * fichier est illisible, 3 si rien n'est faux mais que le déchiffrement n'a pas de preuve (scrutin dépouillé avant
 * le 27 novembre 2026).
 */
import { readFileSync } from 'node:fs'
import { UnreadableExportError, verdictOf, verifyBallotBox } from './ballotBox'
import type { AnswerReport, BallotBoxReport } from './ballotBox'

function usage(): never {
  console.error('usage : npm run recount -- <fichier de l’urne exportée, par exemple urne.json>')
  process.exit(2)
}

function problemsOf(answer: AnswerReport): string[] {
  const problems: string[] = []
  if (answer.invalidBallots > 0) problems.push(`${answer.invalidBallots} bulletin(s) dont la preuve « 0 ou 1 » ne tient pas`)
  if (!answer.tallyMatches) problems.push('le total chiffré publié n’est pas le produit des bulletins')
  if (answer.decryption === 'invalid') problems.push('le résultat publié n’est pas le déchiffrement prouvé du total')
  if (answer.decryption === 'unproved') problems.push('déchiffrement sans preuve (scrutin dépouillé avant les preuves)')
  return problems
}

function print(report: BallotBoxReport) {
  if (!report.keyMatchesGuardians) console.log('ÉCHEC : la clé du scrutin n’est pas celle que donnent les engagements des garants.')
  for (const question of report.questions) {
    console.log(`\n${question.text}`)
    console.log(`  ${question.voters} bulletin(s)`)
    for (const answer of question.answers) {
      const problems = problemsOf(answer)
      const mark = problems.length === 0 ? 'vérifié' : problems.join(' ; ')
      console.log(`  - ${answer.label} : ${answer.result ?? '?'} voix (${mark})`)
    }
    const counted = question.answers.reduce((sum, a) => sum + (a.result ?? 0), 0)
    if (question.consistent) console.log(`  Blancs ou sans réponse : ${question.voters - counted}`)
    else console.log('  ÉCHEC : les réponses n’ont pas le même nombre de bulletins, ou les voix dépassent le nombre de bulletins.')
  }
}

function main() {
  const [path, ...rest] = process.argv.slice(2)
  if (!path || rest.length > 0) usage()
  let json: unknown
  try {
    json = JSON.parse(readFileSync(path, 'utf8'))
  } catch (error) {
    console.error(`Lecture impossible : ${error instanceof Error ? error.message : String(error)}`)
    process.exit(2)
  }
  let report: BallotBoxReport
  try {
    report = verifyBallotBox(json, (done, total) => process.stderr.write(`\rVérification des réponses : ${done}/${total}`))
    process.stderr.write('\n')
  } catch (error) {
    if (error instanceof UnreadableExportError) {
      console.error(`Fichier non vérifiable : ${error.message}.`)
      process.exit(2)
    }
    throw error
  }
  print(report)
  const verdict = verdictOf(report)
  if (verdict === 'verified') {
    console.log('\nVÉRIFIÉ : chaque bulletin est bien formé, chaque total est le produit des bulletins, chaque résultat est le déchiffrement prouvé de son total.')
    return
  }
  if (verdict === 'partial') {
    console.log('\nPARTIEL : rien de faux, mais le résultat de ce scrutin n’a pas de preuve de déchiffrement ; seuls la clé, les bulletins, les totaux chiffrés et la cohérence entre réponses sont vérifiés.')
    process.exit(3)
  }
  console.log('\nÉCHEC : cette urne a été modifiée ou son décompte est faux. Signalez-le à l’organisateur du scrutin et à Scrutalis.')
  process.exit(1)
}

main()
