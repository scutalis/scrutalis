# Scrutalis — chiffrement du bulletin dans le navigateur du votant

Ce dépôt publie le code que la page de vote de Scrutalis exécute sur l'appareil du votant pour
chiffrer son bulletin (CNIL, recommandation 3-05). Les fichiers de `src/` sont ceux de
l'application, sans modification.

## Ce que fait ce code

La page de vote appelle une seule fonction, `encryptBallot` (`src/ballotEncryption.ts`), avec :

- les choix du votant : pour chaque question, chaque réponse marquée choisie ou non ;
- la clé publique du scrutin et son empreinte étendue (`extendedBaseHash`), reçues du serveur.

Pour chaque réponse de chaque question, elle chiffre 1 (choisie) ou 0 (non choisie) avec ElGamal
exponentiel, et joint une preuve de Chaum-Pedersen que la valeur chiffrée vaut 0 ou 1. Pour chaque
question, une preuve supplémentaire montre que la somme des chiffrés de ses réponses vaut aussi 0
ou 1 : au plus une réponse choisie.

Seuls quittent le navigateur les chiffrés et les preuves. Le choix en clair n'existe que dans cette
fonction.

## Protocole

ElectionGuard 2.0 : groupe de 4096 bits (`src/electionGuardParams.ts`), hachage SHA-256 et HMAC
(`src/hash.ts`, bibliothèque `@noble/hashes`), aléas tirés de `crypto.getRandomValues`
(`src/group.ts`) et dérivés par hachage (`src/nonces.ts`). La spécification des vérifications que chacun peut refaire sur l'urne publiée
est sur la page « Spécification de vérification » du site de Scrutalis.

## Vérifier

```sh
npm install
npm run check
```

## Licence

Propriété de Nysis, tous droits réservés : voir `LICENSE`.
