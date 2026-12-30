# Scrutalis — chiffrement du bulletin dans le navigateur du votant

Ce dépôt publie le code que la page de vote de Scrutalis exécute sur l'appareil du votant pour
chiffrer son bulletin (CNIL, recommandation 3-05), et celui qui permet au votant de vérifier qu'un
bulletin chiffré contient bien son choix (défi de Benaloh). Il permet aussi à quiconque de refaire le
décompte d'un scrutin à partir de son urne chiffrée. Les fichiers de `src/` sont ceux de
l'application, sans modification ; `cli/` est propre à ce dépôt.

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

## Vérifier son bulletin avant de le déposer (défi de Benaloh)

Les preuves montrent que le bulletin est bien formé, pas qu'il contient le choix affiché à l'écran :
une page de vote modifiée pourrait chiffrer une autre réponse. Le défi de Benaloh permet au votant
de le contrôler.

1. Après « Confirmer mon vote », la page chiffre le bulletin avec `encryptBallotWithNonces`
   (`src/ballotEncryption.ts`), qui rend aussi l'aléa de chaque chiffré, et le serveur s'engage sur ce
   bulletin. La page affiche son empreinte (`src/ballotFingerprint.ts`) : SHA-256 de
   `scrutalis-ballot-v1` puis d'une ligne `réponse:pad:data` par chiffré.
2. Le votant choisit alors, sans que la page puisse le prévoir :
   - « Déposer mon vote » : ce bulletin est déposé ; ses aléas ne quittent jamais le navigateur ;
   - « Vérifier ce bulletin (il sera remplacé) » : les aléas sont envoyés au serveur, le bulletin est annulé
     pour toujours (le serveur refuse ensuite de le déposer), et le votant recommence avec un bulletin
     chiffré à nouveau, avec d'autres aléas. Trois vérifications au plus par lien de vote.
3. Sur un autre appareil, le vérificateur (`https://verifier.scrutalis.com`, une autre origine que
   la page de vote) lit le bulletin vérifié par son code et refait tout avec
   `verifyChallengedBallot` (`src/challengeVerification.ts`) :
   - l'empreinte des chiffrés reçus est celle que la page de vote a affichée ;
   - pour chaque chiffré `(pad, data)` d'aléa `r` : `pad = g^r`, et `data = K^r` (la réponse n'est
     pas choisie) ou `data = K^(r+1)` (elle l'est) ; tout autre chiffré trahit une page modifiée ;
   - au plus une réponse choisie par question.

   Il affiche le choix ainsi lu, avec les libellés publiés : au votant de le comparer avec le sien.

Une page qui tricherait ne sait pas, au moment où elle s'engage, si le bulletin sera vérifié ou
déposé : chaque bulletin truqué qu'elle présente risque d'être vérifié, donc découvert.

Les aléas d'un bulletin vérifié sont effacés 30 minutes après la vérification ; le bulletin vérifié,
sans aléa, reste listé dans le registre public des bulletins (`challengedFingerprints`) : il n'est
pas compté. Rien, ni dans les données vérifiées ni dans le registre, ne désigne le votant.

### Vérifier sans navigateur

Le même contrôle, depuis la machine de l'auditeur, sans faire confiance à la page du vérificateur :

```sh
npm install
npm run verify -- "7F3A 91C2 0B5E D4A8 1C6E 90B7 5D2F A384"
npm run verify -- <empreinte de 64 caractères lue après le # de l'adresse du QR code>
npm run verify -- <code> --api https://app.scrutalis.pilou.online   # préproduction
```

Avec l'empreinte complète, la commande vérifie en plus que le serveur a rendu exactement le bulletin
dont la page de vote a affiché l'empreinte. Seuls les 32 premiers caractères partent au serveur,
dans l'en-tête `X-Ballot-Code`. Code de sortie : 0 si le bulletin est cohérent (le choix lu est
affiché), 1 s'il ne l'est pas, 2 si l'appel a échoué. Les aléas étant effacés après 30 minutes, la
vérification doit être faite dans ce délai.

## Refaire le décompte d'un scrutin

Après le dépouillement, l'équipe du scrutin (depuis son espace) ou un garant (depuis son lien
« Contrôler le scrutin ») peut exporter l'urne chiffrée ; la même urne est scellée dans l'archive
du scrutin (`urne.json`). Elle contient chaque bulletin chiffré avec sa preuve, les totaux chiffrés,
les déchiffrements des garants avec leurs preuves et les clés publiques, sans nom ni heure.

```sh
npm install
npm run recount -- urne.json
```

La commande refait, sans aucun secret ni appel réseau, chaque vérification de la page
« Spécification de vérification » de Scrutalis (`cli/ballotBox.ts`) :

1. la clé du scrutin est le produit des premiers engagements des garants ;
2. chaque bulletin chiffre 0 ou 1 pour chaque réponse (preuve de Chaum-Pedersen) ;
3. chaque total chiffré est le produit des bulletins de sa réponse ;
4. chaque déchiffrement partiel d'un garant est prouvé (`src/decryptionProof.ts`), et le résultat
   publié est bien le déchiffrement du total ;
5. toutes les réponses d'une question ont le même nombre de bulletins, et leurs voix n'en dépassent
   pas le nombre.

Elle affiche ensuite, réponse par réponse, le nombre de voix ainsi vérifié et les votes blancs.
Code de sortie : 0 si tout est vérifié, 1 si une vérification échoue (urne modifiée ou décompte
faux), 2 si le fichier n'est pas une urne exportée, 3 si rien n'est faux mais que le résultat n'a
pas de preuve de déchiffrement (scrutin dépouillé avant le 27 novembre 2026 : toutes les étapes sauf la 4).

Comptez environ 80 ms par bulletin et par réponse sur un ordinateur portable : une vingtaine de
minutes pour 5 000 votants et 3 réponses.

## Protocole

ElectionGuard 2.0 : groupe de 4096 bits (`src/electionGuardParams.ts`), hachage SHA-256 et HMAC
(`src/hash.ts`, bibliothèque `@noble/hashes`), aléas tirés de `crypto.getRandomValues` mélangé à
un aléa servi par le serveur pour chaque opération (`src/entropy.ts`, dont le commentaire décrit
aussi ce que ce mélange ne protège pas), puis dérivés par hachage (`src/nonces.ts`). Les
exponentiations à exposant secret se font en temps constant, par fenêtre fixe et masquage de
l'exposant (`secretModPow`, `src/bigIntUtil.ts`). La spécification des vérifications que chacun peut refaire sur l'urne publiée
est sur la page « Spécification de vérification » du site de Scrutalis.

## Vérifier

```sh
npm install
npm run check
```

## Licence

Propriété de Nysis, tous droits réservés : voir `LICENSE`.
