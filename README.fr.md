# Vérificateur de posture de compromission CI/CD, portage Rust

Un vérificateur de posture local et hors ligne pour une
organisation GitHub et la configuration CI qui entoure
l'organisation. Un seul binaire Rust autonome, sans dépendances,
sans accès réseau. Rien de ce qui est fourni au vérificateur ne
quitte la machine.

Cette version est un portage fidèle du vérificateur Python
d'OVIA `cicd_posture_check`. La logique des contrôles, le texte
des constats, les sévérités, les verdicts et les codes de sortie
correspondent à l'original sur les mêmes entrées, ce qui est
prouvé par un harnais de comparaison qui exécute les deux
versions côte à côte (voir Tests plus bas). Le portage change
l'environnement d'exécution, jamais les contrôles.

**L'inventaire est exporté et fourni par l'opérateur.** Un
opérateur exporte ou assemble un inventaire JSON de sa propre
organisation, couvrant les membres, les jetons, les dépôts, les
valeurs par défaut des flux de travail, les environnements et
les secrets, puis remet le fichier au vérificateur. Le
vérificateur ne contrôle rien en direct : aucun appel à l'API
GitHub, aucun sondage en direct, aucune utilisation
d'identifiants. Chaque verdict décrit l'inventaire fourni,
exactement tel qu'il a été fourni, et rien au-delà de
l'inventaire fourni.

## Le cas que le vérificateur encode

Résumé du cas, selon la divulgation publique de 1Password sur
l'incident de novembre 2026 (enquête ouverte le 19 novembre
2026 ; revérifier la divulgation elle-même pour les mises à
jour, corrections et constats ultérieurs) : le compte GitHub
professionnel d'un employé a été compromis. Ce seul compte a
atteint le code source, a permis de pousser du code malveillant
vers des services dorsaux, a ouvert l'accès CI/CD et a
téléchargé un sous-ensemble de métadonnées administratives de
clients. Le contenu des coffres n'a jamais été accessible, par
conception, le produit a tenu. Le pipeline autour du produit,
lui, n'a pas tenu.

La leçon que le vérificateur encode : une compromission cesse
d'être un événement à un seul compte quand un compte détient un
accès permanent, des droits de poussée vers les chemins de
production, des jetons larges et des secrets CI à portée de
main. Chaque contrôle ci-dessous correspond à une étape de ce
parcours.

## Utilisation

```bash
cargo build --release
./target/release/cicd-posture-check --inventory chemin/vers/inventaire.json
./target/release/cicd-posture-check chemin/vers/inventaire.json
./target/release/cicd-posture-check --inventory chemin/vers/inventaire.json --json
```

Des exemples prêts à l'emploi se trouvent dans `samples/` :

```bash
./target/release/cicd-posture-check --inventory samples/weak-posture-org.json
./target/release/cicd-posture-check --inventory samples/hardened-org.json
```

Codes de sortie : `1` quand au moins un constat critique
existe, `0` sinon, `2` en cas d'erreur d'utilisation ou
d'entrée. Avec `--json`, le rapport s'imprime en JSON
analysable, avec les résultats par contrôle, les comptes de
constats, le score et le verdict.

Exemple de sortie, échantillon à posture faible (tronqué) :

```text
[FLAG] Single-account blast radius
       (critical) SSO is not enforced for the organisation...
       (critical) owner a.founder holds standing owner access with
       two-factor authentication disabled...
[FLAG] Unprotected release paths
       (critical) Repo backend-api: unprotected default branch
       combined with zero required reviews...
Score: 0 of 8 checks passed.
Findings: 6 critical, 14 high, 5 medium, 0 unknown.
Overall: FINDINGS TO CLOSE
```

Les rapports eux-mêmes restent en anglais, exactement comme
dans l'original, parce que les textes de constats font partie du
comportement du vérificateur.

## Schéma de l'inventaire

Le niveau supérieur est un seul objet JSON. Un champ absent de
l'inventaire est traité comme **inconnu** et signalé
honnêtement, jamais passé en silence, parce qu'un trou dans
l'export n'est pas une preuve de contrôle.

```json
{
  "organisation": {
    "sso_enforced": true,
    "two_factor_required": true,
    "member_count": 38
  },
  "members": [
    {"login": "a.founder", "role": "owner",
     "two_factor_enabled": true, "last_active_days": 2,
     "outside_collaborator": false}
  ],
  "tokens": [
    {"type": "fine-grained PAT", "scopes": ["contents:read"],
     "age_days": 40, "expires": true, "owner": "c.dev"}
  ],
  "repos": [
    {"name": "backend-api", "visibility": "private",
     "production": true,
     "branch_protection": {
       "protected": true, "required_reviews": true,
       "required_review_count": 2, "codeowners_enforced": true,
       "signed_commits_required": true},
     "default_workflow_permissions": "read",
     "actions_policy": "selected",
     "third_party_actions": [
       {"uses": "actions/checkout", "pinned_to": "sha"}],
     "self_hosted_runners": false, "public_repo": false,
     "environments": [
       {"name": "production", "required_reviewers": true,
        "secrets_count": 6}],
     "secrets": [{"name": "DEPLOY_TOKEN", "last_rotated_days": 60}]}
  ]
}
```

Notes sur les champs :

- `members[].role` prend `owner`, `admin` ou `member`.
- `tokens[].type` prend `classic PAT`, `fine-grained PAT`,
  `deploy key` ou `app token`. Un champ optionnel `tokens[].repo`
  nomme le dépôt auquel une clé de déploiement appartient.
- `repos[].production` est un marqueur optionnel de dépôt de
  publication ou de production. Quand le marqueur est absent,
  un dépôt portant un environnement nommé `production` compte
  comme dépôt de production.
- `repos[].actions_policy` prend `all`, `selected` ou
  `local only`.
- `third_party_actions[].pinned_to` prend `sha`, `tag` ou
  `branch`.
- `public_repo` peut être omis quand `visibility` indique
  `public` ou `private` ; le vérificateur lit l'un ou l'autre
  champ.

## Les huit contrôles, rattachés au parcours de l'incident

1. **Rayon d'impact d'un seul compte**, l'étape du compte
   compromis. Signale les propriétaires et administrateurs sans
   authentification à deux facteurs, la 2FA non exigée à
   l'échelle de l'organisation et le SSO non appliqué. La
   sévérité monte à critique quand les faiblesses se combinent :
   SSO désactivé avec absence d'exigence 2FA pour toute
   l'organisation, ou compte privilégié sans 2FA dans une
   organisation qui n'exige pas la 2FA.
2. **Accès périmés**, un accès permanent que personne ne
   surveille. Les membres et collaborateurs externes inactifs
   depuis plus de 90 jours sont signalés en élevé ; les
   propriétaires et administrateurs inactifs depuis plus de 90
   jours sont signalés en critique.
3. **Jetons trop larges**, les clés qu'un compte compromis
   laisse derrière lui. Les PAT classiques portant les portées
   `repo` ou `admin` sont signalés en élevé ; les jetons sans
   date d'expiration sont signalés en élevé ; les clés de
   déploiement avec accès en écriture sont signalées en élevé ;
   les jetons de plus de 180 jours sont signalés en moyen.
4. **Chemins de publication non protégés**, l'étape de la
   poussée. Branche par défaut non protégée, zéro revue exigée,
   CODEOWNERS non appliqué et commits non signés autorisés sont
   chacun signalés en élevé ; la branche non protégée combinée
   à zéro revue exigée est signalée en critique.
5. **Valeurs par défaut des permissions CI**, la porte CI/CD
   ouverte. Les permissions par défaut du jeton de flux de
   travail réglées à `write` sont signalées en élevé ; une
   politique d'actions à `all` est signalée en moyen.
6. **Actions tierces non épinglées**, du code tiers à
   l'intérieur du pipeline. Les actions épinglées à une
   étiquette ou à une branche plutôt qu'à un SHA de commit
   complet sont signalées en moyen, et en élevé sur les dépôts
   de production.
7. **Exécuteurs auto-hébergés sur des dépôts publics** : le
   code de demandes de tirage issues de fourches qui s'exécute
   sur les machines de l'opérateur est signalé en critique.
8. **Barrières d'environnement et rotation des secrets**, les
   secrets CI à portée de main. Un environnement de production
   détenant des secrets sans réviseurs exigés est signalé en
   élevé ; un secret non renouvelé depuis plus de 365 jours est
   signalé en moyen.

## Verdicts et score

Le rapport note les contrôles réussis sur huit, énumère chaque
constat avec la preuve tirée de l'inventaire, et se termine par
l'un des deux verdicts :

- **POSTURE HOLDS ON SUPPLIED INVENTORY** : aucun constat
  critique ni élevé. Les constats moyens et inconnus
  s'impriment quand même et comptent toujours contre le score.
- **FINDINGS TO CLOSE** : au moins un constat critique ou
  élevé, énuméré au complet.

La réserve s'imprime avec chaque rapport : le verdict ne
couvre que l'inventaire fourni, et la session active d'un
compte compromis n'est pas visible pour une analyse de
posture.

## Limites documentées

- **Données fournies seulement.** Le vérificateur lit un seul
  fichier JSON. Des données d'export erronées ou périmées
  produisent un verdict erroné ou périmé, et tout ce que
  l'export a omis reste inexaminé.
- **Posture, pas détection.** Le vérificateur ne peut voir ni
  une session active, ni un jeton en cours d'utilisation, ni
  une poussée déjà faite, ni aucun comportement d'exécution.
  Un verdict qui tient n'est pas une preuve qu'aucune
  compromission n'est en cours.
- **Forme GitHub.** Le schéma modélise les organisations
  GitHub et GitHub Actions. Les autres forges et systèmes CI
  exigent un inventaire traduit dans le schéma, et les choix
  de traduction appartiennent à l'opérateur.
- **Seuils énoncés, jamais cachés.** 90 jours pour les accès
  périmés, 180 jours pour l'âge des jetons, 365 jours pour la
  rotation des secrets. Les opérateurs qui appliquent des
  seuils plus serrés devraient lire les constats moyens comme
  des invitations à agir, non comme des réussites.
- **Marquage de production.** Les contrôles qui pondèrent les
  dépôts de production reposent sur le marqueur `production`
  ou sur un environnement nommé `production` dans
  l'inventaire. Un dépôt de production non marqué obtient le
  score d'un dépôt ordinaire sur les contrôles où la sévérité
  dépend du marquage.
- **Jugement de motif, pas preuve.** Un signalement énonce que
  l'inventaire fourni correspond à une étape du parcours de
  compromission divulgué. Fermer un constat exige toujours une
  décision humaine sur le système en direct, suivie d'un
  nouvel export et d'une nouvelle exécution.

## Ordre de correction

Fermer d'abord les constats critiques : comptes privilégiés
sans 2FA sous une politique d'organisation faible,
propriétaires périmés, branches non protégées avec zéro revue
exigée, et exécuteurs auto-hébergés sur des dépôts publics.
Ensuite les constats élevés : jetons larges et sans
expiration, valeurs par défaut en écriture dans CI,
environnements de production sans réviseurs. Épingler chaque
action tierce à un SHA de commit complet, renouveler les
secrets au-delà du cap d'un an, et retirer l'accès des comptes
inactifs depuis plus de 90 jours, ou consigner une exception
nommée avec une date de révision.

## Tests

Les tests Rust couvrent les contrôles centraux, la règle
d'honnêteté sur les champs absents, le calcul du score, les
deux échantillons et les codes de sortie de l'interface en
ligne de commande :

```bash
cargo test
```

Le harnais de comparaison exécute le binaire Rust et
l'original Python côte à côte sur l'ensemble complet des cas
que la suite unitaire d'origine construit, en mode JSON et en
mode texte, et compare les codes de sortie et les sorties :

```bash
python3 compare_with_original.py
```

## Sources

- La divulgation publique de 1Password sur l'incident de
  novembre 2026 (enquête ouverte le 19 novembre 2026). Le
  résumé du cas ci-dessus suit la divulgation ; revérifier la
  divulgation pour les mises à jour avant de se fier à un
  détail.

Des questions ?

Licence : développé par OVIA ; OVIA conserve tous les droits de licence. La couverture commerciale est concédée directement par OVIA, moyennant des frais de licence ou des conditions mensuelles. L'outil lui-même n'est pas vendu.

Créé par Ovia Inc.
