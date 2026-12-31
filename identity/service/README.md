# Service d'identité autonome — pilote 0.1

Paquet directeur : [acorsica.org #1](https://github.com/acorsica/acorsica.org/issues/1). Contrat d'admission : [Cogentia #368](https://github.com/JeanHuguesRobert/cogentia/issues/368), corrigé le 17 décembre 2026.

Service Node natif (pas de Docker), Better Auth + OAuth Provider + CIMD 1.7.30. Un seul moteur pour comptes, sessions, OAuth/OIDC et consentements. Il accepte des documents clients CIMD via le transport Node officiel (DNS/connexion épinglés, refus des adresses spéciales et des redirections), sans DCR. Les identifiants de ressource sont configurés explicitement. Les jetons sont signés ES256 et les access tokens expirent après 300 secondes. Le resource server, non le fournisseur d'identité, publie ses métadonnées RFC 9728 et contrôle les admissions et mandats effectifs. Les JWT ne portent pas de mandat COP.

## Exécution et vérification locale

```sh
npm ci --ignore-scripts --no-audit --no-fund
npm test
```

Le test crée une base SQLite temporaire et un vrai serveur HTTP sur loopback, avec un client CIMD fictif et un transport mail injecté. Il ne contacte aucun service réel. Il vérifie discovery, UI, inscription/vérification, reprise du flux OAuth signé, consentement, émission de jetons et persistance après redémarrage. Les autres sondes restent dans `../qualification/`. Les modules `provider.mjs` et `http.mjs` sont réutilisables indépendamment du lancement opérationnel.

## Contrat de configuration pour Operium

| Variable | Contenu |
|---|---|
| `IDENTITY_ORIGIN` | Origine canonique HTTPS, par exemple `https://id.acorsica.org` |
| `IDENTITY_BRAND` | Nom d'instance, par exemple `acorsica.org — Identité` |
| `IDENTITY_POSTGRES_CA_FILE` | Certificat CA PostgreSQL fourni par le déploiement (optionnel pour une CA publique déjà reconnue) |
| `IDENTITY_AUTH_DATABASE_URL_FILE` | Fichier privé contenant la connexion PostgreSQL dédiée au schéma `identity_auth` |
| `IDENTITY_REGISTRY_DATABASE_URL_FILE` | Fichier privé contenant la connexion PostgreSQL du rôle limité `identity_registry_worker` (via un login distinct autorisé) |
| `IDENTITY_SECRET_FILE` | Fichier de secret stable propre à l'instance, permissions 0600, au moins 32 caractères aléatoires |
| `IDENTITY_RESOURCES` | Tableau JSON des URL HTTPS de ressources autorisées |
| `IDENTITY_PORT` | Port loopback (8768 par défaut générique ; 8769 prévu sur Fracta2) |

`npm start` lance le serveur sur 127.0.0.1. Pour la production, Operium doit provisionner le domaine et le reverse proxy HTTPS, la sauvegarde/restauration des deux espaces PostgreSQL privés et du secret stable, et qualifier le routage des endpoints `/.well-known/oauth-authorization-server/api/auth` et `/api/auth/.well-known/openid-configuration`. Le proxy doit préserver le Host canonique, contrôler les en-têtes de provenance/IP et les limites de requêtes. Le service utilise une configuration canonique de l'origine plutôt que de faire confiance au protocole envoyé par le client. Les migrations Better Auth sont limitées au schéma privé `identity_auth`. Le registre métier `identity_registry` est migré séparément par Inseme. Tester la mise à niveau et la restauration avant un changement de version. Aucun secret d'instance n'appartient au dépôt.

## Frontière de ce pilote

La révocation de la relation utilisateur-client doit être rendue effective par l'admission Cogentia existante (#368), y compris pour un JWT encore valide. La sonde `../qualification/isolation.mjs` démontre le comportement attendu sur fixtures, pas encore le raccordement réel. La vérification humaine est la preuve de contrôle d'un compte électronique, pas une preuve d'état civil ou d'appartenance à la Diaspora. Pas de compte existant migré. À qualifier avant mise en service : configuration ingress/HTTPS, parcours des vrais clients OAuth, adaptation du MCP et révocation effective en production. L'enrôlement/récupération C2 par courrier entrant constitue un lot indépendant. Pas de promesse de fédération ou de passkey déjà opérationnelle. Package npm non publié (source publique, licence du dépôt inchangée).

## Qualification opérationnelle (18 décembre 2026)

Le test HTTP couvre le refus `invalid_target` d'une ressource non configurée, le refus de connexion d'un compte non vérifié, l'indisponibilité des anciens endpoints sortants d'inscription/vérification/récupération et la conservation du sujet et des clés au redémarrage. La récupération sortante qualifiée le 18 décembre est historique ; C2 devra qualifier son remplacement.

`npm run test:https` exige Caddy, OpenSSL et curl. Un proxy Caddy **isolé sur loopback** et un certificat éphémère explicitement approuvé par le client testent l'origine canonique `https://id.acorsica.org` sans DNS ni émission de certificat public. Les vérifications portent sur discovery OAuth/CIMD, discovery OIDC, connexion d'un compte synthétique déjà vérifié sans transport mail et cookie `Secure`/`HttpOnly`. Aucun email réel n'est émis. Le nom DNS et la configuration système ne sont pas modifiés. Les configurations d'exploitation propres à Fracta2 relèvent d'[Operium #67](https://github.com/JeanHuguesRobert/operium/issues/67).

## Prototype SQLite de qualification C1 (historique, tests seulement)

Contrat : [3Code](https://github.com/JeanHuguesRobert/cogentia/blob/e41810272054e67a2d7274fed943e449ed3b2655/research/3code.md), « un email, un 3Code, un journal ». `threecode.mjs` fournit le format commun des classes 1 et 3, la normalisation Crockford et la génération uniforme (40 bits). `personal-codes.mjs` utilise la base SQLite existante de Better Auth, sans recopier l'adresse email. La migration ajoute `personal_codes` (identité technique stable, code unique) et `threecode_events` (ordre, identifiant d'événement, identité technique, type, date, référence de preuve facultative). La transaction `BEGIN IMMEDIATE` vérifie le compte et `emailVerified`, retrouve une éventuelle attribution existante, réserve le code par contrainte UNIQUE avec nouveau tirage en cas de collision, puis ajoute l'événement `allocated`. Toute erreur annule la transaction. L'historique ne contient ni adresse email, ni message, ni jeton ; aucune route de lecture publique n'est créée. Les réservations ne sont pas supprimées en cascade avec le compte. Le journal est append-only par le contrat applicatif ; ce n'est pas une preuve d'immutabilité face à un administrateur de base de données.

`npm run test:3code` rejoue 11 groupes de contrôles, avec la vraie migration Better Auth, des comptes synthétiques vérifiés ou non vérifiés, créés par un helper exclusivement réservé aux tests. Il provoque une collision, un échec d'écriture du journal et un épuisement de tirages ; deux connexions SQLite concurrentes testent deux identités distinctes puis la même identité. Une suppression de compte et un changement d'email sont des mutations de fixture uniquement, pas de nouvelles fonctionnalités. Un second émetteur simulé démontre la possibilité d'homonymie sans confusion des références qualifiées. La génération n'est pas un secret d'authentification. Aucun SMTP réel ni compte réel.

L'opération d'attribution reste **interne** : elle prend un identifiant technique déjà authentifié et contrôle son état vérifié dans la transaction ; elle n'accepte pas un identifiant ou un email arbitraire depuis le réseau. C2 devra l'appeler à la suite de l'enrôlement par message entrant et afficher le résultat dans le navigateur. Aucun changement de flux d'authentification existant ni émission automatique de codes pour les comptes en place. La classe 3 peut réutiliser les primitives de format et le contrat du journal ; son registrar et sa résolution ne sont pas implémentés ici. La qualification de l'ingress et le raccordement C2 restent à faire.

## Prototype multi-adresses (historique, tests seulement)

Le compte Better Auth conserve son adresse principale ; `personal_email_aliases` rattache les autres adresses vérifiées au même enregistrement technique. Unicité de chaque adresse parmi les comptes et alias, sans créer de compte supplémentaire. Les triggers SQLite rejettent notamment une inscription ou un changement d'adresse qui usurperait un alias existant. `linkVerifiedEmail` ajoute l'alias et un événement `email_linked` atomiquement ; le rejeu ne duplique pas l'événement. `resolveVerifiedEmail` est une recherche interne, utilisable après vérification indépendante de la provenance du message. L'alias ne donne aucun droit de connexion ni mandat. Les alias ne sont pas publiés. `importConfirmedIdentity` est une opération administrative hors ligne : elle reçoit les données et références de preuves déjà vérifiées par l'opérateur autorisé, crée si nécessaire un compte sans credential ni session, attribue le code et rattache les alias dans une transaction idempotente. Il ne faut jamais exposer ces fonctions comme une API de confiance sur des données déclarées par un client. Les tests de classe 1 couvrent les conflits d'alias et l'import atomique. L'adresse actuelle n'est pas l'identité ; la correspondance peut évoluer sans changer le 3Code.

## Persistance opérationnelle PostgreSQL (18 décembre 2026)

Décision du Principal : Fracta2 est un environnement de travail reconstructible ; Supabase JHN est l'autorité du registre. Les migrations Inseme `20261218104814_class1_identity_registry`, `20261218105945_class1_identity_registry_operations` et `20261218110046_class1_identity_registry_proof_bound` définissent le schéma privé, ses opérations atomiques et ses ACL. Les données réelles ne figurent pas dans Git. La base SQLite et ses primitives sont désormais réservées aux tests ; le lanceur opérationnel ne crée ni n'ouvre de SQLite. `postgres-registry.mjs` délègue à PostgreSQL les écritures atomiques, la résolution privée et la consultation par identifiant stable. Le rôle `identity_registry_worker` est NOLOGIN, sans UPDATE, DELETE ni TRUNCATE ; un login de service dédié doit être provisionné via Operium. Aucun rôle `anon`, `authenticated`, `service_role` n'obtient d'accès. Le résolveur ne constitue pas une preuve de provenance du message ni une autorisation COP.

Le lancement opérationnel nécessite deux connexions PostgreSQL TLS vérifiées et séparées, une pour Better Auth dans `identity_auth` (jamais `auth` ou `public` de Supabase), l'autre pour le registre. Provisionner le schéma privé d'authentification, les rôles/credentials et leur restauration sans publier de secret. Le compte Supabase existant et son UUID ne sont pas modifiés ; le premier rattachement Better Auth doit retrouver le record_id importé par preuve explicite, non créer un nouvel identifiant à partir du seul email. `GET /me` ne retourne que la référence de la session vérifiée, si elle existe dans le registre. Aucune adresse de contact n'est retournée. Le journal reste privé. L'opération d'enrôlement par courrier entrant C2 devra appeler `allocate`/`linkVerifiedEmail` sur preuve admise ; elle n'est pas encore raccordée. Le SMTP sortant du pilote est supprimé du code et du contrat de configuration. L'interface et les endpoints sortants restent fermés jusqu'à leur remplacement par C2.

Recette : `npm test` (inclut les tests de l'adaptateur PostgreSQL à transport injecté et `/me` authentifié), `npm run test:https`. Les opérations SQL ont également été exécutées dans le projet JHN sur fixtures annulées transactionnellement. Le DNS direct PostgreSQL JHN reste IPv6 seulement, sans route IPv6 depuis Fracta2. Le 21 décembre 2026, le pooler de session IPv4 et les deux logins techniques dédiés ont été qualifiés avec succès sur une connexion PostgreSQL réelle, sans migration Better Auth ni activation du service. Les références des deux secrets sont conservées dans le Vault JHN ; voir le Probe 11 du paquet directeur. Cette qualification n'est pas une mise en production ni une authentification OAuth réelle.

### TLS du pooler Supabase

Pour le pooler de session IPv4, télécharger la CA depuis le [lien officiel Supabase](https://supabase.com/docs/guides/platform/ssl-enforcement), la fournir via `IDENTITY_POSTGRES_CA_FILE` et conserver la validation du certificat et du nom d’hôte. Ne pas modifier le magasin global de confiance. `node postgres-config.test.mjs` vérifie la configuration et le refus des options URL susceptibles de remplacer TLS.

### Fournisseur sans SMTP sortant — 27 décembre 2026

Décision du Principal : aucune dépendance SMTP sortante, y compris au démarrage.
Le service exige toujours une adresse vérifiée pour ouvrir une session par mot de passe.
Les anciens chemins HTTP d'inscription, de demande de réinitialisation, de réinitialisation,
de vérification et de changement d'adresse sont fermés ; les pages correspondantes
annoncent l'indisponibilité de C2. Aucun compte n'est marqué vérifié par déclaration du client.
La qualification locale utilise uniquement des comptes synthétiques dans une base de test
et la vraie création de credentials Better Auth ; elle ne constitue pas un mécanisme
d'enrôlement ou une autorisation d'usage d'une identité réelle. Aucun helper de fixture
n'est importé par le runtime. Les tests OAuth/CIMD des comptes déjà vérifiés peuvent
progresser indépendamment de C2. Voir #1 et le plan de [Cogentia #368](https://github.com/JeanHuguesRobert/cogentia/issues/368#issuecomment-8121024301).


### Migration PostgreSQL sous privilèges minimaux — 27 décembre 2026

Better Auth 1.7.30 ajoute `CREATE SCHEMA IF NOT EXISTS` à sa migration initiale
lorsque `database.schemaName` est fourni. Cette instruction requiert CREATE sur
la base, même lorsque le schéma existe déjà (échec SQLSTATE 42501 observé).
Le rôle d'authentification conserve ses privilèges limités au schéma privé
pré-provisionné. Chaque nouvelle session PostgreSQL du pool d'authentification
fixe `search_path` à `identity_auth` et vérifie `current_schema()` avant
utilisation. La migration Better Auth résout ainsi le schéma existant sans
demander sa création ; aucun repli sur `public` ou `auth` n'est admis.
La connexion distincte du registre ne change pas.

Reality Test Fracta2 : migration réelle de 12 tables dans `identity_auth`,
démarrage et redémarrage du lanceur sur loopback sans SMTP, découverte
OAuth/CIMD/OIDC correcte. Aucun utilisateur Better Auth créé, une identité
dans le registre inchangé ; ni CREATE sur la base ni CREATE dans public ni
accès au registre pour le rôle d'authentification. Reçu
`f6cabd28-eef0-4da8-bb98-8f9e17aa4df2`. Le processus de qualification et ses
credentials temporaires ont été retirés. L'installation permanente relève
d'Operium ; la preuve de connexion OAuth réelle reste à établir.

### Permanent systemd startup — 31 December 2026

A real installation under the permanent v15 mandate exposed an overly strict
secret-file mode check. On systemd 255, `DynamicUser=yes` with `LoadCredential`
presents a root-owned credential as 0440 inside a root-owned 0550 directory
with a unit-specific ACL. The original source file remains 0600. A transient
unit using a synthetic credential reproduced the layout. The launcher now
accepts that protected systemd layout only inside `CREDENTIALS_DIRECTORY`;
ordinary group/world-readable secret files remain rejected. No credential
value was disclosed or rotated. The actual identity unit recovered and its
loopback health and OAuth discovery succeeded.
