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
| `IDENTITY_DATABASE` | Chemin absolu du fichier SQLite durable hors dépôt |
| `IDENTITY_SECRET_FILE` | Fichier de secret stable propre à l'instance, permissions 0600, au moins 32 caractères aléatoires |
| `IDENTITY_RESOURCES` | Tableau JSON des URL HTTPS de ressources autorisées |
| `IDENTITY_SMTP_URL_FILE` | Fichier 0600 contenant l'URL SMTP authentifiée, TLS requis |
| `IDENTITY_MAIL_FROM` | Adresse expéditrice provisionnée |
| `IDENTITY_PORT` | Port loopback (8768 par défaut générique ; 8769 prévu sur Fracta2) |

`npm start` lance le serveur sur 127.0.0.1. Pour la production, Operium doit provisionner le domaine et le reverse proxy HTTPS, le répertoire de données privé, la sauvegarde/restauration du SQLite et du secret stable, les identifiants SMTP et l'adresse d'envoi, et qualifier le routage des endpoints `/.well-known/oauth-authorization-server/api/auth` et `/api/auth/.well-known/openid-configuration`. Le proxy doit préserver le Host canonique, contrôler les en-têtes de provenance/IP et les limites de requêtes. Le service utilise une configuration canonique de l'origine plutôt que de faire confiance au protocole envoyé par le client. Les migrations sont celles de Better Auth ; tester la mise à niveau et la restauration avant un changement de version. Aucun secret d'instance n'appartient au dépôt.

## Frontière de ce pilote

La révocation de la relation utilisateur-client doit être rendue effective par l'admission Cogentia existante (#368), y compris pour un JWT encore valide. La sonde `../qualification/isolation.mjs` démontre le comportement attendu sur fixtures, pas encore le raccordement réel. La vérification humaine est la preuve de contrôle d'un compte électronique, pas une preuve d'état civil ou d'appartenance à la Diaspora. Pas de compte existant migré. À qualifier avant mise en service : envoi réel des mails, récupération par navigateur, configuration ingress/HTTPS, parcours complet du vrai ChatGPT, adaptation du MCP et révocation effective en production. Pas de promesse de fédération ou de passkey déjà opérationnelle. Package npm non publié (source publique, licence du dépôt inchangée).

## Qualification opérationnelle (18 décembre 2026)

Le test HTTP couvre également le refus `invalid_target` d'une ressource non configurée et le parcours de récupération complet (réutilisation de lien refusée, anciennes sessions révoquées, sujet conservé). Il respecte la limitation de tentatives de la bibliothèque, en attendant le délai `X-Retry-After` lorsque nécessaire.

`npm run test:https` exige Caddy, OpenSSL et curl. Un proxy Caddy **isolé sur loopback** et un certificat éphémère explicitement approuvé par le client testent l'origine canonique `https://id.acorsica.org` sans DNS ni émission de certificat public. Les vérifications portent sur discovery OAuth/CIMD, discovery OIDC, lien de vérification canonique et cookie `Secure`/`HttpOnly`. Aucun email réel n'est émis. Le nom DNS et la configuration système ne sont pas modifiés. Les configurations d'exploitation propres à Fracta2 relèvent d'[Operium #67](https://github.com/JeanHuguesRobert/operium/issues/67).
