# Qualification du service d'identité

Paquet directeur : [acorsica.org #1](https://github.com/acorsica/acorsica.org/issues/1).

Sonde exécutable de `oidc-provider` 9.16.1, sans service ni compte réel. Le client CIMD est une fixture synthétique, résolue via le point d'injection `fetch` de la bibliothèque, avec une clé générée à chaque exécution ; la sonde ne désactive pas la protection réseau de la bibliothèque pour un service réel. Le serveur écoute uniquement sur loopback et sur un port éphémère. Le navigateur est simulé ; aucune redirection vers un domaine externe n'est suivie.

```sh
cd identity/qualification
npm ci --ignore-scripts --no-audit --no-fund
npm test
```

Les 12 assertions couvrent discovery, résolution CIMD, interaction login/consentement fictive, code d'autorisation, PKCE, private_key_jwt, validation OIDC, introspection d'un jeton opaque avec audience et scope, renouvellement, révocation et refus/rejeu. L'introspection est ici effectuée par le client propriétaire du jeton, pas encore par un serveur de ressources distinct. Le test utilise volontairement l'adaptateur mémoire et les interactions de développement du fournisseur : **ne jamais les utiliser en production**.

Pour le véritable service : choisir une gestion des comptes avec vérification humaine et récupération, un stockage persistant pour les objets OAuth, des clés propres à l'instance, un port de validation des jetons pour les ressources approuvées, une origine HTTPS et des protections opérationnelles. Ne pas traiter une inscription ou un jeton OAuth comme une délégation COP. La découverte réelle de ChatGPT est établie dans le [Reality Probe 01](https://github.com/acorsica/acorsica.org/issues/1#issuecomment-7767304437) ; la présente sonde n'est pas une authentification réelle ChatGPT.

## Enrôlement humain

`npm run test:enrollment` qualifie Better Auth 1.7.30 en utilisant son adaptateur SQLite natif sur une base temporaire, avec migrations fournies par la bibliothèque, deux identités synthétiques et un collecteur de courriels en mémoire. Aucun courriel réel n'est émis. Le test vérifie inscription autonome sans session non vérifiée, refus avant preuve de contrôle du mail, IDs distincts, persistance de comptes/sessions après réouverture de la base, récupération du compte, révocation ciblée, refus du rejeu et logout. Il ne prouve ni l'identité civile ni une affiliation à la Diaspora. Les deux sondes restent indépendantes : leur couplage par session humaine authentifiée, ou leur remplacement par une composition intégrée Better Auth OAuth/CIMD, doit encore être qualifié. Aucun mandat COP n'est émis.

## Composition intégrée Better Auth

`npm run test:integrated` exerce Better Auth + JWT + MCP + CIMD (1.7.30) avec le transport réseau Node fourni par `@better-auth/cimd/node`. Seul le document public réel de ChatGPT est récupéré sur le réseau ; les autres requêtes et clés sont synthétiques. Le document réel conduit à un login et la ligne `oauthClient` atteste une découverte CIMD (méthode préférée `private_key_jwt`, grants déclarés conservés). Le test ne prouve pas l'authentification cryptographique réelle de ChatGPT ni la négociation de toutes ses variantes Metadata Choices. Le flux complet d'un client synthétique utilise ensuite une session humaine vérifiée, le consentement, PKCE et private_key_jwt ; rejette une mauvaise signature et un mauvais vérificateur ; vérifie le sujet OIDC, l'audience et la portée d'un jeton d'accès. Un handler de ressource MCP indépendant, avec JWKS de fixture, vérifie les réponses 401, 403 et 200, dont le rejet d'un ID token à mauvaise audience. Le refresh révoqué est refusé. Un JWT d'accès déjà émis n'est pas nécessairement invalidé instantanément par révocation du refresh : déterminer le contrat de révocation côté ressource avant exploitation.

Cette sonde est la première preuve de faisabilité d'un moteur unique ; aucune interface publique ni configuration de production n'est fournie. `npm test` inclut la récupération de métadonnées publiques de ChatGPT ; il nécessite donc un accès réseau à ce document. Les deux autres sondes restent disponibles séparément.

## Isolation par relation utilisateur-client — contrat du 17 décembre

`npm run test:isolation` : deux personnes synthétiques, deux clients CIMD distincts, trois autorisations réelles sur fixtures. Le rejeu du refresh révoqué de A est refusé ; le refresh du même utilisateur chez B et celui d'un autre utilisateur chez A restent utilisables. Une politique d'admission simulant le contrat Cogentia refuse un JWT encore valide pour la seule relation retirée ; le raccordement au véritable contrôle d'admission reste à réaliser. Le consentement d'autrui ne peut être supprimé. La granularité de plusieurs comptes distincts du même logiciel reste un besoin différé. Le paquet [#1](https://github.com/acorsica/acorsica.org/issues/1) porte le contrat actuel ; le service HTTP réutilisable est dans `../service/`.
