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
