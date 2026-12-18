# Darkey — Document de conception (v0.1)

> Statut : brouillon à relire. Date : 18 décembre 2026.

Darkey stocke des secrets (clés d'API, tokens) pour des agents IA, de façon à ce que **l'agent puisse s'en servir sans jamais les voir**.

---

## 1. Périmètre et dépôts

| Dépôt | Langage | Rôle |
|---|---|---|
| `darkey-core` | Rust (lib) | Chiffrement, modèle de données, phrase de secours, types partagés. Utilisé par tous les autres dépôts Rust. |
| `darkey-api` | Rust (axum + rustls) | Serveur HTTPS. Tourne en local (embarqué dans l'app desktop) ou sur un VPS / Docker. |
| `darkey-cli` | Rust (clap) | CLI `darkey`, `darkey run`, proxy d'injection local, serveur MCP. |
| `darkey-desktop` | Rust + Tauri 2 | App desktop. Embarque `darkey-api` en mode local. |
| `darkey-website` | AdonisJS 7 + Inertia/React | Vitrine + documentation. Base de code reprise de Moviess (front uniquement pour l'instant). |

Tous les dépôts sont sous licence **MIT**. Les dépôts Rust dépendent de `darkey-core` via une dépendance git épinglée sur un tag (puis crates.io quand l'API sera stable).

## 2. Modèle de menaces

**Ce qu'on protège** : la valeur en clair des secrets.

**Adversaires considérés**

1. **L'agent lui-même** (prompt injection, agent malveillant ou trop curieux) : il ne doit pas pouvoir lire, afficher, exfiltrer ou journaliser un secret.
2. **Le réseau** : interception entre client et API (y compris « stocker maintenant, déchiffrer plus tard » par un ordinateur quantique).
3. **Le stockage** : vol de la base de données, d'une sauvegarde ou du disque du VPS.
4. **Un token d'agent volé** : son impact doit être limité à un projet et à une durée.

**Hors périmètre (v1)** : un attaquant ayant les droits root sur la machine où les secrets sont déchiffrés, ou qui contrôle le processus enfant qui reçoit le secret. On le documente honnêtement.

## 3. Concepts

- **Coffre (vault)** : l'ensemble des données d'un utilisateur, protégé par sa clé maître.
- **Projet** : regroupe des secrets. **Un projet = une clé de projet** (DEK) qui chiffre tous ses secrets. Un agent n'a accès qu'aux projets qui lui sont attribués.
- **Secret** : un nom (`OPENAI_API_KEY`) + une valeur chiffrée + des métadonnées (créé le, tourné le, expiration).
- **Token d'agent** : jeton porteur attribué à un agent. Limité à un ou plusieurs projets, éventuellement à certains secrets, avec une date d'expiration. Révocable à tout moment.
- **Journal d'audit** : chaque accès (qui, quel secret, quand, depuis où, autorisé ou refusé). Ne contient jamais la valeur.

## 4. Cryptographie

### 4.1 Au repos : chiffrement par enveloppe

```
Mot de passe maître ──Argon2id──▶ KEK (clé de chiffrement de clés)
                                    │
                                    ▼ chiffre
                               Clé maître du coffre (MK, 256 bits aléatoires)
                                    │
                                    ▼ chiffre
                         Clé de projet (DEK, une par projet)
                                    │
                                    ▼ chiffre
                               Valeurs des secrets
```

- **Algorithme symétrique** : **XChaCha20-Poly1305** (AEAD). Nonce de 192 bits tiré aléatoirement à chaque chiffrement : pas de risque de collision, pas de compteur à gérer, rapide sans accélération matérielle.
- **Données associées (AAD)** : chaque chiffré est lié à son contexte (`vault_id`, `project_id`, `secret_name`, version). On ne peut pas déplacer un chiffré d'un projet à un autre sans que le déchiffrement échoue.
- **Dérivation du mot de passe** : **Argon2id**, paramètres de départ `m = 64 MiB, t = 3, p = 1` (recommandation OWASP), stockés avec le sel pour pouvoir les augmenter plus tard.
- **Rotation** : changer le mot de passe ne re-chiffre que la MK. Tourner une clé de projet re-chiffre uniquement les secrets de ce projet.
- **Hygiène mémoire** : les clés et valeurs en clair sont dans des types `Zeroizing` / `secrecy::SecretBox` (effacés à la libération, jamais affichés par `Debug`).
- **Mode local** : la KEK peut être mise en cache dans le trousseau de l'OS (Keychain macOS, Credential Manager Windows, Secret Service Linux) pour éviter de retaper le mot de passe.

Crates prévues : `chacha20poly1305`, `argon2`, `rand_core` (OsRng), `zeroize`, `secrecy`, `bip39`.

### 4.2 Clé de secours : 13 mots (BIP39)

Si le mot de passe est perdu, la phrase de secours permet de récupérer la MK.

- **Mots 1 à 12** : une phrase **BIP39** standard (liste de mots anglaise) = 128 bits d'entropie + la somme de contrôle BIP39 de 4 bits.
- **13e mot** : propre à Darkey, tiré de la même liste BIP39. Ses 11 bits contiennent la version du format (3 bits) et une somme de contrôle SHA-256 de 8 bits sur la version et l'entropie. Une faute de frappe est détectée, et le format peut évoluer.
- La saisie tolère majuscules et espaces multiples.
- L'entropie est dérivée en clé (Argon2id, sel dédié) qui chiffre une **seconde copie de la MK**. La phrase n'est jamais stockée et n'est affichée qu'une fois, à la création du coffre.

### 4.3 En transit

- **HTTPS obligatoire**, **TLS 1.3 uniquement**, via **rustls**.
- Échange de clés **hybride post-quantique X25519MLKEM768** (standardisé par l'IETF, RFC 10024) en priorité, avec repli sur X25519.
- Mode local : certificat auto-signé généré à l'installation, **épinglé** par la CLI et l'app desktop (pas besoin d'autorité de certification). L'API n'écoute que sur `127.0.0.1` par défaut.
- Mode VPS : certificat Let's Encrypt (ACME intégré ou reverse proxy), ou certificat épinglé.

## 5. Comment l'agent utilise un secret sans le voir

Mettre une clé dans les variables d'environnement **du shell de l'agent** ne suffit pas : l'agent peut lancer `env` ou `echo $CLE`. Darkey propose trois mécanismes, du plus simple au plus sûr.

### 5.1 `darkey run` : injection dans un processus enfant

```
darkey run --project mon-projet -- python script.py
```

- La CLI récupère les secrets du projet et les injecte **uniquement dans l'environnement du processus enfant**, jamais dans le shell parent.
- La sortie standard et d'erreur du processus enfant passent par un **filtre de masquage** : toute occurrence d'une valeur de secret (y compris encodée en base64 ou URL) est remplacée par `[darkey:OPENAI_API_KEY]`.
- Limite assumée : un programme enfant malveillant peut toujours lire son propre environnement. C'est pourquoi on recommande 5.2 quand c'est possible.

### 5.2 Proxy d'injection local (recommandé)

```
agent ──HTTP──▶ localhost:7777/openai/v1/chat/completions
                       │  Darkey ajoute « Authorization: Bearer <clé> »
                       ▼
                api.openai.com (HTTPS)
```

- L'agent n'a **jamais** la clé, même dans son environnement : il ne possède que son token d'agent.
- Chaque route du proxy est liée à un hôte de destination autorisé (allowlist), pour empêcher l'agent d'envoyer la clé vers un serveur à lui.
- Modèles intégrés pour les API courantes (OpenAI, Anthropic, GitHub, Stripe…), et configuration libre pour les autres.

### 5.3 Serveur MCP

- `darkey mcp` expose des outils MCP pour Claude, Cursor, etc. : `list_secrets` (noms uniquement), `run_with_secrets`, `http_request_with_secret`.
- **Aucun outil ne renvoie une valeur en clair.**

## 6. API (aperçu)

Toutes les routes sont sous `/v1`, en JSON, sur HTTPS. Une spec OpenAPI complète sera écrite dans `darkey-api`.

| Méthode | Route | Qui | Rôle |
|---|---|---|---|
| POST | `/v1/vault/init` | propriétaire | Crée le coffre, renvoie la phrase de secours une seule fois |
| POST | `/v1/vault/unlock` | propriétaire | Déverrouille avec mot de passe ou phrase de secours |
| GET/POST | `/v1/projects` | propriétaire | Liste / crée des projets |
| GET/PUT/DELETE | `/v1/projects/{id}/secrets/{name}` | propriétaire | Gère les secrets (la lecture de la valeur est réservée au propriétaire) |
| POST | `/v1/projects/{id}/rotate` | propriétaire | Tourne la clé du projet |
| GET/POST/DELETE | `/v1/agents` | propriétaire | Crée / révoque des tokens d'agent |
| POST | `/v1/agent/resolve` | agent | Utilisé par la CLI pour `run` et le proxy ; renvoie des secrets chiffrés pour la session de la CLI, jamais au processus de l'agent |
| GET | `/v1/audit` | propriétaire | Journal d'audit |

Stockage : **SQLite** en local, **Postgres** sur VPS (via `sqlx`).

## 7. App desktop et site

- **Desktop (Tauri 2)** : gestion des projets, secrets, agents et journal d'audit. Démarre l'API locale en tâche de fond. Le front est en web (React), ce qui permet de partager le thème avec le site.
- **Site (AdonisJS)** : vitrine + docs. Reprend la base Moviess (monorepo pnpm/Turbo, AdonisJS 7, Inertia + React 19, Tailwind 4, shadcn), en gardant uniquement le module `marketing`, `core`, `common` et `packages/ui`. Backend ajouté plus tard.
- **Thème** : sombre, nuances de rouge. Proposition de jetons :
  - fond `#0B0809`, surface `#151012`, bordure `#2A1A1E`
  - rouge principal `#E11D48`, survol `#F43F5E`, rouge profond `#9F1239`
  - texte `#F5F0F1`, texte secondaire `#A8949A`

## 8. Plus tard (prévu dans la conception, pas en v1)

- **Équipes / multi-utilisateurs** : chaque membre a sa paire de clés (X25519) ; la DEK d'un projet est chiffrée pour chaque membre qui y a accès. Le schéma par enveloppe actuel le permet sans migration lourde.
- **Synchronisation local ↔ VPS** : le VPS ne voit que des données chiffrées (chiffrement de bout en bout), la synchro se fait par versions de projet.
- Backend du site (comptes, hébergement géré).
- Audit de sécurité externe avant la v1.0.

## 9. Distribution

Binaires GitHub Releases (macOS, Linux, Windows), Homebrew, `cargo install darkey-cli`, image Docker pour `darkey-api`, installeurs Tauri pour le desktop.

## 10. Décisions

- Organisation GitHub : `darkey-dev`, un dépôt par composant.
- Phrase de secours : 12 mots BIP39 + un 13e mot version/somme de contrôle (section 4.2).
- Site : en français pour l'instant, mais tous les textes passent par des fichiers de traduction (`fr` par défaut) pour ajouter d'autres langues plus tard. Moviess gère déjà l'i18n, on garde ce mécanisme.
