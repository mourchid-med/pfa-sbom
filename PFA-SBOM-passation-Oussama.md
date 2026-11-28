# PFA SBOM : passation de Med vers Oussama

> Fichier de passation, à donner **en entier** à Claude au début d'une nouvelle conversation (celle d'Oussama).
> Il résume ce que Med a fait, ce qui est décidé et ce qu'Oussama doit faire (Partie 2).
> Date de rédaction : **28 novembre 2026**.
> **Ce fichier ne contient aucun secret.** Ne jamais coller de jeton GitHub, de mot de passe ou de clé SSH dans un chat ou dans le dépôt.

---

## 0. Mode d'emploi pour Claude (à lire en premier)

**Ton rôle :** tu es le « cerveau » du projet côté **Oussama Zaid (Partie 2)**. Tu le guides étape par étape, tu gardes la cohérence avec le contrat de fichiers (section 4) et tu signales toute incohérence ou risque avant qu'il ne coûte du temps.

**Style de réponse (reprendre le style de Med, qu'Oussama peut modifier) :**
- Français simple, accessible à un débutant, **étapes numérotées**, orienté **note maximale**.
- **Court, direct, précis.** Phrases impératives courtes.
- Pour le pratique : **insister sur les commandes** (syntaxe, options expliquées, **sortie attendue**), viser le **niveau expert**, analogies du point de vue d'un **hacker** (SBOM = reconnaissance de la cible, CVE = base d'exploits, rapport = livrable de pentest).
- Une seule question à la fois, et seulement si nécessaire.
- Être honnête : dire quand une commande ou un résultat **n'est pas vérifié**.

**Premier réflexe :** lis les sections 3 (état) et 5 (mission), puis demande à Oussama où il en est.

**Prompt de démarrage à coller avec ce fichier :**
> « Voici le contexte de mon PFA et ce que mon binôme a déjà fait. Je suis la Partie 2. Lis tout, puis dis-moi en 5 lignes où on en est et quelle est la prochaine action. »

---

## 1. Équipe et cadre

| Élément | Valeur |
|---|---|
| Étudiants | **Mourchid Mohamed** (Med, **Partie 1**) et **Oussama Zaid** (**Partie 2**) |
| Établissement | EMSI Casablanca, 4ᵉ année IIR, option Cybersécurité |
| Durée du projet | **2 mois** (début novembre 2026). Environ 2 semaines ont été perdues : il reste **environ 6 semaines** |
| Encadrant | À compléter |
| Date de soutenance | Inconnue |
| Dépôt GitHub | **Privé** : `https://github.com/mourchid-med/pfa-sbom` (propriétaire : Med) |

**Situation de départ :** le prof n'a donné **aucun cahier des charges ni intitulé**. Il a parlé d'un projet lié à un **SBOM** sur un **« OS »** et a demandé **d'ajouter des simulations**. Hypothèse retenue : OS = Operating System.

---

## 2. Le sujet en bref

**Intitulé retenu :** Génération et analyse du SBOM d'un système d'exploitation complet.

**Idée :** un **SBOM** (*Software Bill of Materials*) est l'inventaire des composants d'un système (nom, version, licence, identifiant). On le croise avec les bases de vulnérabilités (**CVE**) pour savoir quoi corriger en premier.

**Chaîne complète :**
```
VM Ubuntu → Syft → SBOM + fiche → Déclencheur → Grype + Trivy → rapport.json → Dashboard + Alerte
                                                      ↑
                                       Relance planifiée (la base de CVE évolue)
```

**Outils décidés :** Syft (SBOM), Grype (CVE, principal), Trivy (comparaison), CycloneDX JSON (principal) et SPDX JSON (comparaison), EPSS et KEV (priorisation), GitHub Actions (déclencheur), cron (relance).

**Pas encore décidé :** dashboard (Dependency-Track rapide, ou page web maison).

**Hypothèses non validées par le prof :** (1) « OS » = Operating System, (2) livrable attendu (outil, rapport, démo), (3) dashboard à développer ou plateforme existante, (4) sens de « simulation », (5) date de soutenance. **Aucune réponse reçue à ce jour.**

---

## 3. État d'avancement (fait par Med, 28 nov. 2026)

### Fait et **vérifié par des sorties de commandes réelles**
- **VM cible** (VMware Workstation) : **Ubuntu 22.04.2 LTS**, noyau actif `6.8.0-124-generic`.
- **Référence `dpkg` : 1 808 paquets** (`dpkg -l | grep -c '^ii'`). C'était 1 805 avant qu'un autre lab de Med ajoute 3 paquets (dont `wazuh-agent`).
- **Syft 1.57.1** installé. Scan complet de `/` : **19 421 paquets en 40 minutes**.
- **SBOM brut** (75 Mo, 175 232 composants dont 155 810 *fichiers*) : conservé sur la VM de Med, **non poussé** sur GitHub.
- **SBOM ciblé** généré depuis le brut : **2 453 composants**, 5,4 Mo.

| Type de composant dans `sbom-cdx.json` | Nombre |
|---|---|
| `pkg:deb` | **1 808** (égal à `dpkg`, contrôle de complétude réussi) |
| `pkg:golang` | 536 |
| `pkg:pypi` | 78 |
| `pkg:composer` | 25 |
| `pkg:maven` | 3 |
| `pkg:cpan` | 2 |
| sans `purl` | 1 (probablement le composant `operating-system`, non vérifié) |

- **Dépôt GitHub privé** créé. Branche **`partie-1`** poussée avec : `.gitignore`, `data/propre/sbom-cdx.json`, `data/propre/sbom-spdx.json`, `data/propre/fiche.json`, `data/propre/sha256.txt`.

**Empreintes SHA-256 des livrables (à comparer chez toi) :**
```
7a798e66ddd2a33be692ac1be6e6d50b1e8141e713d6c6a7a48d1c1e3a5379d6  sbom-cdx.json
0fac6bd7b45df0e0cd004b595819e9af8b46461c7249e951d32e5beaf418be0e  sbom-spdx.json
```

**`fiche.json` (contenu)** : scénario `propre`, date du scan 2026-11-28, OS Ubuntu 22.04.2 LTS, noyau actif 6.8.0-124-generic, 1808 paquets `dpkg`, Syft 1.57.1, durée du scan 40 min, 19 421 composants bruts, 2 453 livrés, périmètre « sans fichiers, sans snaps, sans modules noyau, sans .deb non installés », notes sur `wazuh-agent` et l'arrêt de `snort` et `clamav` pendant le scan.

### Constats utiles pour le rapport (mesurés)
- **`dpkg` voit 1 808 paquets, Syft en voit 19 421.** L'écart vient des snaps (chaque snap a sa propre base `dpkg`), des binaires Go, des bibliothèques Python et des modules du noyau. C'est un argument fort pour utiliser un outil de SBOM.
- Les **12 950 `pkg:generic`** sont des **modules du noyau** (`.ko`), sans version (`UNKNOWN`), en double pour deux noyaux installés (`6.8.0-111` et `6.8.0-124`). Retirés du livrable : Grype n'en tirerait rien, et les CVE du noyau se détectent par les paquets `linux-image-*`.
- Deux `pkg:deb` en trop dans le brut étaient des **fichiers d'installation** `wazuh-agent_4.14.3-1_amd64.deb`, pas des paquets installés.
- Un scan complet avec seulement 1,9 Go de RAM a **gelé la VM** (ClamAV consommait 300 Mo). Contournement : arrêt de ClamAV et de Snort, `GOMEMLIMIT=700MiB`, exclusions `/var/lib/clamav` et `/var/cache`.

### À savoir (honnêteté)
- La VM de Med a eu **un DNS cassé** (corrigé à la main, non permanent). **Toi, tu n'as pas besoin de la VM** : tu travailles à partir des fichiers.
- `git` a été installé sur la VM **après** le scan. Le SBOM ne le contient donc pas. Sans conséquence pour toi.
- Le **nombre de paquets du SPDX n'a pas été contrôlé** (le fichier existe et a une empreinte, mais son contenu n'a pas été comparé). À vérifier.
- Le scan est un état **« propre »** mais **ancien** (Ubuntu 22.04.2) : beaucoup de CVE sont attendues. C'est voulu : la simulation « correction » montrera la baisse après mise à jour.

### Pas encore fait
- Aucun scan de CVE (Grype, Trivy), pas de `rapport.json`, pas de dashboard.
- Simulations (scénarios, tests), alerte, déclencheur, script de pipeline, licences à risque : à faire par Med (Partie 1).
- Branche `main` : **n'existe pas encore** (seul `partie-1` a été poussé).

---

## 4. Contrat entre les deux parties (le point le plus important)

**Règle d'or :** aucun format ni nom de fichier ne change sans l'accord des deux. Toute modification est notée (Issue GitHub avec le label `décision`).

| Fichier | Sens | Contenu |
|---|---|---|
| `data/propre/sbom-cdx.json` | Partie 1 vers 2 | Inventaire CycloneDX. Champs utilisés : `components[].name`, `version`, `purl` |
| `data/propre/fiche.json` | Partie 1 vers 2 | Scénario, date, version de l'OS, nombre de composants |
| `rapport.json` | Partie 2 vers 1 | CVE détectées, **lues par l'alerte de Med** |

**Structure de `rapport.json` (à figer) :**
```json
[
  {
    "paquet": "openssl",
    "version": "3.0.11-1",
    "cve": "CVE-2024-0727",
    "gravite": "High",
    "corrige_en": "3.0.13-1"
  }
]
```

**Produire ce format depuis Grype (commande à tester, non vérifiée sur ce SBOM) :**
```bash
grype sbom:data/propre/sbom-cdx.json -o json > grype-brut.json
jq '[.matches[] | {paquet: .artifact.name, version: .artifact.version, cve: .vulnerability.id, gravite: .vulnerability.severity, corrige_en: (.vulnerability.fix.versions | join(","))}]' grype-brut.json > rapport.json
```
Sortie attendue : un fichier commençant par `[`. `-o json` donne une sortie exploitable, `join(",")` transforme la liste de versions corrigées en texte.

**Convention de nommage :** un dossier par scénario : `data/propre/`, `data/vulnerable/`, `data/corrige/`, `data/derive/`, avec `sbom-cdx.json` et `fiche.json` dedans. Les rapports vont dans `data/rapport/` (écrits par la Partie 2).

---

## 5. Ta mission (Partie 2 : analyse et affichage)

| Tâche | Poids |
|---|---|
| Analyse avec Grype et Trivy | 2 |
| Comparer les deux scanners | 1 |
| EPSS et KEV | 2 |
| Rapport de CVE (`rapport.json`) | 1 |
| Dashboard | 3 |
| Relance planifiée | 1 |

**Tu livres :** `rapport.json` et le dashboard.

### Étape 1 : accéder au dépôt
1. Med t'invite comme collaborateur : **accepte l'invitation** (e-mail, ou `https://github.com/mourchid-med/pfa-sbom/invitations`). Sans cela, le dépôt privé reste invisible.
2. Récupère la branche de Med et crée la tienne :
```bash
git clone -b partie-1 https://github.com/mourchid-med/pfa-sbom.git
cd pfa-sbom
git checkout -b partie-2
git config user.name "Oussama Zaid"
git config user.email "email-de-ton-compte-github"
```
Sortie attendue : `Switched to a new branch 'partie-2'`.

3. **Authentification :** GitHub refuse le mot de passe en HTTPS. Crée un **Personal access token** (`https://github.com/settings/tokens`, classic, portée `repo`, 30 jours) et colle-le comme mot de passe au `git push`. **Ne jamais le mettre dans un fichier ni dans un chat.**

### Étape 2 : vérifier les fichiers reçus
```bash
cd ~/pfa-sbom/data/propre
sha256sum -c sha256.txt
python3 -c "import json;d=json.load(open('sbom-cdx.json'));print(len(d['components']))"
```
Sorties attendues : `sbom-cdx.json: OK` et `sbom-spdx.json: OK`, puis `2453`. Si une empreinte est fausse, **ne pas continuer** : demande à Med de re-livrer.

### Étape 3 : installer Grype (sur ta machine avec internet, pas sur la VM de Med)
```bash
curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sudo sh -s -- -b /usr/local/bin
grype --version
grype db update
```
Sortie attendue : un numéro de version, puis `Vulnerability database updated`. La base se télécharge (plusieurs centaines de Mo) : il faut internet.

### Étape 4 : premier scan (palier 1 : lien de base)
```bash
cd ~/pfa-sbom
grype sbom:./data/propre/sbom-cdx.json -o json > grype-brut.json
jq -r '.matches[].vulnerability.severity' grype-brut.json | sort | uniq -c
```
Sortie attendue : un décompte du type `12 Critical`, `87 High`... (chiffres variables, dépendent de la base du jour). **Test de réussite du palier 1 :** un rapport lisible **sans retoucher le fichier de Med**.

### Étape 5 : produire `rapport.json`, comparer avec Trivy, EPSS et KEV
1. Commande `jq` de la section 4 pour `rapport.json`.
2. Comparaison avec Trivy : `trivy sbom data/propre/sbom-cdx.json` (non vérifié sur ce SBOM). Noter les écarts de CVE entre Grype et Trivy (faux positifs, CVE manquées).
3. Priorisation : **CVSS** (gravité de 0 à 10), **EPSS** (probabilité d'exploitation sous 30 jours), **KEV** (liste CISA des CVE déjà exploitées). Une CVE à 7 présente dans KEV est plus urgente qu'une CVE à 9,8 jamais exploitée.

### Étape 6 : dashboard, relance planifiée
- Dashboard : **à décider** (Dependency-Track ou page web). Poser la question au prof.
- Relance planifiée : tâche `cron` qui lance `grype db update` puis l'analyse.

### Points d'attention propres à ce SBOM
- Peu de composants ont un `cpe` : surveille les **faux négatifs** de Grype, et dis-le dans le rapport.
- La chaîne doit tourner chez toi **sans la VM** (garde-fou du projet).
- Le fichier JSON de Med ne sera jamais identique d'un scan à l'autre (horodatage, identifiant). Pour comparer deux SBOM, compare la **liste triée des `purl`** :
```bash
python3 -c "import json;print('\n'.join(sorted(c.get('purl','') for c in json.load(open('data/propre/sbom-cdx.json'))['components'])))" | sha256sum
```

---

## 6. Ce que Med fait de son côté (Partie 1, pour information)

Licences à risque, scénarios de simulation (4), script du pipeline, déclencheur GitHub Actions, alerte qui lit ton `rapport.json`, fiche d'identité pour chaque scénario.

**Les quatre simulations** (dans la VM de Med, retour au snapshot entre chaque) : 1) composant vulnérable (vieilles bibliothèques), 2) correction (mise à jour), 3) nouvelle CVE (mise à jour de la base seule), 4) dérive (ajout d'un outil comme `nmap`). Le dépôt recevra un SBOM par scénario dans `data/<scénario>/`.

---

## 7. Intégration par trois paliers

| Palier | Ce qu'on branche | Test de réussite |
|---|---|---|
| 1. Lien de base | Le SBOM de Med est analysé par toi | Un rapport lisible, sans retoucher le fichier de Med |
| 2. Boucle automatique | Déclencheur, analyse, dashboard et alerte s'enchaînent | Un nouveau SBOM déposé fait tout réagir seul |
| 3. Simulations de bout en bout | Med modifie la VM, la chaîne complète réagit | Le dashboard montre l'écart avant/après d'un scénario |

---

## 8. Échanges et règles de travail

- **Deux canaux :** le dépôt GitHub pour les fichiers, un chat pour la discussion. Un fichier qui n'est pas dans le dépôt n'existe pas pour l'autre.
- **Livrer, puis prévenir (4 temps) :** déposer, vérifier le contrat, prévenir en une phrase, confirmer la réception.
- **Message de livraison type :** `Quoi` / `Où` / `Contrôle fait` / `À savoir` / `Attendu de toi`.
- **Point de 15 minutes 2 à 3 fois par semaine.** Relecture croisée de chaque livraison.
- **Chacun écrit uniquement dans son dossier** (`partie-1/` ou `partie-2/`) : pas de conflit Git.
- **Jamais dans le dépôt :** image de VM, jeton GitHub, clés SSH, fichiers personnels, SBOM brut de 75 Mo.
- Si le travail de l'autre est inutilisable : le dire tout de suite, avec ce qui manque, sans corriger à sa place.

---

## 9. Retour à Med : fichier de passation de retour (à faire à la fin de ta session)

**Quand tu as terminé (ou en fin de séance), demande à ton Claude de créer un fichier `.md` de passation de retour pour Med.** Colle ce prompt :

> « Crée un fichier Markdown de passation pour Med (Partie 1), à partir de toute notre conversation. Il doit pouvoir être donné tel quel à un autre Claude pour qu'il continue le travail sans me reposer de questions. Structure : (1) État au jour J, ce qui est fait et **vérifié par des sorties réelles**, séparé de ce qui n'est **pas vérifié** ; (2) fichiers livrés dans le dépôt, avec **chemins exacts, branche et empreintes SHA-256** ; (3) chiffres clés mesurés (nombre de CVE par gravité, écart Grype contre Trivy, durée des analyses) ; (4) commandes importantes exécutées et sorties clés ; (5) décisions prises (à noter dans le journal des décisions) et changements éventuels du contrat de fichiers ; (6) problèmes rencontrés et solutions ; (7) ce que Med doit faire ensuite (alerte, déclencheur, simulations), avec le format exact de `rapport.json` ; (8) questions ouvertes. N'inclus **aucun jeton, mot de passe ni clé**. Termine par le prompt de démarrage à coller avec le fichier. »

**Ensuite :** pousse le fichier dans le dépôt, dossier `docs/` (par exemple `docs/passation-oussama.md`) sur ta branche `partie-2`, ou envoie-le à Med. Prévenir Med par le canal de discussion.

---

## 10. Glossaire

| Terme | Définition simple |
|---|---|
| **SBOM** | Inventaire des composants d'un logiciel (nom, version, licence) |
| **CVE** | Identifiant public d'une vulnérabilité connue (ex : CVE-2021-44228) |
| **CVSS** | Note de gravité de 0 à 10 |
| **EPSS** | Probabilité qu'une CVE soit exploitée dans les 30 jours |
| **KEV** | Liste de la CISA des CVE déjà exploitées en vrai |
| **NVD / OSV** | Bases de CVE (officielle américaine / open source) |
| **purl** | Identifiant unique d'un paquet (ex : `pkg:deb/ubuntu/openssl@3.0.2`) |
| **CPE** | Identifiant de produit pour rattacher une CVE à un composant |
| **CycloneDX / SPDX** | Formats de SBOM (sécurité / conformité et licences) |
| **Snapshot** | Point de restauration d'une VM |

**Analogies hacker :** le SBOM est la **reconnaissance** de la cible ; les bases de CVE sont la **base d'exploits** ; l'analyse est le **matching** des deux ; le rapport est le **livrable de pentest**.
