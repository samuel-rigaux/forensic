# 🔎 Analyse Forensic – Inspecteur Debug : résolution d'un crime informatique

> Enquête numérique sur trois preuves : deux captures réseau et une image de mémoire vive. Projet B3, La Plateforme.

⚠️ **Avertissement** : les preuves contiennent des traces de logiciels malveillants réels. Elles ne sont pas publiées dans ce dépôt. Les indicateurs sont « désarmés » (`[.]`, `hxxp`) : ne pas les visiter.

## Sommaire

1. [Contexte](#1-contexte)
2. [Résultats en bref](#2-résultats-en-bref)
3. [Concepts](#3-concepts)
4. [Architecture et méthode](#4-architecture-et-méthode)
5. [Job 00 – Outils et justification](#5-job-00--outils-et-justification)
6. [Job 01 – STRRAT](#6-job-01--strrat)
7. [Job 02 – Koi Stealer](#7-job-02--koi-stealer)
8. [Job 03 – Meterpreter en mémoire](#8-job-03--meterpreter-en-mémoire)
9. [Techniques MITRE ATT&CK](#9-techniques-mitre-attck)
10. [Réponses aux quatre questions](#10-réponses-aux-quatre-questions)
11. [Recommandations](#11-recommandations)
12. [Reproduire l'analyse](#12-reproduire-lanalyse)
13. [Veille et ressources](#13-veille-et-ressources)

---

## 1. Contexte

Une entreprise a détecté une activité suspecte sur son réseau. Plusieurs machines semblent compromises et des informations critiques pourraient avoir été exfiltrées. L'enquête répond à quatre questions :

1. Quels événements suspects se sont produits ?
2. Quels outils et techniques l'attaquant a-t-il utilisés ?
3. Quels sont les dommages ?
4. Comment éviter une récidive ?

## 2. Résultats en bref

| Job | Preuve | Date (UTC) | Victime | Compte | Menace | Serveur de commande |
| --- | --- | --- | --- | --- | --- | --- |
| **01** | PCAP | 30/07/2024 | DESKTOP-SKBR25F | ccollier | **STRRAT** | `141.98.10[.]79:12132` |
| **02** | PCAP | 04/09/2024 | DESKTOP-RNVO9AT | afletcher | **Koi Loader / Koi Stealer** (attribution) | `79.124.78[.]197:80` |
| **03** | Dump RAM | 31/07/2019 | JOHNOC-PC | johnoc | **Meterpreter** | `172.16.169[.]164:4444` |

## 3. Concepts

| Notion | Définition |
| --- | --- |
| **Forensic** | Collecter, préserver et analyser des traces numériques de façon exploitable comme preuve |
| **Chaîne de conservation** | Traçabilité d'une preuve ; l'empreinte SHA-256 montre qu'elle n'a pas changé |
| **Ordre de volatilité** | Collecter d'abord ce qui disparaît le plus vite, comme la RAM (RFC 3227) |
| **IOC** | Indicateur de compromission : IP, domaine, URL, fichier |
| **TTP** | Tactiques, techniques et procédures, décrites par MITRE ATT&CK |
| **C2** | Serveur de commande et de contrôle d'un malware |

## 4. Architecture et méthode

```mermaid
flowchart LR
    subgraph P["Preuves en lecture seule"]
        A["job01.pcap"]
        B["2024-09-04-traffic-analysis-exercise.pcap"]
        C["memdump.mem"]
    end
    subgraph S["Poste d'analyse Windows 11"]
        H["SHA-256"]
        W["Wireshark / TShark"]
        V["Volatility 3"]
    end
    A --> H
    B --> H
    C --> H
    H --> W
    H --> V
    W --> R["Rapports d'incident"]
    V --> R
    R --> M["IOC, MITRE ATT&CK, recommandations"]
```

La démarche suit les quatre phases du NIST SP 800-86 : **collecte, examen, analyse, rapport**. Aucun fichier malveillant n'a été exécuté ni extrait. Toutes les heures sont en **UTC**.

| Fichier | Taille | SHA-256 |
| --- | --- | --- |
| `job01.pcap` | 11,5 Mo | `c48854c24223cf7b4e9880ea72a21a877e4138e4ce36df7b7656e5c6c4043f68` |
| `2024-09-04-traffic-analysis-exercise.pcap` | 2,1 Mo | `8fee06d0b1686faab4364f5b7a741e736ad7e713d5ca9299ff9161a4b4d4862e` |
| `memdump.mem` | 2,1 Go | `e35a660421752b58989ee575566ff42a7c16ed3c9869a69dbce0bc23405d3a7c` |

Chaque constat porte un niveau de certitude : **prouvé** (visible dans la preuve), **probable** (déduit), **non vérifiable**.

## 5. Job 00 – Outils et justification

| Job | Outil | Pourquoi | Fonction décisive | Adapté ? |
| --- | --- | --- | --- | --- |
| 01 | Wireshark | Décode NBNS, Kerberos, SAMR, TLS et HTTP | *Follow TCP Stream* | Oui, C2 en clair. Limite : HTTPS illisible |
| 02 | Wireshark + TShark | Requêtes répétées à compter | Lecture du SNI, export TShark | Oui. Limite : charges chiffrées |
| 03 | Volatility 3 | Reconnaît automatiquement le Windows 7 SP1 x86 | `pstree`, `psscan`, `netscan`, `malfind`, `vadregexscan` | Oui. Limite : `cmdscan` non pris en charge |

Outils écartés : Autopsy et FTK Imager (pas d'image disque), Rekall (abandonné), Volatility 2 (Python 2), Zeek (surdimensionné ici), LiME et Belkasoft (dump déjà acquis).

---

## 6. Job 01 – STRRAT

### Résumé analytique

Le **30/07/2024 à 02:40:05 UTC**, le poste de **Clark Collier** s'est connecté à `141.98.10[.]79:12132`. Le trafic en clair identifie **STRRAT**, un cheval de Troie d'accès à distance écrit en Java. Pendant 8 min 28 s, **102 messages** ont transmis l'identité du poste et le titre des fenêtres actives. Aucun ordre du serveur ni transfert de fichier vers lui n'est visible. Le vecteur initial précède la capture.

| Heure (UTC) | Événement |
| --- | --- |
| 02:39:53 | Connexions à GitHub (environ 833 Ko depuis `objects.githubusercontent.com`) |
| 02:39:57 | Connexions à `repo1.maven.org` (environ 8,9 Mo) |
| 02:40:05 | Ouverture de la connexion au C2 |
| 02:40:06 | Géolocalisation via `ip-api.com` |
| 02:40:07 | Premier message STRRAT |
| 02:48:34 | Dernier message, fin de capture |

```text
ping|STRRAT|1BE8292C|DESKTOP-SKBR25F|ccollier|Microsoft Windows 11 Pro|64-bit|Windows Defender||1.6|US:United States|Not Installed|1 Sec
```

Le 9ᵉ champ, en Base64, contient la fenêtre active, par exemple `pounds-formula [Compatibility Mode] - PowerPoint`.

### Détails de la victime

| Élément | Valeur |
| --- | --- |
| Nom d'hôte | DESKTOP-SKBR25F |
| Adresse IP | 172.16.1.66 |
| Adresse MAC | 00:1e:64:ec:f3:08 |
| Compte Windows | ccollier (Clark Collier) |
| Système | Windows 11 Pro 64 bits |

### IOC

| Indicateur | Type | Fiabilité |
| --- | --- | --- |
| `141.98.10[.]79`, TCP 12132 | C2 | Malveillant |
| `ping\|STRRAT\|` | Motif réseau | Malveillant |
| `1BE8292C` | Identifiant du bot | Malveillant |
| `hxxp://ip-api[.]com/json/` (208.95.112[.]1) | URL / IP | Service légitime détourné |
| `repo1.maven[.]org`, `objects.githubusercontent[.]com` | Domaines | Légitimes, contexte seulement |

---

## 7. Job 02 – Koi Stealer

### Résumé analytique

Le **04/09/2024 à 17:35:04 UTC**, le poste d'**Andrew Fletcher** a contacté en HTTPS `www.bellantonicioccolato[.]it`, puis à 17:35:07 le C2 `79.124.78[.]197` en HTTP. Le motif des requêtes correspond à **Koi Loader / Koi Stealer**, un voleur d'informations. **48 POST** vers `/foots.php` se sont succédé jusqu'à 18:31:53. Aucune exfiltration volumineuse n'est visible, mais les identifiants du poste sont à considérer comme compromis.

| Heure (UTC) | Événement |
| --- | --- |
| 17:35:04 | TLS vers `www.bellantonicioccolato[.]it`, livraison probable |
| 17:35:07 | Premier POST `/foots.php` |
| 17:35:09 | Second échange TLS avec le même site |
| 17:35:11 | GET `/index.php?id=&subid=qIOuKk7U` |
| 17:35:12 | POST `/index.php` |
| 18:31:53 | Dernier POST `/foots.php` |

Le site n'apparaît dans aucune requête DNS de la capture : seul le **SNI TLS** le révèle.

### Détails de la victime

| Élément | Valeur |
| --- | --- |
| Nom d'hôte | DESKTOP-RNVO9AT |
| Adresse IP | 172.17.0.99 |
| Adresse MAC | 18:3d:a2:b6:8d:c4 |
| Compte Windows | afletcher (Andrew Fletcher) |
| Domaine | bepositive.com |

### IOC

| Indicateur | Type | Fiabilité |
| --- | --- | --- |
| `79.124.78[.]197`, TCP 80 | C2 | Malveillant |
| `hxxp://79.124.78[.]197/foots.php` | URL | Malveillant |
| `hxxp://79.124.78[.]197/index.php` | URL | Malveillant |
| `hxxp://79.124.78[.]197/index.php?id=&subid=qIOuKk7U` | URL | Malveillant |
| `www.bellantonicioccolato[.]it` (46.254.34[.]201) | Domaine / IP | Suspect, peut-être piraté |
| `30168213-3be0-a751-81a0-cf3b228c8654` | Identifiant du bot | Malveillant |

---

## 8. Job 03 – Meterpreter en mémoire

### Résumé analytique

Le **31/07/2019 à 12:16:12 UTC**, l'utilisateur **johnoc** a reçu un faux e-mail de facture. À 12:45:34 il a ouvert `invoice.docm`. Treize secondes plus tard, Word a lancé `rad5163B.tmp.exe`, un **Meterpreter** connecté à `172.16.169[.]164:4444`. L'attaquant a reconnu le système, installé une persistance et chargé des modules de vol d'identifiants. Deux sessions étaient encore actives lors du dump (13:45:40).

```mermaid
flowchart TD
    A["12:16 E-mail Your invoice 34625"] --> B["12:45:34 Word ouvre invoice.docm"]
    B --> C["12:45:47 rad5163B.tmp.exe, Meterpreter"]
    C --> D["172.16.169.164 port 4444"]
    C --> E["12:51 Reconnaissance : netstat, net, systeminfo, reg"]
    C --> F["12:53:57 Persistance : clé Run et script VBS"]
    F --> G["rfhyMVOQxfc.exe, relancé à 13:45:17"]
    G --> D
    C --> H["13:38 tior.exe, bVwHCYX.exe : contournement UAC probable"]
    H --> D
```

### Preuves clés

| Constat | Plugin Volatility 3 | Certitude |
| --- | --- | --- |
| Windows 7 SP1 x86, dump du 31/07/2019 13:45:40 | `windows.info` | Prouvé |
| Word lance un exécutable depuis `Temp` | `windows.pstree` | Prouvé |
| Connexions vers le port 4444 | `windows.netscan` | Prouvé |
| Code injecté dans le PID 1416 | `windows.malware.malfind` | Prouvé |
| `metsrv.dll`, modules `stdapi`, `priv`, `kiwi`, `mimikatz`, `incognito`, `powershell` | `windows.vadregexscan` | Prouvé (chargés) |
| Persistance par clé Run | `windows.registry.printkey` | Prouvé |
| E-mail d'origine en mémoire d'Outlook | `windows.vadregexscan` | Prouvé |
| Contournement de l'UAC | `windows.psscan` | Probable |
| Vol d'identifiants | – | Probable |
| Exfiltration de fichiers | – | Non vérifiable |

### Détails de la victime

| Élément | Valeur |
| --- | --- |
| Nom d'hôte | JOHNOC-PC |
| Adresse IP | 172.16.169.167 |
| Adresse MAC | 00:0c:29:fd:e6:c5 (DUID DHCPv6, confirmé par 439 trames en RAM) |
| Compte Windows | johnoc (administrateur local) |
| Système | Windows 7 Professionnel SP1 32 bits |

### IOC

| Indicateur | Type | Fiabilité |
| --- | --- | --- |
| `172.16.169[.]164`, TCP 4444 | C2 (adresse privée de laboratoire) | Malveillant |
| `tcp://172.16.169[.]164:4444` | Adresse du C2 en mémoire | Malveillant |
| `185.163.111[.]168` | IP d'origine de l'e-mail | Suspect |
| `hu6nsk+fgbeuap1buy4o@guerrillamail[.]com` | Expéditeur | Malveillant |
| `guerrillamail[.]com` | Messagerie jetable | Suspect |
| `invoice.zip`, `invoice.docm` | Pièce jointe | Malveillant |
| `%TEMP%\rad5163B.tmp.exe` | Trojan | Malveillant |
| `%TEMP%\krtYMkVgyjNdd.vbs` | Script de persistance | Malveillant |
| `HKCU\...\CurrentVersion\Run\YPDKhVAXzZSU` | Clé de registre | Malveillant |
| `%TEMP%\rad41020.tmp\rfhyMVOQxfc.exe` | Trojan relancé | Malveillant |
| `%TEMP%\RGoEsDNcZhEnl.exe`, `bVwHCYX.exe`, `tior.exe` | Outils déposés | Malveillant |

Aucun domaine ni URL de C2 n'a été trouvé : le trojan contacte directement une adresse IP.

---

## 9. Techniques MITRE ATT&CK

| Technique | Nom | Jobs |
| --- | --- | --- |
| T1566.001 | Pièce jointe de phishing | 03 |
| T1204.002 | Exécution d'un fichier malveillant | 03 |
| T1059.003 / T1059.005 | Invite de commandes / Visual Basic | 03 |
| T1547.001 | Clé Run | 03 |
| T1055 | Injection de code | 03 |
| T1548.002 | Contournement de l'UAC (*probable*) | 03 |
| T1003 | Vol d'identifiants (*probable*) | 03 |
| T1082 / T1033 | Découverte du système / de l'utilisateur | 01, 03 |
| T1010 | Découverte des fenêtres actives | 01 |
| T1614 | Découverte de la localisation | 01 |
| T1571 | Port non standard | 01, 03 |
| T1071.001 | Protocole web | 02 |
| T1105 | Transfert d'outils (*probable*) | 01, 02 |

## 10. Réponses aux quatre questions

**Événements suspects.** Balise STRRAT toutes les 5 secondes (01), 48 POST vers un C2 (02), document Word lançant un trojan (03).

**Outils et techniques.** STRRAT, Koi Loader / Koi Stealer, Meterpreter avec kiwi et mimikatz ; phishing, macro, persistance et ports inhabituels.

**Dommages.** Prises de contrôle à distance, activité espionnée, identifiants potentiellement volés, registre modifié et fichiers malveillants déposés. Aucune exfiltration de fichiers n'est démontrée par les preuves.

**Éviter une récidive.** Voir ci-dessous.

## 11. Recommandations

| Priorité | Action |
| --- | --- |
| 🔴 Immédiat | Isoler les postes sans les éteindre, acquérir mémoire et disque |
| 🔴 Immédiat | Bloquer les C2, rechercher les IOC sur tout le parc |
| 🔴 Immédiat | Réinitialiser les comptes depuis un poste sain et révoquer les sessions |
| 🟠 Court terme | Réinstaller les postes compromis |
| 🟠 Court terme | Bloquer les macros venant d'Internet et l'exécution depuis `%TEMP%` |
| 🟠 Court terme | Filtrer les flux sortants, retirer les droits d'administrateur local, remplacer Windows 7 |
| 🟢 Long terme | EDR, SIEM, MFA, filtrage des messageries jetables, sensibilisation |
| ⚖️ Juridique | Évaluer la notification à la CNIL sous 72 h (RGPD, art. 33) et le dépôt de plainte |

## 12. Reproduire l'analyse

Environnement : Windows 11, Wireshark / TShark 4.6.10, Python 3.13, Volatility 3 2.28.2.

**Filtres Wireshark**

```text
nbns
kerberos.CNameString and !(kerberos.CNameString contains "$")
samr.samr_UserInfo21.full_name
(http.request or tls.handshake.type == 1) and !(ssdp)
frame contains "STRRAT"
ip.addr == 79.124.78.197 and http
```

**Volatility 3 (PowerShell)**

```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install volatility3==2.28.2
$env:PYTHONUTF8 = '1'
$vol = ".\.venv\Scripts\vol.exe"
$mem = "evidence\memdump.mem"
& $vol -q -f $mem windows.info
& $vol -q -f $mem windows.pstree
& $vol -q -f $mem windows.psscan
& $vol -q -f $mem windows.netscan
& $vol -q -f $mem windows.malware.malfind --pid 1416
& $vol -q -f $mem windows.vadregexscan --pid 1416 --pattern 'metsrv\.dll|ext_server_[a-z]+\.x86\.dll'
& $vol -q -f $mem windows.registry.printkey --key 'Software\Microsoft\Windows\CurrentVersion\Run'
```

## 13. Veille et ressources

- STRRAT : [SANS ISC](https://isc.sans.edu/diary/27798), [BlackBerry](https://blogs.blackberry.com/en/2021/10/threat-thursday-strrat-malware)
- Koi Stealer : [P. Kluka](https://medium.com/@pavol.kluka/network-traffic-analysis-koi-loader-stealer-2dfc4daf8b35)
- Exercices d'origine : [malware-traffic-analysis.net](https://www.malware-traffic-analysis.net/) (30/07/2024 et 04/09/2024)
- Outils : [Wireshark](https://www.wireshark.org/docs/), [Volatility 3](https://volatility3.readthedocs.io/), [MITRE ATT&CK](https://attack.mitre.org/)
- Base de connaissances du sujet : [Geekflare](https://geekflare.com/fr/forensic-investigation-tools/), [Linux CTFtools](https://github.com/k-lfa/Linux-CTFtools), [CAINE](https://www.caine-live.net/), [Cyber Learning](https://cyber-learning.fr/), [SecNumacadémie](https://www.secnumacademie.gouv.fr/), [Root-Me](https://www.root-me.org/fr/Capture-The-Flag/)

### Compétences visées

- Participer à la mesure et à l'analyse du niveau de sécurité de l'infrastructure
- Participer à la détection et au traitement des incidents de sécurité
