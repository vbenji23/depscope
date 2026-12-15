# ◎ DepScope

**Scanner de dépendances vulnérables, 100 % dans le navigateur.**

DepScope lit un fichier de dépendances (npm, PyPI, Composer, Maven), interroge la base de vulnérabilités open source [OSV.dev](https://osv.dev) et affiche, pour chaque paquet, les failles connues, leur sévérité CVSS et la version qui les corrige.

![Aperçu de DepScope](apercu.png)

## Fonctionnalités

- **Formats pris en charge** : `package.json`, `package-lock.json` (v1, v2, v3), `requirements.txt`, `composer.json`, `pom.xml` (avec résolution des `${propriétés}`)
- **Détection automatique** du format, par glisser-déposer, sélection de fichier ou copier-coller
- **Requête groupée** à l'API OSV (`/v1/querybatch`), puis récupération des fiches détaillées (8 requêtes en parallèle)
- **Score CVSS 3.x recalculé** à partir du vecteur, selon la formule officielle du FIRST, avec repli sur la sévérité GitHub Advisory quand il n'y a pas de vecteur v3
- **Version conseillée** : la plus petite version qui corrige toutes les failles trouvées pour la version installée
- **Score de santé** sur 100 et une note de A à F
- **Exports** en Markdown (à coller dans une PR ou un ticket) et en JSON
- **4 démos intégrées** avec des versions volontairement vieilles (Log4Shell, lodash, PyYAML…)

## Utilisation

Aucune installation, aucune dépendance, aucun build :
 site est en ligne sur https://vbenji23.github.io/depscope/
```bash
git clone https://github.com/vbenji23/depscope.git
cd depscope
# ouvrir index.html dans un navigateur
```

Le site peut aussi être publié tel quel sur **GitHub Pages** (Settings → Pages → branche `main`).

## Comment ça marche

```
fichier ──► détection du format ──► parsing (nom + version + écosystème)
                                           │
                                           ▼
                           POST api.osv.dev/v1/querybatch
                                           │  liste d'identifiants (GHSA, PYSEC…)
                                           ▼
                           GET api.osv.dev/v1/vulns/{id}  (×N, en parallèle)
                                           │
                                           ▼
                 score CVSS · version corrigée · score de santé ──► tableau + exports
```

| Fichier | Rôle |
|---|---|
| `index.html` | Structure de la page |
| `style.css` | Thème sombre, badges de sévérité |
| `app.js` | Parsers, calcul CVSS, comparaison de versions, appels OSV, rendu, exports |

## Sécurité et vie privée

- Seuls les **noms et versions** des paquets sont envoyés à l'API OSV. Le reste du fichier ne quitte jamais le navigateur.
- Tout ce qui vient du fichier ou de l'API est **échappé** avant d'être inséré dans la page, pour éviter qu'un nom de paquet ou un résumé piégé ne provoque une faille XSS.
- Taille de fichier limitée à 5 Mo.

## Limites connues

- Quand le fichier donne une **plage** (`^1.2.0`, `>=19.9`) plutôt qu'une version exacte, DepScope analyse la version minimale. Le symbole ≈ le signale. Pour un résultat exact, utilise le `package-lock.json`.
- Les dépendances **transitives** ne sont analysées qu'avec un lockfile npm.
- Les versions Maven héritées d'un parent ou d'un BOM ne peuvent pas être résolues : elles sont listées comme « non analysées ».
- Les scores CVSS v4 ne sont pas recalculés : on utilise alors la sévérité fournie par la base.

## Pistes d'évolution

- Support de `poetry.lock`, `Pipfile.lock`, `go.mod`, `Cargo.lock`
- Ajout du score EPSS (probabilité d'exploitation) et du catalogue CISA KEV
- Export SBOM au format CycloneDX

---

Projet réalisé par **Benjamin Vincenti**, étudiant en cybersécurité à Guardia Cyber School.
Données de vulnérabilités : [OSV.dev](https://osv.dev) (licence CC-BY 4.0).
