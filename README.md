# Garmin Personal Bridge — v3

Passerelle personnelle Garmin Connect Personal API, lancée manuellement depuis GitHub Actions. Objectif : constituer progressivement une base d'entraînement exploitable sans dépendre d'Interval.icu.

## Nouveautés v3

- Saisie des dates au format français **JJ/MM/AAAA** (ex. `04/01/2027`). Le script convertit ces dates en `YYYY-MM-DD` uniquement pour l'appel API Garmin.
- Extraction des fichiers `.FIT` contenus dans les archives ZIP Garmin.
- Décodage des messages FIT en JSON détaillé avec `fitdecode`.
- Création de `fit_activity_summary.json` avec les métriques de session disponibles (durée, distance, D+, fréquence cardiaque, puissance, vitesse, cadence, calories).
- Conservation des archives ZIP d'origine et des fichiers FIT bruts pour permettre une vérification ultérieure.
- Le manifeste distingue archives téléchargées, FIT extraits et FIT décodés.

## Installation / mise à jour

1. Décompresser l'archive v3.
2. Dans le dépôt GitHub privé, remplacer les fichiers `src/export_garmin.py`, `requirements.txt`, `.github/workflows/sync-garmin.yml`, `README.md` et `.gitignore` par ceux de cette version. Le chemin `.github/workflows/` doit être conservé exactement.
3. Vérifier que le secret `GARMIN_PERSONAL_API_KEY` existe toujours dans `Settings` → `Secrets and variables` → `Actions`. Ne jamais le copier dans le dépôt.
4. Aller dans `Actions` → `Synchronisation Garmin (manuelle)` → `Run workflow`.
5. Saisir les dates au format `JJ/MM/AAAA`, par exemple `20/12/2026` et `27/12/2026`.
6. Cocher le téléchargement des archives d'activités pour obtenir les FIT.
7. Lancer le workflow puis télécharger l'artefact `garmin-export-...`.

## Contenu de l'artefact

- `activities.json` : activités sous forme de liste plate.
- `activities_pages_raw.json` : réponses API brutes, page par page.
- `activity_details/` : détails Garmin JSON par activité.
- `fit_archives/` : ZIP originaux fournis par Garmin.
- `fit_files/` : fichiers `.fit` extraits des ZIP.
- `fit_decoded/` : messages FIT décodés en JSON, sans suppression des messages non reconnus par le résumé.
- `fit_activity_summary.json` : résumé des métriques disponibles dans les messages FIT.
- `manifest.json` : période, volumes exportés et éventuelles erreurs de décodage.

## À savoir

- Le décodeur utilisé est `fitdecode`, bibliothèque Python dédiée au décodage FIT. Le SDK FIT Python officiel Garmin existe également ; il pourra être évalué si une fonctionnalité du décodeur tiers manque.
- Les champs réellement présents dépendent de l'appareil, du sport et des capteurs utilisés. Une métrique absente d'un FIT reste vide : elle n'est pas estimée.
- La v3 ne récupère pas encore les données Wellness (sommeil, HRV, Body Battery, etc.). Ce sera une étape séparée après validation de la qualité des données FIT.
- Les artefacts GitHub sont temporaires (7 jours dans le workflow). Télécharger et archiver les exports utiles dans un espace privé.
- Les fichiers peuvent contenir des coordonnées GPS et des données personnelles. Garder le dépôt privé et ne jamais publier les artefacts.

## Sécurité

Ne jamais commiter clé API, token, export JSON, ZIP Garmin ou fichier FIT. En cas de fuite de clé, la révoquer et en générer une nouvelle.
