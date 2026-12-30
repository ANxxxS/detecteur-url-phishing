# Détecteur d'URL de phishing par Machine Learning

Application web qui analyse une URL (sans jamais l'ouvrir) et rend un **verdict**
— *légitime*, *suspecte* ou *phishing* — avec un **score** et les **raisons**.
Projet **défensif** conforme au cahier des charges.

## Démarrage rapide

```bash
pip install -r requirements.txt
python app.py
```

Puis ouvrez **http://127.0.0.1:5000**

## Architecture

```
Interface web  ->  API Flask  ->  extraction des caractéristiques
               ->  modèle      ->  verdict  ->  enregistré dans SQLite
```

| Fichier | Rôle |
|---|---|
| `features.py` | Extraction des caractéristiques d'une URL (analyse lexicale, aucune connexion réseau). |
| `detector.py` | Classifieur : score de probabilité + verdict + raisons lisibles. |
| `app.py` | API Flask, routes web, base SQLite, validation, limitation de débit. |
| `templates/index.html` | Interface web en français, responsive (mobile). |
| `phishing.db` | Base SQLite créée automatiquement (historique + signalements). |

## Caractéristiques extraites

Longueur, nombre de points / tirets / chiffres, HTTPS, adresse IP, symbole `@`,
nombre de sous-domaines, mots sensibles, entropie du domaine, extension (TLD) à
risque, punycode, lien raccourci, usurpation de marque.

## API REST

**`POST /predict`**

```bash
curl -X POST http://127.0.0.1:5000/predict \
  -H "Content-Type: application/json" \
  -d "{\"url\": \"http://185.63.12.44/paypal/login\"}"
```

Réponse :

```json
{
  "url": "http://185.63.12.44/paypal/login",
  "verdict": "phishing",
  "score": 100,
  "raisons": ["L'adresse utilise une IP au lieu d'un nom de domaine.", "..."],
  "modele": "scoring_v1",
  "caracteristiques": { "...": "..." }
}
```

Autres routes : `GET /historique` (20 dernières analyses),
`POST /signaler` (signaler une erreur de classement).

## Sécurité et confidentialité

- L'URL saisie n'est **jamais ouverte** : analyse purement textuelle.
- Les paramètres après `?` (query + fragment) sont **retirés avant enregistrement**.
- Validation des entrées (longueur max, format) et **limitation de débit** par IP.

## Modèle : v1 et évolution

La **version 1** utilise un **scoring pondéré transparent** : chaque indice a un
poids, la somme passe dans une sigmoïde, ce qui donne une probabilité et un
verdict **explicable**. Avantage : zéro dépendance lourde, résultat immédiat.

Pour passer à un **vrai modèle entraîné** (étape 4 du cahier des charges —
régression logistique / Random Forest / XGBoost) :

1. Entraînez un pipeline scikit-learn sur des données (PhishTank, OpenPhish,
   Tranco pour les légitimes), avec `predict_proba` et séparation par domaine.
2. Enregistrez-le dans **`model.joblib`** à la racine du projet.
3. `detector.py` le détecte et l'utilise automatiquement à la place du scoring.

Les caractéristiques de `features.py` servent aussi bien au scoring v1 qu'à
l'entraînement : réutilisez `extraire_caracteristiques()` pour construire le jeu
de données CSV.

## Important

> Le verdict est une **estimation**, pas une garantie. En cas de doute :
> ne cliquez pas et vérifiez par un canal officiel.

## Test rapide en ligne de commande

```bash
python detector.py "https://exemple-suspect.xyz/login"
```
