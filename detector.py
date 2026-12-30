# -*- coding: utf-8 -*-
"""
detector.py — Classifieur d'URL (légitime / suspecte / phishing).

Version 1 : modèle de scoring pondéré, transparent et interprétable.
Chaque indice déclenché est pondéré puis transformé en probabilité (sigmoïde).
L'intérêt : le verdict est explicable (on peut lister les raisons).

Remplacement par un vrai modèle entraîné :
  Déposez un fichier `model.joblib` (pipeline scikit-learn) exposant
  predict_proba() dans ce dossier. S'il est présent et chargeable, il sera
  utilisé à la place du scoring. Voir charger_modele().

Rappel du cahier des charges : le verdict est une ESTIMATION, pas une garantie.
"""

import math
import os

from features import extraire_caracteristiques

# --- Seuils de décision ----------------------------------------------------
SEUIL_SUSPECTE = 0.35   # en dessous -> légitime
SEUIL_PHISHING = 0.70   # au-dessus  -> phishing

# --- Poids du scoring (biais + contributions) ------------------------------
# Calibrés à la main pour la v1 ; à ré-estimer sur données réelles (étape 4).
BIAIS = -2.4


def _regles(f: dict):
    """
    Retourne (contributions, raisons).
    contributions : liste de poids ajoutés au score logit.
    raisons       : liste de messages lisibles par un humain.
    """
    contribs = []
    raisons = []

    def ajoute(poids, message):
        contribs.append(poids)
        raisons.append(message)

    if f["est_ip"]:
        ajoute(3.0, "L'adresse utilise une IP au lieu d'un nom de domaine.")

    if f["a_arobase"]:
        ajoute(2.8, "Présence du symbole « @ » : le navigateur ignore ce qui le précède.")

    if f["marques_usurpees"]:
        noms = ", ".join(f["marques_usurpees"])
        ajoute(2.6, f"Nom de marque connu hors du domaine réel (usurpation possible : {noms}).")

    if f["punycode"]:
        ajoute(2.2, "Domaine encodé en punycode (xn--) : imitation visuelle possible.")

    if f["tld_suspect"]:
        ajoute(1.6, f"Extension de domaine à risque : « .{f['tld']} ».")

    if f["nb_sous_domaines"] >= 3:
        ajoute(1.6, f"Trop de sous-domaines ({f['nb_sous_domaines']}).")
    elif f["nb_sous_domaines"] == 2:
        ajoute(0.7, "Plusieurs sous-domaines.")

    if f["raccourcisseur"]:
        ajoute(1.3, "Lien raccourci : la vraie destination est masquée.")

    if f["nb_mots_suspects"] >= 3:
        ajoute(1.6, "Plusieurs mots sensibles : " + ", ".join(f["mots_suspects"]) + ".")
    elif f["nb_mots_suspects"] >= 1:
        ajoute(0.8, "Mots sensibles détectés : " + ", ".join(f["mots_suspects"]) + ".")

    if f["nb_tirets_domaine"] >= 3:
        ajoute(1.2, f"Beaucoup de tirets dans le domaine ({f['nb_tirets_domaine']}).")
    elif f["nb_tirets_domaine"] == 2:
        ajoute(0.6, "Plusieurs tirets dans le domaine.")

    if f["longueur"] >= 90:
        ajoute(1.1, f"URL très longue ({f['longueur']} caractères).")
    elif f["longueur"] >= 60:
        ajoute(0.5, f"URL assez longue ({f['longueur']} caractères).")

    if f["nb_chiffres_domaine"] >= 4:
        ajoute(1.0, f"Beaucoup de chiffres dans le domaine ({f['nb_chiffres_domaine']}).")

    if f["entropie_domaine"] >= 3.9:
        ajoute(1.0, f"Domaine à forte entropie ({f['entropie_domaine']}) : aspect aléatoire.")

    if not f["https"]:
        ajoute(0.6, "Connexion non chiffrée (http au lieu de https).")

    if f["a_port"]:
        ajoute(0.6, "Un port est précisé dans l'adresse (inhabituel pour un site public).")

    # Léger bonus de confiance si l'URL est courte, en https, sans aucun indice.
    if not contribs and f["https"] and f["longueur"] <= 40:
        ajoute(-0.6, "Adresse courte, chiffrée et sans indice suspect.")

    return contribs, raisons


def _sigmoide(x: float) -> float:
    try:
        return 1.0 / (1.0 + math.exp(-x))
    except OverflowError:
        return 0.0 if x < 0 else 1.0


def _verdict_depuis_proba(proba: float) -> str:
    if proba >= SEUIL_PHISHING:
        return "phishing"
    if proba >= SEUIL_SUSPECTE:
        return "suspecte"
    return "legitime"


# --- Chargement optionnel d'un vrai modèle entraîné ------------------------
_MODELE = None
_MODELE_CHARGE = False
_CHEMIN_MODELE = os.path.join(os.path.dirname(__file__), "model.joblib")


def charger_modele():
    """Charge model.joblib une seule fois s'il existe (sinon renvoie None)."""
    global _MODELE, _MODELE_CHARGE
    if _MODELE_CHARGE:
        return _MODELE
    _MODELE_CHARGE = True
    if os.path.exists(_CHEMIN_MODELE):
        try:
            import joblib
            _MODELE = joblib.load(_CHEMIN_MODELE)
        except Exception:
            _MODELE = None
    return _MODELE


def analyser(url: str) -> dict:
    """
    Analyse une URL et renvoie le verdict complet.

    Retour :
      {
        "url": <str>,
        "verdict": "legitime" | "suspecte" | "phishing",
        "score": <int 0..100>,         # probabilité de phishing en %
        "raisons": [<str>, ...],
        "modele": "scoring_v1" | "modele_entraine",
        "caracteristiques": {...}
      }
    """
    feats = extraire_caracteristiques(url)
    contribs, raisons = _regles(feats)

    modele = charger_modele()
    if modele is not None:
        try:
            proba = float(modele.predict_proba([feats])[0][1])
            source = "modele_entraine"
        except Exception:
            proba = _sigmoide(BIAIS + sum(contribs))
            source = "scoring_v1"
    else:
        proba = _sigmoide(BIAIS + sum(contribs))
        source = "scoring_v1"

    verdict = _verdict_depuis_proba(proba)
    if verdict == "legitime" and not raisons:
        raisons = ["Aucun indice de phishing détecté dans l'adresse."]

    return {
        "url": (url or "").strip(),
        "verdict": verdict,
        "score": round(proba * 100),
        "raisons": raisons,
        "modele": source,
        "caracteristiques": feats,
    }


if __name__ == "__main__":
    # Petit test manuel en ligne de commande.
    import sys
    cibles = sys.argv[1:] or [
        "https://www.service-public.fr/particuliers/vosdroits",
        "http://185.63.12.44/paypal/login",
        "https://impots.gouv.fr.verification-remboursement.xyz/login",
        "https://www.ma-banque.fr@collecte-infos.com/acces",
    ]
    for u in cibles:
        r = analyser(u)
        print(f"[{r['verdict'].upper():9}] {r['score']:3d}%  {u}")
        for raison in r["raisons"]:
            print("    -", raison)
