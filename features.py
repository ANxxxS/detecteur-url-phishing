# -*- coding: utf-8 -*-
"""
features.py — Extraction des caractéristiques d'une URL.

IMPORTANT (sécurité) : ce module n'ouvre JAMAIS l'URL et ne fait aucune
requête réseau. Il se contente d'analyser la chaîne de caractères.
"""

import math
import re
from urllib.parse import urlparse

# --- Listes de référence ---------------------------------------------------

# Mots souvent présents dans les URL de phishing (hameçonnage).
MOTS_SUSPECTS = [
    "login", "signin", "secure", "account", "update", "verify", "verification",
    "confirm", "webscr", "ebayisapi", "password", "credential", "billing",
    "invoice", "wallet", "recover", "unlock", "suspended", "limited",
    "bank", "paypal", "appleid", "microsoft", "office365", "amazon",
    "impots", "gouv", "ameli", "colis", "livraison", "remboursement",
    "cadeau", "gagnant", "bonus", "gratuit", "urgent", "alerte",
]

# Marques fréquemment usurpées (pour détecter le typosquatting / usurpation).
MARQUES = [
    "paypal", "apple", "microsoft", "google", "amazon", "netflix", "facebook",
    "instagram", "ameli", "impots", "laposte", "chronopost", "dhl", "ups",
    "orange", "sfr", "free", "bnp", "creditagricole", "societegenerale",
    "banquepostale", "caisseepargne", "lcl",
]

# Extensions de premier niveau (TLD) statistiquement à risque.
TLD_SUSPECTS = {
    "zip", "mov", "xyz", "top", "gq", "ml", "cf", "ga", "tk", "work",
    "click", "link", "country", "stream", "download", "review", "kim",
    "loan", "men", "date", "racing", "win", "bid", "party", "science",
}

# Services de raccourcissement d'URL (masquent la vraie destination).
RACCOURCISSEURS = {
    "bit.ly", "goo.gl", "tinyurl.com", "t.co", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rb.gy", "shorturl.at", "rebrand.ly", "bit.do", "soo.gd",
}

_IP_REGEX = re.compile(
    r"^(?:\d{1,3}\.){3}\d{1,3}$|^\[?[0-9a-fA-F:]+\]?$"  # IPv4 ou IPv6
)


def _entropie_shannon(texte: str) -> float:
    """Entropie de Shannon : mesure le caractère « aléatoire » d'une chaîne."""
    if not texte:
        return 0.0
    freq = {}
    for c in texte:
        freq[c] = freq.get(c, 0) + 1
    n = len(texte)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def normaliser_url(url: str) -> str:
    """Ajoute un schéma par défaut si l'utilisateur n'en a pas mis."""
    url = (url or "").strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://", url):
        url = "http://" + url
    return url


def extraire_caracteristiques(url: str) -> dict:
    """
    Retourne un dictionnaire de caractéristiques numériques et booléennes.
    N'effectue aucune connexion : analyse purement lexicale de l'URL.
    """
    brute = url or ""
    url = normaliser_url(url)
    p = urlparse(url)

    hostname = (p.hostname or "").lower()
    path = p.path or ""
    query = p.query or ""
    scheme = (p.scheme or "").lower()

    # Domaine enregistré (approximation : deux derniers labels).
    labels = hostname.split(".") if hostname else []
    tld = labels[-1] if len(labels) >= 2 else ""
    domaine_enregistre = ".".join(labels[-2:]) if len(labels) >= 2 else hostname
    # Nombre de sous-domaines (au-delà de domaine.tld).
    nb_sous_domaines = max(0, len(labels) - 2) if len(labels) >= 2 else 0
    if labels and labels[0] == "www":
        nb_sous_domaines = max(0, nb_sous_domaines - 1)

    est_ip = bool(hostname and _IP_REGEX.match(hostname))
    if est_ip:
        nb_sous_domaines = 0  # une IP n'a pas de sous-domaines

    url_min = brute.lower()
    mots_trouves = sorted({m for m in MOTS_SUSPECTS if m in url_min})

    # Usurpation de marque : une marque connue apparaît dans l'URL
    # mais PAS comme domaine enregistré réel.
    marques_trouvees = []
    for marque in MARQUES:
        if marque in url_min and marque not in domaine_enregistre:
            marques_trouvees.append(marque)
    marques_trouvees = sorted(set(marques_trouvees))

    nb_chiffres = sum(c.isdigit() for c in brute)
    nb_chiffres_domaine = sum(c.isdigit() for c in hostname)

    feats = {
        "longueur": len(brute),
        "longueur_hostname": len(hostname),
        "nb_points": brute.count("."),
        "nb_tirets": brute.count("-"),
        "nb_tirets_domaine": hostname.count("-"),
        "nb_chiffres": nb_chiffres,
        "nb_chiffres_domaine": nb_chiffres_domaine,
        "nb_sous_domaines": nb_sous_domaines,
        "nb_params": len([x for x in query.split("&") if x]) if query else 0,
        "profondeur_chemin": len([x for x in path.split("/") if x]),
        "https": scheme == "https",
        "a_arobase": "@" in brute,
        "est_ip": est_ip,
        "a_port": p.port is not None,
        "punycode": "xn--" in hostname,
        "raccourcisseur": domaine_enregistre in RACCOURCISSEURS,
        "tld": tld,
        "tld_suspect": tld in TLD_SUSPECTS,
        "entropie_domaine": round(_entropie_shannon(domaine_enregistre), 3),
        "mots_suspects": mots_trouves,
        "nb_mots_suspects": len(mots_trouves),
        "marques_usurpees": marques_trouvees,
        "domaine": domaine_enregistre,
        "hostname": hostname,
    }
    return feats
