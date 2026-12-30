# -*- coding: utf-8 -*-
"""
app.py — API Flask + interface web du détecteur d'URL de phishing.

Architecture (cahier des charges) :
  Interface web -> API Flask -> extraction des caractéristiques
  -> modèle -> verdict -> enregistré dans SQLite.

Lancement :
  python app.py
  puis ouvrir http://127.0.0.1:5000

Sécurité / confidentialité :
  - L'URL saisie n'est JAMAIS ouverte (analyse lexicale uniquement).
  - Les paramètres de requête (après « ? ») sont retirés avant stockage.
  - Validation des entrées + limitation simple du débit par IP.
"""

import re
import sqlite3
import time
from collections import defaultdict
from urllib.parse import urlparse

from flask import Flask, g, jsonify, render_template, request

from detector import analyser

app = Flask(__name__)

BASE_DONNEES = "phishing.db"
LONGUEUR_MAX_URL = 2048

# Limitation de débit très simple : N requêtes / fenêtre / adresse IP.
LIMITE_REQUETES = 30
FENETRE_SECONDES = 60
_historique_debit = defaultdict(list)


# --- Base de données -------------------------------------------------------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(BASE_DONNEES)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = sqlite3.connect(BASE_DONNEES)
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS historique (
            id       INTEGER PRIMARY KEY AUTOINCREMENT,
            url      TEXT    NOT NULL,
            verdict  TEXT    NOT NULL,
            score    INTEGER NOT NULL,
            modele   TEXT,
            date     TEXT    DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS signalements (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            url             TEXT    NOT NULL,
            verdict_predit  TEXT,
            verdict_correct TEXT,
            date            TEXT    DEFAULT CURRENT_TIMESTAMP
        );
        """
    )
    db.commit()
    db.close()


# --- Utilitaires -----------------------------------------------------------
def anonymiser_url(url: str) -> str:
    """Retire les paramètres sensibles (query + fragment) avant stockage."""
    try:
        p = urlparse(url if "://" in url else "http://" + url)
        base = p._replace(query="", fragment="").geturl()
        return base if base else url
    except Exception:
        return url.split("?")[0]


def url_valide(url: str):
    """Valide l'entrée. Retourne (ok: bool, message: str)."""
    if not url or not url.strip():
        return False, "Veuillez saisir une URL."
    if len(url) > LONGUEUR_MAX_URL:
        return False, f"URL trop longue (maximum {LONGUEUR_MAX_URL} caractères)."
    if re.search(r"\s", url.strip()):
        return False, "Une URL ne doit pas contenir d'espace."
    # Doit contenir au moins un point (domaine) ou être une IP.
    hote = urlparse(url if "://" in url else "http://" + url).hostname or ""
    if "." not in hote:
        return False, "Adresse invalide : aucun domaine détecté."
    return True, ""


def debit_autorise(ip: str) -> bool:
    maintenant = time.time()
    recent = [t for t in _historique_debit[ip] if maintenant - t < FENETRE_SECONDES]
    _historique_debit[ip] = recent
    if len(recent) >= LIMITE_REQUETES:
        return False
    recent.append(maintenant)
    return True


# --- Routes ----------------------------------------------------------------
@app.route("/")
def index():
    return render_template("index.html")


@app.route("/predict", methods=["POST"])
def predict():
    """API REST : POST /predict  { "url": "..." }  ->  verdict JSON."""
    ip = request.remote_addr or "?"
    if not debit_autorise(ip):
        return jsonify({"erreur": "Trop de requêtes, réessayez dans un instant."}), 429

    data = request.get_json(silent=True) or request.form
    url = (data.get("url") or "").strip()

    ok, message = url_valide(url)
    if not ok:
        return jsonify({"erreur": message}), 400

    resultat = analyser(url)

    # Enregistrement (URL anonymisée).
    try:
        db = get_db()
        db.execute(
            "INSERT INTO historique (url, verdict, score, modele) VALUES (?, ?, ?, ?)",
            (anonymiser_url(url), resultat["verdict"], resultat["score"], resultat["modele"]),
        )
        db.commit()
    except Exception:
        pass  # l'échec d'enregistrement ne doit pas casser la réponse

    # On ne renvoie pas l'URL brute dans le journal, mais on la renvoie au client.
    return jsonify(resultat)


@app.route("/historique", methods=["GET"])
def historique():
    db = get_db()
    lignes = db.execute(
        "SELECT url, verdict, score, date FROM historique ORDER BY id DESC LIMIT 20"
    ).fetchall()
    return jsonify([dict(l) for l in lignes])


@app.route("/signaler", methods=["POST"])
def signaler():
    """Signaler une erreur de classement."""
    data = request.get_json(silent=True) or request.form
    url = (data.get("url") or "").strip()
    predit = (data.get("verdict_predit") or "").strip()
    correct = (data.get("verdict_correct") or "").strip()
    if not url:
        return jsonify({"erreur": "URL manquante."}), 400
    db = get_db()
    db.execute(
        "INSERT INTO signalements (url, verdict_predit, verdict_correct) VALUES (?, ?, ?)",
        (anonymiser_url(url), predit, correct),
    )
    db.commit()
    return jsonify({"message": "Merci, votre signalement a été enregistré."})


if __name__ == "__main__":
    init_db()
    print("Détecteur d'URL de phishing -> http://127.0.0.1:5000")
    app.run(debug=True, port=5000)
