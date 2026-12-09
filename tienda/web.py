"""Tienda demo. VULNERABLE A PROPÓSITO: uso exclusivo en laboratorio, nunca desplegar."""
import re
import os
import sqlite3
import subprocess
import hmac
import os

from flask import Flask, jsonify, request
from werkzeug.security import generate_password_hash

app = Flask(__name__)

SECRET_KEY = os.environ.get("TIENDA_SECRET_KEY", "")
DB_PATH = "tienda.db"

def _autorizado():
    token = os.environ.get("TIENDA_API_TOKEN")
    if not token:
        return False
    enviado = request.headers.get("Authorization", "")
    return hmac.compare_digest(enviado, f"Bearer {token}")

def get_db():
    return sqlite3.connect(DB_PATH)


def init_db():
    db = get_db()
    db.execute("DROP TABLE IF EXISTS usuarios")
    db.execute(
        "CREATE TABLE usuarios (id INTEGER PRIMARY KEY, nombre TEXT, rol TEXT, password TEXT)"
    )
    usuarios = [
        ("ana", "admin", "admin123"),
        ("luis", "cliente", "luis123"),
        ("maria", "cliente", "maria123"),
    ]
    for nombre, rol, pwd in usuarios:
        db.execute(
            "INSERT INTO usuarios (nombre, rol, password) VALUES (?, ?, ?)",
            (nombre, rol, generate_password_hash(pwd)),
        )
    db.commit()
    db.close()


@app.route("/usuario")
def buscar_usuario():
    if not _autorizado():
        return jsonify({"error": "no autorizado"}), 401
    nombre = request.args.get("nombre", "")
    db = get_db()
    filas = db.execute(
        "SELECT id, nombre, rol FROM usuarios WHERE nombre = ?", (nombre,)
    ).fetchall()
    db.close()
    return jsonify(filas)


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    if not re.fullmatch(r"[A-Za-z0-9.-]+", host) or host.startswith("-"):
        return jsonify({"error": "host inválido"}), 400
    salida = subprocess.run(
        ["ping", "-c", "1", host], capture_output=True, text=True
    )
    return jsonify({"salida": salida.stdout})


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=False)