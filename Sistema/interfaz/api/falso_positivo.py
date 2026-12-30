"""
Funcion serverless de Vercel: POST /api/falso_positivo  (solo administrador)
Marca una alerta como falso positivo (estado = "falso_positivo"); NO la borra.
Body: { "id": "<id de la alerta>" }
Autocontenida: repite la verificacion de token con libreria estandar.
"""
import os
import json
import hmac
import time
import base64
import hashlib
from http.server import BaseHTTPRequestHandler

from pymongo import MongoClient

_cliente = None


def _alertas():
    global _cliente
    if _cliente is None:
        _cliente = MongoClient(os.environ["MONGODB_URI"])
    return _cliente["threatlens"]["alertas"]


def es_admin(headers):
    autorizacion = headers.get("Authorization", "")
    token = autorizacion.replace("Bearer ", "", 1).strip()
    try:
        partes = token.split(".")
        if len(partes) != 2:
            return False
        cuerpo_b64 = partes[0]
        firma = partes[1]
        secreto = os.environ["AUTH_SECRET"].encode("utf-8")
        esperada = hmac.new(secreto, cuerpo_b64.encode("utf-8"), hashlib.sha256).digest()
        esperada_b64 = base64.urlsafe_b64encode(esperada).decode("utf-8").rstrip("=")
        if not hmac.compare_digest(firma, esperada_b64):
            return False
        relleno = "=" * (-len(cuerpo_b64) % 4)
        cuerpo = json.loads(base64.urlsafe_b64decode(cuerpo_b64 + relleno))
        if cuerpo.get("exp", 0) < int(time.time()):
            return False
        return cuerpo.get("rol") == "administrador"
    except Exception:
        return False


class handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if not es_admin(self.headers):
            return self._responder(401, {"error": "No autorizado."})
        try:
            largo = int(self.headers.get("Content-Length", 0))
            datos = json.loads(self.rfile.read(largo) or b"{}")
            id_alerta = (datos.get("id") or "").strip()
            if id_alerta == "":
                return self._responder(400, {"error": "Falta el id de la alerta."})
            resultado = _alertas().update_one(
                {"id": id_alerta},
                {"$set": {"estado": "falso_positivo"}},
            )
            if resultado.matched_count == 0:
                return self._responder(404, {"error": "Alerta no encontrada."})
            self._responder(200, {"ok": True})
        except Exception as e:
            self._responder(500, {"error": str(e)})

    def _responder(self, codigo, objeto):
        cuerpo = json.dumps(objeto).encode("utf-8")
        self.send_response(codigo)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(cuerpo)