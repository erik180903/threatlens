"""
Funcion serverless de Vercel: /api/config  (RF02)
  GET  -> {intervalo_min}  (cualquier usuario autenticado)
  POST -> actualiza {intervalo_min}  (solo administrador)
Guarda un unico documento en la coleccion "config".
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

# Valor por defecto si aun no se ha guardado ninguno.
INTERVALO_DEFECTO = 15


def _config():
    global _cliente
    if _cliente is None:
        _cliente = MongoClient(os.environ["MONGODB_URI"])
    return _cliente["threatlens"]["config"]


def sesion_valida(headers):
    autorizacion = headers.get("Authorization", "")
    token = autorizacion.replace("Bearer ", "", 1).strip()
    try:
        partes = token.split(".")
        if len(partes) != 2:
            return None
        cuerpo_b64 = partes[0]
        firma = partes[1]
        secreto = os.environ["AUTH_SECRET"].encode("utf-8")
        esperada = hmac.new(secreto, cuerpo_b64.encode("utf-8"), hashlib.sha256).digest()
        esperada_b64 = base64.urlsafe_b64encode(esperada).decode("utf-8").rstrip("=")
        if not hmac.compare_digest(firma, esperada_b64):
            return None
        relleno = "=" * (-len(cuerpo_b64) % 4)
        cuerpo = json.loads(base64.urlsafe_b64decode(cuerpo_b64 + relleno))
        if cuerpo.get("exp", 0) < int(time.time()):
            return None
        return cuerpo
    except Exception:
        return None


class handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if sesion_valida(self.headers) is None:
            return self._responder(401, {"error": "No autorizado."})
        doc = _config().find_one({"_id": "general"})
        intervalo = INTERVALO_DEFECTO
        if doc is not None and doc.get("intervalo_min"):
            intervalo = doc.get("intervalo_min")
        self._responder(200, {"intervalo_min": intervalo})

    def do_POST(self):
        sesion = sesion_valida(self.headers)
        if sesion is None or sesion.get("rol") != "administrador":
            return self._responder(401, {"error": "No autorizado."})
        try:
            largo = int(self.headers.get("Content-Length", 0))
            datos = json.loads(self.rfile.read(largo) or b"{}")
            intervalo = int(datos.get("intervalo_min", 0))
            if intervalo < 1 or intervalo > 1440:
                return self._responder(400, {"error": "Intervalo fuera de rango (1-1440 min)."})
            _config().update_one(
                {"_id": "general"},
                {"$set": {"intervalo_min": intervalo}},
                upsert=True,
            )
            self._responder(200, {"ok": True, "intervalo_min": intervalo})
        except Exception as e:
            self._responder(500, {"error": str(e)})

    def _responder(self, codigo, objeto):
        cuerpo = json.dumps(objeto).encode("utf-8")
        self.send_response(codigo)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(cuerpo)