"""
Funcion serverless de Vercel: /api/equipos  (solo administradores)
  GET    -> lista de equipos monitoreados
  POST   -> crea/actualiza {host, ip, sistema}
  DELETE -> elimina un equipo (?host=...)
Autocontenida: repite la verificacion de token con libreria estandar.
"""
import os
import json
import hmac
import time
import base64
import hashlib
from urllib.parse import urlparse, parse_qs
from http.server import BaseHTTPRequestHandler

from pymongo import MongoClient

_cliente = None

def _equipos():
    global _cliente
    if _cliente is None:
        _cliente = MongoClient(os.environ["MONGODB_URI"])
    col = _cliente["threatlens"]["equipos"]
    col.create_index("host", unique=True)
    return col

def admin_valido(headers):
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
    def do_GET(self):
        if not admin_valido(self.headers):
            return self._responder(401, {"error": "No autorizado."})
        lista = list(_equipos().find({}, {"_id": 0}))
        self._responder(200, lista)

    def do_POST(self):
        if not admin_valido(self.headers):
            return self._responder(401, {"error": "No autorizado."})
        try:
            largo = int(self.headers.get("Content-Length", 0))
            datos = json.loads(self.rfile.read(largo) or b"{}")
            host = (datos.get("host") or "").strip()
            ip = (datos.get("ip") or "").strip()
            if host == "" or ip == "":
                return self._responder(400, {"error": "Host e IP obligatorios."})
            doc = {
                "host": host,
                "ip": ip,
                "sistema": (datos.get("sistema") or "Por detectar").strip(),
                "estado": "Activo",
                "usuario": (datos.get("usuario") or "").strip(),
            }
            _equipos().replace_one({"host": host}, doc, upsert=True)
            self._responder(200, {"ok": True})
        except Exception as e:
            self._responder(500, {"error": str(e)})

    def do_DELETE(self):
        if not admin_valido(self.headers):
            return self._responder(401, {"error": "No autorizado."})
        consulta = parse_qs(urlparse(self.path).query)
        host = (consulta.get("host", [""])[0]).strip()
        if host == "":
            return self._responder(400, {"error": "Falta el host."})
        _equipos().delete_one({"host": host})
        self._responder(200, {"ok": True})

    def _responder(self, codigo, objeto):
        cuerpo = json.dumps(objeto).encode("utf-8")
        self.send_response(codigo)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(cuerpo)