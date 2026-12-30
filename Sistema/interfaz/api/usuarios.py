"""
Funcion serverless de Vercel: /api/usuarios  (solo administradores)
  GET    -> lista de usuarios (sin la contrasena)
  POST   -> crea/actualiza {usuario, nombre, correo, rol, contrasena}
  DELETE -> elimina un usuario (?usuario=...)
Autocontenida: repite hashing y verificacion de token con libreria estandar.
"""
import os
import json
import hmac
import time
import base64
import hashlib
import secrets
from urllib.parse import urlparse, parse_qs
from http.server import BaseHTTPRequestHandler

from pymongo import MongoClient

_cliente = None

def _usuarios():
    global _cliente
    if _cliente is None:
        _cliente = MongoClient(os.environ["MONGODB_URI"])
    col = _cliente["threatlens"]["usuarios"]
    col.create_index("usuario", unique=True)
    return col

ITERACIONES = 200_000

def hashear(clave):
    sal = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", clave.encode("utf-8"), sal, ITERACIONES)
    return f"pbkdf2${ITERACIONES}${sal.hex()}${dk.hex()}"

def admin_valido(headers):
    # Verifica el token firmado y que el rol sea administrador.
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
        lista = list(_usuarios().find({}, {"_id": 0, "clave_hash": 0}))
        self._responder(200, lista)

    def do_POST(self):
        if not admin_valido(self.headers):
            return self._responder(401, {"error": "No autorizado."})
        try:
            largo = int(self.headers.get("Content-Length", 0))
            datos = json.loads(self.rfile.read(largo) or b"{}")
            usuario = (datos.get("usuario") or "").strip()
            contrasena = datos.get("contrasena") or ""
            if usuario == "" or contrasena == "":
                return self._responder(400, {"error": "Usuario y contraseña obligatorios."})
            doc = {
                "usuario": usuario,
                "nombre": (datos.get("nombre") or "").strip(),
                "correo": (datos.get("correo") or "").strip(),
                "rol": datos.get("rol") or "personal",
                "estado": "Activo",
                "clave_hash": hashear(contrasena),
            }
            _usuarios().replace_one({"usuario": usuario}, doc, upsert=True)
            self._responder(200, {"ok": True})
        except Exception as e:
            self._responder(500, {"error": str(e)})

    def do_PUT(self):
        if not admin_valido(self.headers):
            return self._responder(401, {"error": "No autorizado."})
        try:
            largo = int(self.headers.get("Content-Length", 0))
            datos = json.loads(self.rfile.read(largo) or b"{}")
            usuario = (datos.get("usuario") or "").strip()
            if usuario == "":
                return self._responder(400, {"error": "Falta el usuario."})
            # Solo se editan estos campos; la contrasena no se toca aqui.
            cambios = {
                "nombre": (datos.get("nombre") or "").strip(),
                "correo": (datos.get("correo") or "").strip(),
                "rol": datos.get("rol") or "personal",
            }
            resultado = _usuarios().update_one({"usuario": usuario}, {"$set": cambios})
            if resultado.matched_count == 0:
                return self._responder(404, {"error": "Usuario no encontrado."})
            self._responder(200, {"ok": True})
        except Exception as e:
            self._responder(500, {"error": str(e)})

    def do_DELETE(self):
        if not admin_valido(self.headers):
            return self._responder(401, {"error": "No autorizado."})
        consulta = parse_qs(urlparse(self.path).query)
        usuario = (consulta.get("usuario", [""])[0]).strip()
        if usuario == "":
            return self._responder(400, {"error": "Falta el usuario."})
        _usuarios().delete_one({"usuario": usuario})
        self._responder(200, {"ok": True})

    def _responder(self, codigo, objeto):
        cuerpo = json.dumps(objeto).encode("utf-8")
        self.send_response(codigo)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(cuerpo)