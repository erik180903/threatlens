"""
Funcion serverless de Vercel: POST /api/login

Valida usuario y contrasena contra la coleccion 'usuarios' de MongoDB y, si
son correctos, devuelve un token firmado con el rol. Autocontenida: repite
aqui el hashing (igual que crear_usuarios.py) y la firma del token, todo con
la libreria estandar.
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

def _usuarios():
    global _cliente
    if _cliente is None:
        _cliente = MongoClient(os.environ["MONGODB_URI"])
    return _cliente["threatlens"]["usuarios"]


def verificar_clave(clave, almacenado):
    # almacenado: pbkdf2$<iteraciones>$<sal_hex>$<hash_hex>
    partes = almacenado.split("$")
    if len(partes) != 4 or partes[0] != "pbkdf2":
        return False
    iteraciones = int(partes[1])
    sal = bytes.fromhex(partes[2])
    esperado = partes[3]
    dk = hashlib.pbkdf2_hmac("sha256", clave.encode("utf-8"), sal, iteraciones)
    return hmac.compare_digest(dk.hex(), esperado)


def _b64(datos):
    return base64.urlsafe_b64encode(datos).decode("utf-8").rstrip("=")


def crear_token(usuario, rol, horas=8):
    secreto = os.environ["AUTH_SECRET"].encode("utf-8")
    cuerpo = {"usuario": usuario, "rol": rol, "exp": int(time.time()) + horas * 3600}
    cuerpo_b64 = _b64(json.dumps(cuerpo).encode("utf-8"))
    firma = hmac.new(secreto, cuerpo_b64.encode("utf-8"), hashlib.sha256).digest()
    return cuerpo_b64 + "." + _b64(firma)


class handler(BaseHTTPRequestHandler):
    def do_POST(self):
        try:
            largo = int(self.headers.get("Content-Length", 0))
            crudo = self.rfile.read(largo) if largo else b"{}"
            datos = json.loads(crudo or b"{}")
            usuario = (datos.get("usuario") or "").strip()
            clave = datos.get("clave") or ""

            doc = _usuarios().find_one({"usuario": usuario})
            if doc is None or not verificar_clave(clave, doc.get("clave_hash", "")):
                self._responder(401, {"error": "Usuario o contraseña incorrectos."})
                return

            rol = doc.get("rol", "personal")
            token = crear_token(usuario, rol)
            self._responder(200, {"token": token, "nombre": usuario, "rol": rol})
        except Exception as e:
            self._responder(500, {"error": str(e)})

    def _responder(self, codigo, objeto):
        cuerpo = json.dumps(objeto).encode("utf-8")
        self.send_response(codigo)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(cuerpo)