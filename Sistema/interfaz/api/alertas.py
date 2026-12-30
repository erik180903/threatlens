"""
Funcion serverless de Vercel: GET /api/alertas

Vercel convierte cada .py de la carpeta api/ en una funcion y lo sirve en su
ruta: este archivo responde /api/alertas.

Es autocontenida a proposito: en Vercel la funcion solo empaqueta archivos
dentro de la raiz del proyecto (Sistema/interfaz), y repositorio.py vive
fuera. Asi que aqui se repite la unica consulta que necesita, equivalente a
Repositorio.obtener_alertas(): todas las alertas, mas recientes primero, sin
el _id interno de Mongo.
"""
import os
import json
import hmac
import time
import base64
import hashlib
from http.server import BaseHTTPRequestHandler

from pymongo import MongoClient, DESCENDING

# Un solo cliente por instancia de la funcion. Mientras siga "caliente",
# Vercel reutiliza el proceso y con el esta conexion, en vez de abrir una
# nueva en cada peticion.
_cliente = None


def _coleccion():
    global _cliente
    if _cliente is None:
        _cliente = MongoClient(os.environ["MONGODB_URI"])
    return _cliente["threatlens"]["alertas"]

def _equipos():
    global _cliente
    if _cliente is None:
        _cliente = MongoClient(os.environ["MONGODB_URI"])
    return _cliente["threatlens"]["equipos"]


def _usuarios():
    global _cliente
    if _cliente is None:
        _cliente = MongoClient(os.environ["MONGODB_URI"])
    return _cliente["threatlens"]["usuarios"]

def leer_alertas(valores=None, limite=500):
    # valores=None  ->   todas las alertas (lo usa el administrador).
    # valores=lista -> solo alertas cuyo campo "equipo" este en esa lista
    #                  (los equipos asignados al usuario + su correo).
    if valores is None:
        filtro = {}
    else:
        filtro = {"equipo": {"$in": valores}}
    # No se muestran las alertas marcadas como falso positivo.
    filtro["estado"] = {"$ne": "falso_positivo"}
    cursor = (
        _coleccion()
        .find(filtro, {"_id": 0})
        .sort("fecha", DESCENDING)
        .limit(limite)
    )
    return list(cursor)

def verificar_token(token):
    # Reconstruye la firma con AUTH_SECRET y la compara; revisa que no haya
    # expirado. Mismo esquema que crea /api/login.
    try:
        partes = token.split(".")
        if len(partes) != 2:
            return None
        cuerpo_b64 = partes[0]
        firma_recibida = partes[1]
        secreto = os.environ["AUTH_SECRET"].encode("utf-8")
        esperada = hmac.new(secreto, cuerpo_b64.encode("utf-8"), hashlib.sha256).digest()
        esperada_b64 = base64.urlsafe_b64encode(esperada).decode("utf-8").rstrip("=")
        if not hmac.compare_digest(firma_recibida, esperada_b64):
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
        try:
            autorizacion = self.headers.get("Authorization", "")
            token = autorizacion.replace("Bearer ", "", 1).strip()
            sesion = verificar_token(token)
            if sesion is None:
                no_auth = json.dumps({"error": "No autorizado."}).encode("utf-8")
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(no_auth)
                return
            # El administrador ve todas las alertas; un usuario personal solo
            # las de los equipos que tiene asignados y las de su propio correo.
            if sesion.get("rol") == "administrador":
                datos = leer_alertas()
            else:
                nombre_usuario = sesion.get("usuario", "")
                valores = []
                for eq in _equipos().find({"usuario": nombre_usuario}, {"_id": 0, "host": 1}):
                    host = eq.get("host")
                    if host:
                        valores.append(host)
                cuenta = _usuarios().find_one({"usuario": nombre_usuario}, {"_id": 0, "correo": 1})
                if cuenta is not None and cuenta.get("correo"):
                    valores.append(cuenta.get("correo"))
                datos = leer_alertas(valores)
            cuerpo = json.dumps(datos).encode("utf-8")            
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(cuerpo)
        except Exception as e:
            cuerpo = json.dumps({"error": str(e)}).encode("utf-8")
            self.send_response(500)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(cuerpo)