import os
import sys
import getpass
import hashlib
import secrets
from pathlib import Path
from dotenv import load_dotenv

AQUI = Path(__file__).resolve().parent
load_dotenv(AQUI / ".env")            # MONGODB_URI

from pymongo import MongoClient

ITERACIONES = 200_000

def hashear(clave):
    sal = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", clave.encode("utf-8"), sal, ITERACIONES)
    return f"pbkdf2${ITERACIONES}${sal.hex()}${dk.hex()}"

def main():
    cliente = MongoClient(os.environ["MONGODB_URI"])
    usuarios = cliente["threatlens"]["usuarios"]
    usuarios.create_index("usuario", unique=True)

    usuario = input("Usuario: ").strip()
    rol = input("Rol (administrador/personal): ").strip() or "personal"
    clave = getpass.getpass("Contraseña: ")
    clave2 = getpass.getpass("Repite la contraseña: ")

    if not usuario or not clave:
        print("Usuario y contraseña son obligatorios."); sys.exit(1)
    if clave != clave2:
        print("Las contraseñas no coinciden."); sys.exit(1)

    doc = {"usuario": usuario, "rol": rol, "clave_hash": hashear(clave)}
    usuarios.replace_one({"usuario": usuario}, doc, upsert=True)
    print(f"Usuario '{usuario}' guardado con rol '{rol}'.")
    cliente.close()

if __name__ == "__main__":
    main()