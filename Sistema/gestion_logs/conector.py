import sys
from pathlib import Path
import json

# Umbral de notificacion operativo para malware: fijado por encima de la
# distribucion de puntajes del software benigno del entorno (max ~0.68).
# Separa detecciones de alta confianza del ruido de FPs del lab. Ver reporte.
UMBRAL_NOTIFICACION_MALWARE = 0.72

AQUI = Path(__file__).resolve().parent          # Sistema/gestion_logs
from dotenv import load_dotenv
load_dotenv(AQUI / ".env")                          # TENANT/CLIENT/SECRET (Advanced Hunting)
load_dotenv(AQUI.parent / "repositorio" / ".env")   # MONGODB_URI + GEMINI_API_KEY
sys.path.insert(0, str(AQUI.parent.parent / "Entrenamiento_Malware"))
sys.path.insert(0, str(AQUI.parent / "respuesta"))
sys.path.insert(0, str(AQUI.parent / "repositorio"))
sys.path.insert(0, str(AQUI.parent.parent / "Entrenamiento_Phishing"))
sys.path.insert(0, str(AQUI.parent.parent / "Entrenamiento_AccesosRemotos"))

from cliente_advanced_hunting import ClienteAdvancedHunting
from detectar_malware import DetectorMalware
import lista_blanca
from procesar_alerta import procesar_alerta
from repositorio import Repositorio
from predict_phishing_email import DetectorPhishingCorreo
from consultas import (MALWARE_CRUDO, PHISHING,ACCESOS_FUERZA_BRUTA, ACCESOS_HERRAMIENTAS, ACCESOS_CONEXIONES)
from detectar_accesos import DetectorAccesosRemotos

def correr_malware(cliente, det, repo, cliente_gemini=None):
    # 1. Traer telemetria cruda del conector (Graph, app-only)
    filas = cliente.ejecutar_consulta(MALWARE_CRUDO)
    print(f"[malware] {len(filas)} procesos recibidos")
    # 2. El modelo ve TODO (necesita linaje y rafaga)
    todas = det.agrupar(det.detectar(filas, agrupar=False))
    # 3. Afinacion operativa: quitar lo conocido-bueno
    conservadas, suprimidas = lista_blanca.filtrar(todas, filas)
    # Umbral de notificacion operativo: solo las de alta confianza.
    notificables = [a for a in conservadas
                    if float(a.get("puntaje", 0)) >= UMBRAL_NOTIFICACION_MALWARE]
    print(f"[malware] {len(notificables)} sobre umbral "
          f"({len(conservadas)} detectadas, {len(suprimidas)} en lista blanca)")
    for interna in notificables:
        alerta = det.a_contrato(interna)
        procesar_alerta(alerta, repo=repo, cliente=cliente_gemini)
    return len(notificables)


def _lista(valor):
    # Graph devuelve urls/adjuntos como lista; si vinieran como texto JSON,
    # tambien lo soportamos.
    if isinstance(valor, list):
        return valor
    valor = (valor or "").strip()
    if not valor:
        return []
    try:
        return json.loads(valor)
    except Exception:
        return []


def correr_phishing(cliente, det, repo, cliente_gemini=None):
    filas = cliente.ejecutar_consulta(PHISHING)
    print(f"[phishing] {len(filas)} correos recibidos")
    n = 0
    for fila in filas:
        remitente = f"{fila.get('remitente_display','')} <{fila.get('remitente_correo','')}>"
        urls = _lista(fila.get("urls"))
        adjuntos = _lista(fila.get("adjuntos"))
        auth = {"spf": fila.get("auth_spf"), "dkim": fila.get("auth_dkim"),
                "dmarc": fila.get("auth_dmarc")}
        resultado = det.analizar(remitente, fila.get("asunto", ""), urls, adjuntos, auth)
        contexto = {
            "equipo": fila.get("destinatario", ""),
            "fecha": fila.get("Timestamp", ""),
            "remitente": remitente,
            "asunto": fila.get("asunto", ""),
            "destinatario": fila.get("destinatario", ""),
            "urls": urls,
            "adjuntos": adjuntos,
            "mensaje_id": fila.get("NetworkMessageId", ""),
        }
        alerta = det.a_contrato(resultado, contexto)
        if alerta is not None:            # None = correo limpio, no se guarda
            procesar_alerta(alerta, repo=repo, cliente=cliente_gemini)
            n += 1
    print(f"[phishing] {n} alertas procesadas y guardadas")
    return n

def correr_accesos(cliente, det, repo, cliente_gemini=None):
    total = 0

    # A1 - Fuerza bruta / spraying (DeviceLogonEvents)
    filas = cliente.ejecutar_consulta(ACCESOS_FUERZA_BRUTA)
    print(f"[accesos] fuerza bruta: {len(filas)} ventanas")
    for fila in filas:
        veredicto = det.evaluar(
            fallos=int(fila.get("fallos", 0) or 0),
            cuentas_distintas=int(fila.get("cuentas_distintas", 0) or 0),
            origen=fila.get("origen", ""),
            destino=fila.get("destino", ""))
        alerta = det.a_contrato(veredicto, dict(fila))
        if alerta is not None:
            procesar_alerta(alerta, repo=repo, cliente=cliente_gemini)
            total += 1

    # B - Herramientas de acceso remoto (DeviceProcessEvents)
    filas = cliente.ejecutar_consulta(ACCESOS_HERRAMIENTAS)
    print(f"[accesos] herramientas: {len(filas)} procesos")
    for fila in filas:
        proceso = fila.get("proceso", "")
        veredicto = det.evaluar(
            procesos=[proceso],
            destino=fila.get("destino", ""),
            cuenta=fila.get("cuenta", ""))
        contexto = dict(fila)
        contexto["procesos"] = [proceso]
        alerta = det.a_contrato(veredicto, contexto)
        if alerta is not None:
            procesar_alerta(alerta, repo=repo, cliente=cliente_gemini)
            total += 1

    # Conexiones de red (DeviceNetworkEvents)
    filas = cliente.ejecutar_consulta(ACCESOS_CONEXIONES)
    print(f"[accesos] conexiones: {len(filas)} conexiones")
    for fila in filas:
        entrante = str(fila.get("entrante")).strip().lower() in ("1", "true")
        veredicto = det.evaluar(
            puerto=fila.get("puerto"),
            ip_remota=fila.get("ip_remota", ""),
            entrante=entrante,
            destino=fila.get("destino", ""))
        contexto = dict(fila)
        contexto["entrante"] = entrante
        alerta = det.a_contrato(veredicto, contexto)
        if alerta is not None:
            procesar_alerta(alerta, repo=repo, cliente=cliente_gemini)
            total += 1

    print(f"[accesos] listo: {total} alertas procesadas y guardadas")
    return total


if __name__ == "__main__":
    cliente = ClienteAdvancedHunting()
    det = DetectorMalware.desde_config()
    repo = Repositorio()
    n = correr_malware(cliente, det, repo)
    print(f"[malware] listo: {n} alertas procesadas y guardadas")
    det_phishing = DetectorPhishingCorreo(modelo="svm")
    correr_phishing(cliente, det_phishing, repo)
    det_accesos = DetectorAccesosRemotos.desde_config()
    correr_accesos(cliente, det_accesos, repo)
    repo.cerrar()