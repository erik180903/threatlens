# Consultas KQL de los vectores de amenaza de ThreatLens.
# Cada constante es la consulta que el conector del modulo de gestion de logs
# ejecuta periodicamente contra Advanced Hunting. No todas son del mismo tipo:
#   - ACCESO_REMOTO      : consolida las cuatro senales del vector con 'union'.
#   - ARCHIVOS_MALICIOSOS: calcula en AH el vector de 37 caracteristicas del modelo.
#   - PHISHING           : consulta de ALIMENTACION (no calcula caracteristicas;
#                          entrega campos crudos al extractor del backend).


# Consolida con 'union' las cuatro senales de accesos remotos: inicio remoto
# (RDP), conexion por puerto, uso de herramientas remotas y posible fuerza bruta.
ACCESO_REMOTO = r"""
let puertos_remotos = dynamic([22, 21, 23, 3389, 5900]);
let herramientas = dynamic(["mstsc.exe","ssh.exe","putty.exe","plink.exe",
                            "teamviewer.exe","anydesk.exe","psexec.exe",
                            "winrs.exe","vncviewer.exe","mobaxterm.exe"]);
union
(
    DeviceLogonEvents
    | where LogonType == "RemoteInteractive"
    | project Timestamp, DeviceName, AccountName, RemoteIP,
              Senal = "Inicio remoto (RDP)",
              Detalle = strcat(ActionType, " desde ", tostring(RemoteDeviceName))
),
(
    DeviceNetworkEvents
    | where RemotePort in (puertos_remotos) or LocalPort in (puertos_remotos)
    | project Timestamp, DeviceName,
              AccountName = InitiatingProcessAccountName, RemoteIP,
              Senal = "Conexion por puerto",
              Detalle = strcat(ActionType, " L:", tostring(LocalPort),
                               " R:", tostring(RemotePort), " via ", InitiatingProcessFileName)
),
(
    DeviceProcessEvents
    | where FileName in~ (herramientas)
    | project Timestamp, DeviceName, AccountName, RemoteIP = "",
              Senal = "Herramienta remota",
              Detalle = strcat(FileName, " (padre: ", InitiatingProcessFileName, ")")
),
(
    DeviceLogonEvents
    | where LogonType in ("RemoteInteractive", "Network")
    | summarize Intentos = count(), Fallos = countif(ActionType == "LogonFailed")
              by AccountName, DeviceName, RemoteIP, Ventana = bin(Timestamp, 5m)
    | where Fallos >= 5
    | project Timestamp = Ventana, DeviceName, AccountName, RemoteIP,
              Senal = "Posible fuerza bruta",
              Detalle = strcat(tostring(Intentos), " intentos, ", tostring(Fallos), " fallos en 5 min")
)
| order by Timestamp desc
"""

ACCESOS_FUERZA_BRUTA = r"""
DeviceLogonEvents
| where Timestamp > ago(1d)
| where ActionType == "LogonFailed"
| where LogonType in ("RemoteInteractive", "Network")
| summarize fallos = count(), cuentas_distintas = dcount(AccountName)
    by origen = RemoteIP, destino = DeviceName, ventana = bin(Timestamp, 5m)
| where fallos >= 2
| project fecha = ventana, origen, destino, fallos, cuentas_distintas
| order by fallos desc
"""

ACCESOS_HERRAMIENTAS = r"""
DeviceProcessEvents
| where Timestamp > ago(1d)
| where FileName in~ (
    "anydesk.exe","teamviewer.exe","tv_w32.exe","tv_x64.exe","mobaxterm.exe",
    "rustdesk.exe","vncviewer.exe","winvnc.exe","tightvnc.exe","ultravnc.exe",
    "radmin.exe","supremo.exe","ammyy.exe","logmein.exe","gotoassist.exe",
    "dwservice.exe","splashtop.exe","ngrok.exe","chrome-remote-desktop-host.exe",
    "mstsc.exe","psexec.exe","winrs.exe","putty.exe","ssh.exe")
| project fecha = Timestamp, destino = DeviceName, cuenta = AccountName,
    proceso = FolderPath
"""

ACCESOS_CONEXIONES = r"""
DeviceNetworkEvents
| where Timestamp > ago(1d)
| where RemotePort in (3389, 22, 23, 21, 5900, 5938, 7070)
     or LocalPort in (3389, 22, 23, 21, 5900)
| extend entrante = LocalPort in (3389, 22, 23, 21, 5900)
| extend puerto = iff(entrante, LocalPort, RemotePort)
| project fecha = Timestamp, destino = DeviceName, puerto,
    ip_remota = RemoteIP, entrante
"""



# Consulta de ALIMENTACION, no de calculo. Une EmailEvents + EmailUrlInfo +
# EmailAttachmentInfo por NetworkMessageId y entrega los campos crudos
# (remitente, asunto, urls, adjuntos, auth) que features_email.py consume
# en el backend. La paridad de las 37 caracteristicas es por construccion:
# es la misma libreria del entrenamiento. Dos caracteristicas de remitente
# (rem_distancia_marca, rem_es_lookalike) usan distancia de edicion, que
# Advanced Hunting no soporta; por eso su calculo vive en el backend.
PHISHING = r"""
let VENTANA = 1d;
let base =
    EmailEvents
    | where Timestamp > ago(VENTANA)
    | where EmailDirection == "Inbound"
    | extend _auth = parse_json(AuthenticationDetails)
    | project
        NetworkMessageId, Timestamp,
        remitente_correo  = SenderFromAddress,
        remitente_display = SenderDisplayName,
        asunto            = Subject,
        destinatario     = RecipientEmailAddress,
        auth_spf          = tostring(_auth.SPF),
        auth_dkim         = tostring(_auth.DKIM),
        auth_dmarc        = tostring(_auth.DMARC);
let urls =
    EmailUrlInfo
    | where Timestamp > ago(VENTANA)
    | summarize urls = make_list(Url) by NetworkMessageId;
let adjuntos =
    EmailAttachmentInfo
    | where Timestamp > ago(VENTANA)
    | summarize adjuntos = make_list(FileName) by NetworkMessageId;
base
| join kind=leftouter (urls)     on NetworkMessageId
| join kind=leftouter (adjuntos) on NetworkMessageId
| project
    NetworkMessageId, Timestamp,
    remitente_correo, remitente_display, asunto, destinatario,
    urls     = coalesce(urls, dynamic([])),
    adjuntos = coalesce(adjuntos, dynamic([])),
    auth_spf, auth_dkim, auth_dmarc
"""



# Consulta de ALIMENTACION para malware: entrega eventos de proceso
# CRUDOS (no caracteristicas) para que detectar_malware.py las calcule
# con features_proceso.py. ARCHIVOS_MALICIOSOS (caracteristicas en KQL)
# queda como referencia; el detector usa esta.
MALWARE_CRUDO = r"""
DeviceProcessEvents
| where Timestamp > ago(1d)
| project
    fecha        = format_datetime(ProcessCreationTime, 'yyyy-MM-dd HH:mm:ss'),
    equipo       = DeviceName,
    cuenta       = AccountName,
    pid          = ProcessId,
    ppid         = InitiatingProcessId,
    objeto_id    = strcat(DeviceName, "|", tostring(ProcessId), "|", tostring(ProcessCreationTime)),
    actor_id     = strcat(DeviceName, "|", tostring(InitiatingProcessId), "|", tostring(InitiatingProcessCreationTime)),
    imagen       = FileName,
    ruta         = FolderPath,
    comando      = ProcessCommandLine,
    imagen_padre = InitiatingProcessFileName,
    ruta_padre   = InitiatingProcessFolderPath
| order by fecha asc
"""