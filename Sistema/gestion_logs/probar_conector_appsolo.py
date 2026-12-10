import os, requests, msal
from dotenv import load_dotenv
load_dotenv()

TENANT = os.environ["TENANT_ID"]
CLIENT = os.environ["CLIENT_ID"]
SECRET = os.environ["CLIENT_SECRET"]

# Token APP-ONLY para Microsoft Graph (sin que inicie sesion un humano)
app = msal.ConfidentialClientApplication(
    CLIENT,
    authority="https://login.microsoftonline.com/" + TENANT,
    client_credential=SECRET,
)
res = app.acquire_token_for_client(scopes=["https://graph.microsoft.com/.default"])
if "access_token" not in res:
    print("ERROR token:", res.get("error"), "|", res.get("error_description"))
    raise SystemExit(1)
cab = {"Authorization": "Bearer " + res["access_token"], "Content-Type": "application/json"}

URL = "https://graph.microsoft.com/beta/security/runHuntingQuery"

# Una tabla Device (malware/accesos) y una Email (phishing)
for q in ["DeviceProcessEvents | take 1", "EmailEvents | take 1"]:
    r = requests.post(URL, headers=cab, json={"Query": q})
    print("\n--- Consulta:", q)
    print("HTTP:", r.status_code)
    if r.status_code == 200:
        print("Filas:", len(r.json().get("results", [])))
    else:
        print("Cuerpo:", r.text[:400])