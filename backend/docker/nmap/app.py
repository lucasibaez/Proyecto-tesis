import ipaddress
import subprocess
import xml.etree.ElementTree as ET
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(title="Nmap Scan API")

# SEGURIDAD: lista blanca de argumentos de Nmap. Cualquier otro se rechaza
# con 422. Los argumentos por defecto (-T4 -sS -sV) están incluidos, por lo
# que el sub-workflow de n8n, que solo envía el target, no se ve afectado.
ARGUMENTOS_PERMITIDOS = {"-T4", "-sS", "-sT", "-sV", "-Pn"}

class ScanRequest(BaseModel):
    target: str
    # CAMBIO: se agregó -sS (SYN scan) a los argumentos por defecto,
    # tal como se pidió (sudo nmap -sS -sV <ip>), manteniendo -T4
    arguments: str = "-T4 -sT -sV"  # -sT: el SYN no recibe respuestas de una VM en puente en el mismo equipo (WSL)

@app.get("/health")
def health():
    return {"status": "ok"}

@app.post("/scan")
def scan(req: ScanRequest):
    # SEGURIDAD: el objetivo debe ser una única dirección IPv4
    # (sin rangos, nombres de host ni caracteres adicionales).
    try:
        objetivo = str(ipaddress.IPv4Address(req.target.strip()))
    except ValueError:
        raise HTTPException(status_code=422, detail="target debe ser una única dirección IPv4")

    # SEGURIDAD: cada argumento debe estar en la lista blanca.
    args = req.arguments.split()
    no_permitidos = [a for a in args if a not in ARGUMENTOS_PERMITIDOS]
    if no_permitidos:
        raise HTTPException(status_code=422, detail=f"Argumentos no permitidos: {' '.join(no_permitidos)}")

    cmd = ["nmap"] + args + ["-oX", "-", objetivo]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    except subprocess.TimeoutExpired:
        raise HTTPException(status_code=504, detail="Scan timed out")
    if result.returncode != 0:
        raise HTTPException(status_code=500, detail=result.stderr)
    # CORRECCIÓN: se pasa el objetivo como parámetro explícito, ya que
    # "req" no existe dentro del scope de parse_nmap_xml (esa variable
    # solo vive dentro de scan()) — esto causaba un NameError
    return parse_nmap_xml(result.stdout, objetivo)

def parse_nmap_xml(xml_data: str, target: str):
    root = ET.fromstring(xml_data)

    # CAMBIO: en vez de devolver {"hosts": [...]} con "ports" anidados
    # por host (útil para escanear varias IPs a la vez), acá se aplana
    # todo a un único array "puertos" en español, porque el sub-workflow
    # de n8n escanea una sola IP por vez y espera justamente ese formato:
    # {"puertos": [{"puerto", "protocolo", "servicio", "estado"}, ...]}
    puertos = []
    for host in root.findall("host"):
        ports_el = host.find("ports")
        if ports_el is not None:
            for port in ports_el.findall("port"):
                state = port.find("state")
                service = port.find("service")
                puertos.append({
                    "puerto": port.get("portid"),
                    "protocolo": port.get("protocol"),
                    "estado": state.get("state") if state is not None else None,
                    "servicio": service.get("name") if service is not None else None,
                })

    return {"objetivo": target, "puertos": puertos}
