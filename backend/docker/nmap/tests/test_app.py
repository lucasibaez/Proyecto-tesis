"""Pruebas automatizadas de la API de Nmap (backend/docker/nmap/app.py).

No ejecutan Nmap ni generan tráfico de red: subprocess.run se reemplaza
por un doble de prueba que devuelve una salida XML fija.
"""
import subprocess

import pytest
from fastapi.testclient import TestClient

import app as nmap_api

client = TestClient(nmap_api.app)

XML_DOS_PUERTOS = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <address addr="192.168.1.1" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh"/>
      </port>
      <port protocol="udp" portid="53">
        <state state="open"/>
      </port>
    </ports>
  </host>
</nmaprun>"""

XML_SIN_PUERTOS = """<?xml version="1.0"?>
<nmaprun>
  <host><address addr="192.168.1.1" addrtype="ipv4"/></host>
</nmaprun>"""


class Resultado:
    def __init__(self, stdout="", returncode=0, stderr=""):
        self.stdout = stdout
        self.returncode = returncode
        self.stderr = stderr


@pytest.fixture
def nmap_falso(monkeypatch):
    """Reemplaza subprocess.run y guarda el comando que se habría ejecutado."""
    llamadas = []

    def run(cmd, **kwargs):
        llamadas.append(cmd)
        return Resultado(stdout=XML_DOS_PUERTOS)

    monkeypatch.setattr(nmap_api.subprocess, "run", run)
    return llamadas


# --- Estado del servicio -------------------------------------------------

def test_health():
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


# --- Validación del objetivo (una única dirección IPv4) -------------------

@pytest.mark.parametrize("target", [
    "127.0.0.1; ls",        # inyección de comandos
    "192.168.1.0/24",       # rango
    "192.168.1.1-20",       # rango con guion
    "scanme.nmap.org",      # nombre de host
    "999.1.1.1",            # octeto fuera de rango
    "::1",                  # IPv6
    "",                     # vacío
])
def test_objetivo_invalido_devuelve_422(target, nmap_falso):
    r = client.post("/scan", json={"target": target})
    assert r.status_code == 422
    assert nmap_falso == []  # Nmap no se llegó a ejecutar


def test_objetivo_con_espacios_se_normaliza(nmap_falso):
    r = client.post("/scan", json={"target": "  192.168.1.1  "})
    assert r.status_code == 200
    assert r.json()["objetivo"] == "192.168.1.1"


# --- Lista blanca de argumentos -------------------------------------------

@pytest.mark.parametrize("arguments, rechazado", [
    ("-sn", "-sn"),
    ("-T4 -sV -oN /tmp/x", "-oN /tmp/x"),
    ("--script vuln", "--script vuln"),
    ("-p- -T4", "-p-"),
    ("-T5", "-T5"),
])
def test_argumento_no_permitido_devuelve_422(arguments, rechazado, nmap_falso):
    r = client.post("/scan", json={"target": "192.168.1.1", "arguments": arguments})
    assert r.status_code == 422
    assert r.json()["detail"] == f"Argumentos no permitidos: {rechazado}"
    assert nmap_falso == []


def test_argumentos_por_defecto(nmap_falso):
    r = client.post("/scan", json={"target": "192.168.1.1"})
    assert r.status_code == 200
    assert nmap_falso == [["nmap", "-T4", "-sT", "-sV", "-oX", "-", "192.168.1.1"]]


def test_argumentos_permitidos_explicitos(nmap_falso):
    r = client.post("/scan", json={"target": "192.168.1.1", "arguments": "-T4 -sS -sV -Pn"})
    assert r.status_code == 200
    assert nmap_falso == [["nmap", "-T4", "-sS", "-sV", "-Pn", "-oX", "-", "192.168.1.1"]]


# --- Errores de ejecución de Nmap ------------------------------------------

def test_tiempo_agotado_devuelve_504(monkeypatch):
    def run(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd, 600)

    monkeypatch.setattr(nmap_api.subprocess, "run", run)
    r = client.post("/scan", json={"target": "192.168.1.1"})
    assert r.status_code == 504


def test_error_de_nmap_devuelve_500(monkeypatch):
    monkeypatch.setattr(nmap_api.subprocess, "run",
                        lambda cmd, **kw: Resultado(returncode=1, stderr="fallo"))
    r = client.post("/scan", json={"target": "192.168.1.1"})
    assert r.status_code == 500
    assert r.json()["detail"] == "fallo"


# --- Lectura del XML (parse_nmap_xml) --------------------------------------

def test_parse_dos_puertos():
    res = nmap_api.parse_nmap_xml(XML_DOS_PUERTOS, "192.168.1.1")
    assert res == {
        "objetivo": "192.168.1.1",
        "puertos": [
            {"puerto": "22", "protocolo": "tcp", "estado": "open", "servicio": "ssh"},
            {"puerto": "53", "protocolo": "udp", "estado": "open", "servicio": None},
        ],
    }


def test_parse_host_sin_puertos():
    res = nmap_api.parse_nmap_xml(XML_SIN_PUERTOS, "192.168.1.1")
    assert res == {"objetivo": "192.168.1.1", "puertos": []}


def test_respuesta_completa_del_endpoint(nmap_falso):
    r = client.post("/scan", json={"target": "192.168.1.1"})
    assert r.status_code == 200
    assert [p["puerto"] for p in r.json()["puertos"]] == ["22", "53"]
