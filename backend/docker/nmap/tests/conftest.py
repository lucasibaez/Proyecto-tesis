import os
import sys

# Permite importar app.py (la API de Nmap) desde la carpeta superior.
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
