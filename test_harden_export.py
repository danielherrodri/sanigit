"""Compatibilidad de la salida pública de Sanigit, sin importar Lacre ni Vigía."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class HardenExport(unittest.TestCase):
    def test_json_stdout_y_hallazgo_de_ruta(self):
        script = Path(__file__).with_name("sanigit.py").resolve()
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / ".env").write_text("MUESTRA_INERTE=0\n", encoding="utf-8")
            proc = subprocess.run([sys.executable, str(script), str(root), "--json", "-", "--sin-huella"],
                                  capture_output=True, encoding="utf-8", check=False)
        self.assertEqual(proc.returncode, 1)
        data = json.loads(proc.stdout)
        self.assertTrue(data["herramienta"].startswith("sanigit "))
        self.assertEqual(len(data["hallazgos"]), sum(data["resumen"].values()))
        self.assertEqual((data["suprimidos"], data["ignorados_baseline"], data["omitidos_por_tamano"]), (0, 0, []))
        self.assertIsInstance(data["avisos"], list)
        row = next(item for item in data["hallazgos"] if item["regla"] == "env-file")
        self.assertEqual((row["lugar"], row["detector"], row["archivo"]), ("actual", "ruta", ".env"))
        self.assertIsNone(row["huella"])
        self.assertNotIn("MUESTRA_INERTE", proc.stdout)

    def test_json_y_csv_stdout_son_utf8_bajo_cp1252(self):
        script = Path(__file__).with_name("sanigit.py").resolve()
        env = {**os.environ, "PYTHONIOENCODING": "cp1252"}
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / ".env").write_text("MUESTRA_INERTE=0\n", encoding="utf-8")
            proc_json = subprocess.run([sys.executable, str(script), str(root), "--json", "-", "--sin-huella"],
                                       capture_output=True, encoding="utf-8", env=env, check=False)
            proc_csv = subprocess.run([sys.executable, str(script), str(root), "--csv", "-", "--sin-huella"],
                                      capture_output=True, encoding="utf-8", env=env, check=False)
            proc_humano = subprocess.run([sys.executable, str(script), str(root), "--sin-huella"],
                                         capture_output=True, encoding="cp1252", env=env, check=False)
        self.assertEqual(proc_json.returncode, 1)
        self.assertEqual(json.loads(proc_json.stdout)["hallazgos"][0]["regla"], "env-file")
        self.assertIn("auditoría", proc_json.stderr)
        self.assertEqual(proc_csv.returncode, 1)
        self.assertTrue(proc_csv.stdout.startswith("gravedad,"))
        self.assertEqual(proc_humano.returncode, 1)
        self.assertIn("CRÍTICA", proc_humano.stdout)
