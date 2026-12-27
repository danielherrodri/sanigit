"""Compatibilidad de la salida pública de Sanigit, sin importar Lacre ni Vigía."""
import json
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
