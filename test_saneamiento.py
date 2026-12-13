"""Pruebas de la CLI con datos sintéticos y repositorios temporales."""
from __future__ import annotations

import io
import json
import os
import secrets
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from importlib.util import find_spec
from pathlib import Path
from unittest import mock

import sanigit
from test_sanigit import _crear_repo_bare, _crear_token_github, _ejecutar_git, _init_repo


class CasoLocal(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.repo = self.base / "proyecto con espacios"
        self.repo.mkdir()
        self.respaldo = self.base / "respaldo.sgit"
        self.valor = _crear_token_github().encode()
        self.frase = secrets.token_hex(24)
        entorno = mock.patch.dict(os.environ, SANIGIT_FRASE=self.frase)
        entorno.start()
        self.addCleanup(entorno.stop)

    def cli(self, *args, objetivo=None):
        salida = io.StringIO()
        with redirect_stdout(salida), redirect_stderr(salida):
            codigo = sanigit.main([str(objetivo or self.repo), *map(str, args)])
        self.assertNotIn(self.valor.decode(), salida.getvalue())
        self.assertNotIn(self.frase, salida.getvalue())
        self.salida = salida.getvalue()
        return codigo

    def fotos(self):
        return {p.relative_to(self.repo): (p.read_bytes(), stat.S_IMODE(p.stat().st_mode), p.stat().st_mtime_ns)
                for p in self.repo.rglob("*") if p.is_file()}


class TestPlan(CasoLocal):
    def test_previsualizar_no_escribe_ni_necesita_cifrado(self):
        _init_repo(self.repo)
        (self.repo / "a.py").write_bytes(b'TOKEN = "' + self.valor + b'"\n')
        (self.repo / ".env").write_bytes(self.valor)
        _ejecutar_git(self.repo, "add", "-f", ".")
        antes = self.fotos()
        with mock.patch.dict(sys.modules, {"cryptography.hazmat.primitives.ciphers.aead": None}):
            self.assertEqual(self.cli("--sanear", "--retirar", ".env"), 1)
            self.assertIn("2 cambio", self.salida)
            self.assertIn("Retirar", self.salida)
            self.assertEqual(self.cli("--sanear", "--retirar", ".env", "--aplicar", self.respaldo), 3)
            self.assertIn("saneamiento]", self.salida)
        self.assertEqual(self.fotos(), antes)
        self.assertFalse(self.respaldo.exists())

    def test_rechaza_modos_no_locales_ambiguos_y_retiro_sin_hallazgo(self):
        _init_repo(self.repo)
        (self.repo / "app.py").write_bytes(b'TOKEN = "' + self.valor + b'"\n')
        bare = _crear_repo_bare(self.repo, self.base / "bare.git")
        antes = self.fotos()
        for args in [("--aplicar", self.respaldo), ("--sanear", "--staged"),
                     ("--probar", "python"), ("--sanear", "--aplicar", self.respaldo, "--probar"),
                     ("--sanear", "--json", "-"), ("--sanear", "--max-mb", "nan"),
                     ("--sanear", "--retirar", "app.py"), ("--sanear", "--retirar", "../.env"),
                     ("--sanear", "--retirar", "*"), ("--sanear", "--apli", self.respaldo),
                     ("--sanear", "--deshacer", self.respaldo), ("--deshacer", self.respaldo, "--excluir", "*")]:
            with self.subTest(args=args):
                self.assertEqual(self.cli(*args), 2)
        for origen in (self.repo.as_uri(), bare, self.repo / ".git"):
            self.assertEqual(self.cli("--sanear", "--aplicar", self.respaldo, objetivo=origen), 2)
        self.assertFalse(self.respaldo.exists())
        self.assertEqual(self.fotos(), antes)

    def test_no_confunde_binarios_pem_referencias_o_sintaxis_invalida_con_literales(self):
        for ruta, datos in {
            "mod.py": b'print("' + self.valor + b'")',
            "mal.py": b'TOKEN = "' + self.valor + b'"\n(',
            "datos.json": b'{"' + self.valor + b'": "nombre"}',
            "incompleto.json": b'{"token":"' + self.valor + b'"',
            "ancho.txt": self.valor.decode().encode("utf-16"),
            "nulo.txt": self.valor + b"\0binario",
            "clave.txt": b"-----BEGIN " + b"PRIVATE KEY-----\n" + self.valor,
            "web.js": b"process.env." + b"VITE_API_KEY",
            "script.sh": b'echo "' + self.valor + b'"',
        }.items():
            (self.repo / ruta).write_bytes(datos)
        antes = self.fotos()
        self.assertEqual(self.cli("--sanear", "--aplicar", self.respaldo), 1)
        self.assertEqual(self.salida.count("Revisar ·"), len(antes))
        self.assertFalse(self.respaldo.exists())
        self.assertEqual(self.fotos(), antes)

    def test_limites_umbrales_y_exclusiones(self):
        (self.repo / "datos.txt").write_bytes(self.valor)
        (self.repo / "test.ini").write_bytes(b"PASSWORD=" + bytes(range(65, 83)) + bytes(range(48, 58)))
        self.assertEqual(self.cli("--sanear", "--max-mb", "0.000001"), 1)
        self.assertIn("supera --max-mb", self.salida)
        self.assertEqual(self.cli("--sanear", "--excluir", "datos.txt", "--umbral", "high"), 0)
        self.assertEqual(self.cli("--sanear", "--excluir", "datos.txt"), 1)
        self.assertIn("test.ini", self.salida)

    def test_ruta_grande_y_directorio_borrado_en_git(self):
        _init_repo(self.repo)
        sub = self.repo / "sub"
        sub.mkdir()
        (sub / "a.txt").write_bytes(self.valor)
        (self.repo / ".env").write_bytes(self.valor)
        _ejecutar_git(self.repo, "add", "-f", ".")
        sub.rename(self.base / "fuera")
        self.assertEqual(self.cli("--sanear", "--retirar", ".env", "--max-mb", "0.000001"), 1)
        self.assertIn("Ruta sensible", self.salida)
        self.assertIn("supera --max-mb", self.salida)
        self.assertNotIn("a.txt", self.salida)

    def test_no_rompe_toml_ni_deja_fragmentos_de_una_uri_ambigua(self):
        (self.repo / "app.toml").write_bytes(b"TOKEN = 0x" + b"1abc23456789def0")
        (self.repo / "app.ini").write_bytes(b"URI=postgres:" + b"//local:" + self.valor + b"@resto@localhost")
        antes = self.fotos()
        self.assertEqual(self.cli("--sanear", "--aplicar", self.respaldo), 1)
        self.assertEqual(self.salida.count("Revisar ·"), 2)
        self.assertEqual(self.fotos(), antes)
        self.assertFalse(self.respaldo.exists())

    def test_sin_sobrescribir_respaldo_ni_guardarlo_en_git(self):
        _init_repo(self.repo)
        (self.repo / "v.txt").write_bytes(self.valor)
        self.respaldo.write_bytes(b"intacto")
        externa = _init_repo(self.base / "otra")
        antes = self.fotos()
        for destino in (self.respaldo, self.repo / "x", self.repo / ".git" / "b", externa / "fuera"):
            self.assertEqual(self.cli("--sanear", "--aplicar", destino), 3)
        self.assertEqual(self.respaldo.read_bytes(), b"intacto")
        self.assertEqual(self.fotos(), antes)
        self.assertFalse((externa / "fuera").exists())

    def test_ignora_enlaces_duros_y_no_propaga_la_frase_a_git(self):
        self.assertNotIn("SANIGIT_FRASE", sanigit._entorno_git())
        externo = self.base / "externo"
        externo.write_bytes(self.valor)
        os.link(externo, self.repo / "a.txt")
        self.assertEqual(self.cli("--sanear", "--aplicar", self.respaldo), 1)
        self.assertIn("enlace", self.salida)
        self.assertEqual(externo.read_bytes(), self.valor)
        self.assertFalse(self.respaldo.exists())


@unittest.skipUnless(find_spec("cryptography"), "Requiere sanigit[saneamiento]")
class TestSaneamiento(CasoLocal):
    def aplicar(self, *args):
        return self.cli("--sanear", "--aplicar", self.respaldo, *args)

    def deshacer(self, **opciones):
        return self.cli("--deshacer", self.respaldo, **opciones)

    def test_pruebas_reales_fallan_despues_y_recuperan_el_lote_incluido_git(self):
        _init_repo(self.repo)
        (self.repo / "config.json").write_bytes(b'{"token":"' + self.valor + b'"}\n')
        (self.repo / ".env").write_bytes(b"TOKEN=" + self.valor)
        (self.repo / "nota.txt").write_bytes(self.valor)
        (self.repo / "test_app.py").write_text(
            "import json, unittest\nfrom pathlib import Path\n"
            "class Prueba(unittest.TestCase):\n"
            "    def test_longitud(self):\n"
            "        valor = json.loads(Path('config.json').read_bytes())['token']\n"
            "        print(valor)\n"
            "        self.assertEqual(len(valor), 40)\n", encoding="utf-8")
        _ejecutar_git(self.repo, "add", "-f", ".")
        _ejecutar_git(self.repo, "commit", "-m", "antes")
        antes = self.fotos()
        self.assertEqual(self.aplicar("--retirar", ".env", "--probar", sys.executable, "-B",
                                      "-m", "unittest", "test_app"), 3)
        self.assertIn("Fallaron las pruebas del proyecto", self.salida)
        self.assertIn("revirtieron", self.salida)
        self.assertNotIn("REDACTED", self.salida)
        self.assertTrue(self.respaldo.is_file())
        self.assertEqual(self.fotos(), antes)

    def test_pruebas_iniciales_en_rojo_no_escriben(self):
        (self.repo / "nota.txt").write_bytes(self.valor)
        antes = self.fotos()
        self.assertEqual(self.aplicar("--probar", sys.executable, "-c", "raise SystemExit(4)"), 3)
        self.assertIn("salida 4", self.salida)
        self.assertNotIn("revirtieron", self.salida)
        self.assertFalse(self.respaldo.exists())
        self.assertEqual(self.fotos(), antes)

    def test_subproceso_sin_frase_ni_salida_sensible_y_desarrollo_correcto(self):
        (self.repo / "a.txt").write_bytes(self.valor)
        antes = self.fotos()
        programa = ("import os, pathlib; assert 'SANIGIT_FRASE' not in os.environ; "
                    "print(pathlib.Path('a.txt').read_text())")
        self.assertEqual(self.aplicar("--probar", sys.executable, "-c", programa), 0, self.salida)
        self.assertIn("pasaron antes y después", self.salida)
        self.assertNotIn("REDACTED", self.salida)
        self.assertEqual((self.repo / "a.txt").read_bytes(), b"REDACTED")
        self.assertEqual(self.deshacer(), 0)
        self.assertEqual(self.fotos(), antes)

    def test_conflicto_durante_pruebas_conserva_la_edicion_y_avisa(self):
        for nombre in ("a.txt", "b.txt"):
            (self.repo / nombre).write_bytes(self.valor)
        programa = ("from pathlib import Path\np = Path('b.txt')\n"
                    "if p.read_bytes() == b'REDACTED':\n"
                    "    p.write_bytes(b'cambio externo')\n    raise SystemExit(1)\n")
        self.assertEqual(self.aplicar("--probar", sys.executable, "-c", programa), 3)
        self.assertIn("Reversión incompleta", self.salida)
        self.assertIn("b.txt", self.salida)
        self.assertEqual((self.repo / "a.txt").read_bytes(), self.valor)
        self.assertEqual((self.repo / "b.txt").read_bytes(), b"cambio externo")

    def test_ida_y_vuelta_con_git_cambios_locales_y_programa_ejecutable(self):
        _init_repo(self.repo)
        app = self.repo / "app.py"
        app.write_bytes(b'"""Demo"""\r\nfrom __future__ import annotations\r\nTOKEN = "' + self.valor + b'"\r\n')
        _ejecutar_git(self.repo, "add", "app.py")
        _ejecutar_git(self.repo, "commit", "-m", "prueba")
        app.write_bytes(app.read_bytes() + b"print(len(TOKEN))  # local\r\n")
        app.chmod(0o755)
        (self.repo / "doc.txt").write_bytes(self.valor + b" y " + self.valor)
        _ejecutar_git(self.repo, "add", "doc.txt")
        antes = self.fotos()
        with mock.patch.dict(os.environ, TOKEN=self.valor.decode()):
            self.assertEqual(self.aplicar(), 0)
        despues = self.fotos()
        self.assertEqual({p for p in antes if antes[p] != despues[p]}, {Path("app.py"), Path("doc.txt")})
        self.assertEqual(antes[Path("app.py")][1], despues[Path("app.py")][1])
        self.assertEqual((self.repo / "doc.txt").read_bytes(), b"REDACTED y REDACTED")
        self.assertNotIn(b"\n", app.read_bytes().replace(b"\r\n", b""))
        self.assertNotIn(self.valor, app.read_bytes())
        self.assertNotIn(self.valor, self.respaldo.read_bytes())
        self.assertNotIn(self.frase.encode(), self.respaldo.read_bytes())
        self.assertEqual(subprocess.check_output([sys.executable, "-B", str(app)],
                         env={**os.environ, "TOKEN": self.valor.decode()}).strip(), b"40")
        self.assertEqual(self.cli("--sanear"), 0)
        self.assertEqual(self.cli("--staged"), 1)
        self.assertEqual(self.cli("--solo-actual"), 1)
        self.assertEqual(self.deshacer(), 0)
        self.assertEqual(self.fotos(), antes)
        self.assertEqual(self.deshacer(), 0)
        self.assertIn("verificados: 0", self.salida)

    def test_configuracion_con_bom_json_y_uri_conserva_lo_demas(self):
        ruta = self.repo / "ejemplo.json"
        plantilla = b'\xef\xbb\xbf{ "token": "%s", "clave": "%s", "n": 2 }\r\n'
        ruta.write_bytes(plantilla % (self.valor, self.valor))
        yaml = self.repo / "app.yaml"
        uri = b'url: "postgresql:' + b'//local:%s@localhost/demo" # conservar\r\n'
        yaml.write_bytes(uri % self.valor)
        cuenta = self.repo / "app.json"
        cuenta.write_text(json.dumps({"private_key": "-----BEGIN " + "PRIVATE KEY-----\n" +
                                      bytes(range(65, 91)).decode() + "\n-----END PRIVATE KEY-----\n"}), encoding="utf8")
        antes = self.fotos()
        self.assertEqual(self.aplicar(), 0, self.salida)
        self.assertEqual(ruta.read_bytes(), plantilla % (b"REDACTED", b"REDACTED"))
        self.assertEqual(yaml.read_bytes(), uri % b"REDACTED")
        self.assertEqual(json.loads(cuenta.read_bytes()), {"private_key": "REDACTED"})
        self.assertEqual(self.deshacer(), 0)
        self.assertEqual(self.fotos(), antes)

    def test_retirar_requiere_ruta_explicita_y_no_pisa_archivo_recreado(self):
        env = self.repo / ".env"
        env.write_bytes(b"TOKEN=" + self.valor)
        (self.repo / "clave.pem").write_bytes(b"\0datos")
        antes = self.fotos()
        self.assertEqual(self.aplicar("--retirar", ".env"), 1)
        self.assertFalse(env.exists())
        self.assertTrue((self.repo / "clave.pem").exists())
        env.write_bytes(b"nuevo")
        self.assertEqual(self.deshacer(), 3)
        self.assertEqual(env.read_bytes(), b"nuevo")
        env.rename(self.base / "otro")
        self.assertEqual(self.deshacer(), 0)
        self.assertEqual(self.fotos(), antes)

    def test_no_introduce_dependencia_de_entorno_ausente(self):
        (self.repo / "api.py").write_bytes(b'MI_TOKEN = "' + self.valor + b'"\n')
        antes = self.fotos()
        with mock.patch.dict(os.environ, MI_TOKEN=""):
            self.assertEqual(self.cli("--sanear"), 1)
            self.assertIn("configura primero MI_TOKEN", self.salida)
            self.assertEqual(self.aplicar(), 1)
            self.assertIn("configura primero MI_TOKEN", self.salida)
        self.assertEqual(self.fotos(), antes)
        self.assertFalse(self.respaldo.exists())

    def test_interrupcion_justo_despues_de_escribir_tambien_revierte(self):
        (self.repo / "a.txt").write_bytes(self.valor)
        antes = self.fotos()
        real = os.replace

        def interrumpir(*args):
            real(*args)
            if (self.repo / "a.txt").read_bytes() == b"REDACTED":
                raise KeyboardInterrupt()

        with mock.patch.object(os, "replace", side_effect=interrumpir):
            self.assertEqual(self.aplicar(), 3)
        self.assertEqual(self.fotos(), antes)
        self.assertIn("revirtieron", self.salida)

    def test_fallo_al_deshacer_conserva_el_lote_y_permite_reintentar(self):
        for nombre in ("a.txt", "b.txt"):
            (self.repo / nombre).write_bytes(self.valor)
        antes = self.fotos()
        self.assertEqual(self.aplicar(), 0)
        saneados = self.fotos()
        real = os.replace

        def fallar(origen, destino):
            if Path(destino).name == "b.txt":
                raise OSError()
            real(origen, destino)

        with mock.patch.object(os, "replace", side_effect=fallar):
            self.assertEqual(self.deshacer(), 3)
        self.assertEqual(self.fotos(), saneados)
        self.assertEqual(self.deshacer(), 0)
        self.assertEqual(self.fotos(), antes)

    def test_respaldo_incompleto_impide_aplicar(self):
        (self.repo / "archivo.txt").write_bytes(self.valor)
        antes = self.fotos()
        with mock.patch.object(os, "fsync", side_effect=OSError()):
            self.assertEqual(self.aplicar(), 3)
        self.assertEqual(self.fotos(), antes)

    def test_conflicto_de_permisos_impide_deshacer(self):
        archivo = self.repo / "a.txt"
        archivo.write_bytes(self.valor)
        self.assertEqual(self.aplicar(), 0)
        modo = stat.S_IMODE(archivo.stat().st_mode)
        try:
            archivo.chmod(0o444)
            self.assertEqual(self.deshacer(), 3)
            self.assertEqual(archivo.read_bytes(), b"REDACTED")
        finally:
            archivo.chmod(modo)
        self.assertEqual(self.deshacer(), 0)
        self.assertEqual(archivo.read_bytes(), self.valor)

    def test_falla_cerrada_con_otra_frase_respaldo_danado_u_otra_carpeta(self):
        (self.repo / "a.txt").write_bytes(self.valor)
        with mock.patch.dict(os.environ, SANIGIT_FRASE="corta"):
            self.assertEqual(self.aplicar(), 3)
        self.assertFalse(self.respaldo.exists())
        self.assertEqual(self.aplicar(), 0)
        despues = self.fotos()
        with mock.patch.dict(os.environ, SANIGIT_FRASE=secrets.token_hex(24)):
            self.assertEqual(self.deshacer(), 3)
        otro = self.base / "otro"
        otro.mkdir()
        self.assertEqual(self.deshacer(objetivo=otro), 3)
        self.assertFalse(list(otro.iterdir()))
        contenido = self.respaldo.read_bytes()
        self.respaldo.write_bytes(contenido[:-1] + bytes([contenido[-1] ^ 1]))
        self.assertEqual(self.deshacer(), 3)
        self.assertEqual(self.fotos(), despues)

    def test_edicion_posterior_impide_restaurar_todo_el_lote(self):
        for nombre in ("a.txt", "b.txt"):
            (self.repo / nombre).write_bytes(self.valor)
        self.assertEqual(self.aplicar(), 0)
        (self.repo / "b.txt").write_bytes(b"trabajo nuevo")
        despues = self.fotos()
        self.assertEqual(self.deshacer(), 3)
        self.assertEqual(self.fotos(), despues)

    def test_fallo_a_mitad_revierte_incluso_retiros(self):
        for nombre in (".env", "a.txt", "b.txt"):
            (self.repo / nombre).write_bytes(self.valor)
        antes = self.fotos()
        real = os.replace

        def interrumpir(origen, destino):
            if Path(destino).name == "b.txt":
                raise PermissionError()
            real(origen, destino)

        with mock.patch.object(os, "replace", side_effect=interrumpir):
            self.assertEqual(self.aplicar("--retirar", ".env"), 3)
        self.assertIn("revirtieron", self.salida)
        self.assertEqual(self.fotos(), antes)
        self.assertEqual(self.deshacer(), 0)

    def test_una_edicion_entre_plan_y_escritura_no_se_pierde(self):
        a, b = self.repo / "a.txt", self.repo / "b.txt"
        a.write_bytes(self.valor)
        b.write_bytes(self.valor)
        real = os.replace

        def editar(origen, destino):
            real(origen, destino)
            if Path(destino) == a:
                b.write_bytes(b"cambio del editor")

        with mock.patch.object(os, "replace", side_effect=editar):
            self.assertEqual(self.aplicar(), 3)
        self.assertEqual(a.read_bytes(), self.valor)
        self.assertEqual(b.read_bytes(), b"cambio del editor")

    @unittest.skipIf(os.name == "nt", "Enlaces de directorio sin permisos elevados")
    def test_no_restaura_a_traves_de_directorio_redirigido(self):
        sub = self.repo / "sub"
        sub.mkdir()
        (sub / "a.txt").write_bytes(self.valor)
        self.assertEqual(self.aplicar(), 0)
        otra = self.base / "otra"
        sub.rename(otra)
        sub.symlink_to(otra, target_is_directory=True)
        self.assertEqual(self.deshacer(), 3)
        self.assertEqual((otra / "a.txt").read_bytes(), b"REDACTED")


if __name__ == "__main__":
    unittest.main()
