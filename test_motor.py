"""Regresiones del motor estático compartido. Solo datos sintéticos y repositorios temporales."""
import base64
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
import zipfile

import sanigit as sg


REF = b"process.env." + b"REACT_APP_ADMIN_PIN"


def reglas(texto, ruta="client.js"):
    return {f["regla"]: f["gravedad"] for f in sg.escanear_contenido(texto, ruta)}


class Contexto(unittest.TestCase):
    def test_variables(self):
        for prefijo in (b"VITE", b"NEXT_PUBLIC", b"REACT_APP", b"PUBLIC"):
            self.assertEqual(reglas(prefijo + b"_SECRET=literal-inerte")["frontend-bundle-secret"], "critical")
            self.assertFalse(reglas(prefijo + b"_SUPABASE_ANON_KEY=literal-inerte"))

    def test_navegador(self):
        self.assertIn("browser-admin-ref", reglas(REF))
        self.assertFalse(reglas(REF, "api/main.js"))
        self.assertFalse(reglas(REF + b" // sanigit:ignore"))
        self.assertIn("browser-ai", reglas(b"dangerouslyAllow" + b"Browser: true"))
        self.assertIn("browser-baas", reglas(b"serviceRole" + b"Key:'literal-inerte'"))
        self.assertIn("browser-baas", reglas(b'database_url: "host=prod.db password=secreto-real"', "Panel.vue"))
        self.assertFalse(
            reglas(
                b"const labels = { private_key: 'Llave privada', supabase_service_role: 'Llave service_role de Supabase' }",
                "Panel.vue",
            )
        )

    def test_ia_en_navegador(self):
        datos = b"openai " + b"sk-" + b"z" * 22
        self.assertIn("browser-ai-literal", reglas(datos))
        self.assertFalse(reglas(datos, "backend/worker.js"))
        self.assertFalse(reglas(b"authDomain gemini " + b"AIza" + b"w" * 35))

    def test_mercado_pago(self):
        sufijo = b"-12345678901-123456-" + b"ab12" * 8 + b"-9876543"
        self.assertEqual(reglas(b"APP_USR" + sufijo)["mercadopago-access-token"], "critical")
        self.assertEqual(reglas(b"TEST" + sufijo)["mercadopago-test-token"], "low")

    def test_supabase(self):
        for rol, regla, nivel in (("anon", "supabase-anon", "low"), ("service_role", "supabase-service", "critical")):
            cuerpo = base64.urlsafe_b64encode(json.dumps({"role": rol}).encode()).rstrip(b"=")
            jwt = b"eyJ" + b"a" * 12 + b"." + cuerpo + b".inertedata"
            self.assertEqual(reglas(jwt)[regla], nivel)

    def test_rls(self):
        sql = b"CREATE POLICY p ON public.payments\nFOR SELECT TO anon USING (true);"
        self.assertEqual(reglas(sql, "db.sql"), {"rls-public-read": "critical"})
        self.assertFalse(reglas(sql.replace(b"anon", b"service_role"), "db.sql"))
        self.assertFalse(reglas(b"/*" + sql + b"*/", "db.sql"))
        self.assertIn("rls-public-write", reglas(sql.replace(b"SELECT", b"UPDATE"), "db.sql"))

    def test_mcp(self):
        for value in ("$" + "{MY_KEY}", "env:MY_KEY", "{env:MY_KEY}", "file:auth", "$MY_KEY"):
            self.assertFalse(reglas(json.dumps({"apiKey": value}).encode(), ".mcp.json"))
        self.assertIn("agent-literal", reglas(json.dumps({"apiKey": "literal-inerte"}).encode(), ".mcp.json"))

    def test_webhook_de_lacre(self):
        ejemplo = b"whsec_" + b"synthetic_test_only_0000"
        self.assertFalse(reglas(ejemplo))
        self.assertIn("stripe-webhook", reglas(ejemplo + b"1"))

    def test_valores_publicos_ejemplos_y_api_evaluar_archivo(self):
        g_key = b"AIzaSy" + b"FAKEsanigitMotorPublic00" + b"0" * 12
        self.assertEqual(
            reglas(b'const fb = { apiKey: "' + g_key + b'", authDomain: "demo.firebaseapp.com" };\n'),
            {"firebase-web-api-key": "low"},
        )
        self.assertEqual(
            reglas(b'const m = useJsApiLoader({ googleMapsApiKey: "' + g_key + b'" });\n'),
            {"google-maps-api-key": "medium"},
        )
        self.assertFalse(reglas(b"DATABASE_URL=postgresql://user:password@db.example.com:5432/app\n", "README.md"))
        self.assertFalse(reglas(b'DOC="-----BEGIN ' + b'PRIVATE KEY-----\\n..."\n', "README.md"))
        self.assertEqual(reglas(b"SQLite format 3\0" + b"\0" * 32, "cache.bin"), {"database-header": "high"})
        self.assertTrue(any(r["regla"] == "browser-store-scoped" for r in sg.clasificar_ruta("perfil/Cookies")))
        self.assertTrue(any(r["regla"] == "browser-default-dir" for r in sg.clasificar_ruta("navegador/Default/Preferences")))

        env_pub = sg.evaluar_archivo(b"VITE_SUPABASE_URL=https://demo.supabase.co\n", ".env")
        self.assertEqual([(f["regla"], f["gravedad"]) for f in env_pub["ruta"]], [("env-file", "medium")])
        mp_tok = b"APP_USR-12345678901-123456-" + b"ab12" * 8 + b"-9876543"
        capturas = {}
        env_crit = sg.evaluar_archivo(b"MP=" + mp_tok + b"\n", ".env", todos_valores=capturas)
        self.assertEqual([(f["regla"], f["gravedad"]) for f in env_crit["ruta"]], [("env-file", "critical")])
        self.assertIn((1, "mercadopago_access_token"), capturas)


class Archivos(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.repo = self.base / "con espacios"
        self.repo.mkdir()
        self.git("init", "-q")
        (self.repo / ".gitignore").write_bytes(b".env\n.next/\n.astro/\nbuild/\ndist/\nsrc-tauri/target/\n")
        self.commit()

    def git(self, *args, ok=True):
        cmd = ["git", "-C", str(self.repo), "-c", "user.name=Test", "-c", "user.email=a@example.invalid", *args]
        return subprocess.run(cmd, capture_output=True, check=ok)

    def commit(self):
        self.git("add", "-A")
        self.git("commit", "-qm", "prueba")

    def audit(self, **kwargs):
        return sg.auditar(str(self.repo), **kwargs)

    def test_ignorados(self):
        for ruta in ("dist", "build", ".next", ".astro", "src-tauri/target/release"):
            carpeta = self.repo / ruta
            carpeta.mkdir(parents=True)
            (carpeta / "app.js.map").write_bytes(b"{}")
            (carpeta / "app.js").write_bytes(REF)
        filas = self.audit().hallazgos
        for regla in ("public-sourcemap", "browser-admin-ref"):
            self.assertEqual(sum(h.regla == regla for h in filas), 5)

    def test_cobertura(self):
        (self.repo / ".mcp.json").write_bytes(b"{}")
        (self.repo / "package.json").write_bytes(b'{"dependencies":{"@supabase/supabase-js":"*"}}')
        self.commit()
        resultado = self.audit()
        self.assertIn("ai-mcp-file", {h.regla for h in resultado.hallazgos})
        for aviso in ("agentes IA", "RLS sin cobertura"):
            self.assertTrue(any(aviso in a for a in resultado.avisos))

    def test_migracion(self):
        (self.repo / "Cargo.toml").write_bytes(b"supabase = '1'\n")
        sql = self.repo / "create.sql"
        sql.write_bytes(b"-- ALTER TABLE orders ENABLE ROW LEVEL SECURITY;")
        self.assertTrue(any("RLS sin cobertura" in msg for msg in self.audit().avisos))
        sql.write_bytes(b"ALTER TABLE orders ENABLE ROW LEVEL SECURITY;")
        self.assertFalse(any("RLS sin cobertura" in msg for msg in self.audit().avisos))

    def test_zip_baseline(self):
        with zipfile.ZipFile(self.repo / "a.zip", "w", zipfile.ZIP_DEFLATED) as paquete:
            paquete.writestr(".env", b"")
            paquete.writestr("x.js", REF + b"\n" + REF + b" // sanigit:ignore")
        self.commit()
        sal = "a1" * 16
        informe = self.audit(sal=sal)
        self.assertFalse(informe._paquete_incompleto)
        self.assertIn("a.zip!/.env", {h.archivo for h in informe.hallazgos})
        self.assertIn("browser-admin-ref", {h.regla for h in informe.hallazgos})
        self.assertGreater(informe.suprimidos, 0)
        base = self.base / "registro.json"
        sg.escribir_baseline(informe, base, sal)
        _, ids = sg.cargar_baseline(base)
        self.assertFalse(self.audit(sal=sal, ids_baseline=ids).hallazgos)

    def test_tar_historial(self):
        ruta = self.repo / "a.tgz"
        with tarfile.open(ruta, "w:gz") as paquete:
            m = tarfile.TarInfo("src/ui.js")
            m.size = len(REF)
            paquete.addfile(m, io.BytesIO(REF))
        self.commit()
        sha = self.git("rev-parse", "HEAD").stdout.strip().decode()
        ruta.unlink()
        self.commit()
        filas = [h for h in self.audit().hallazgos if h.archivo == "a.tgz!/src/ui.js"]
        self.assertEqual(len(filas), 1)
        self.assertEqual((filas[0].lugar, filas[0].commit), ("historial", sha))

    def test_limites_y_enlaces(self):
        with zipfile.ZipFile(self.repo / "a.zip", "w", zipfile.ZIP_DEFLATED) as paquete:
            paquete.writestr("../fuera.js", REF)
            paquete.writestr("a.js", b"x" * 100000)
        with tarfile.open(self.repo / "b.tar", "w") as paquete:
            m = tarfile.TarInfo("enlace")
            m.type = tarfile.SYMTYPE
            m.linkname = "../fuera.js"
            paquete.addfile(m)
        resultado = self.audit(max_mb=0.02)
        self.assertEqual(sum("incompleta" in a for a in resultado.avisos), 2)
        self.assertFalse((self.base / "fuera.js").exists())
        self.assertFalse(any("!/" in h.archivo for h in resultado.hallazgos))

    def test_zip_danado(self):
        (self.repo / "a.zip").write_bytes(b"whsec_" + b"z" * 20)
        resultado = self.audit()
        self.assertTrue(resultado._paquete_incompleto)
        self.assertIn("stripe-webhook", {h.regla for h in resultado.hallazgos})

    def test_fixture(self):
        ruta = "tests/fixtures/saas_security_synthetic/app.js"
        ruta_zip = "tests/fixtures/security_synthetic/lote.zip"
        fixture = self.repo / ruta
        fixture_zip = self.repo / ruta_zip
        fixture.parent.mkdir(parents=True)
        fixture_zip.parent.mkdir(parents=True)
        fixture.write_bytes(REF)
        with zipfile.ZipFile(fixture_zip, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("interior.js", REF)
        manifest = self.base / "fixtures.json"
        digest = hashlib.sha256(REF).hexdigest()
        digest_zip = hashlib.sha256(fixture_zip.read_bytes()).hexdigest()
        manifest.write_text(json.dumps({ruta: digest, ruta_zip: digest_zip}))
        fixtures = sg._manifiesto_fixtures(manifest)
        auditado = self.audit(fixtures=fixtures)
        self.assertEqual((auditado.hallazgos, auditado.suprimidos, auditado.fixtures_verificados), ([], 2, 2))
        fixture.write_bytes(REF + b"\n")
        self.assertTrue(self.audit(fixtures=fixtures).hallazgos)
        manifest.write_text(json.dumps({"app.js": digest}))
        with self.assertRaises(ValueError):
            sg._manifiesto_fixtures(manifest)

    def test_respetar_hooks(self):
        ruta = self.repo / ".git/hooks/pre-push"
        ruta.write_bytes(b"propio")
        with self.assertRaises(FileExistsError):
            sg.instalar_hooks(self.repo, "ambos")
        self.assertEqual(ruta.read_bytes(), b"propio")
        self.assertFalse(ruta.with_name("pre-commit").exists())
        self.git("config", "core.hooksPath", ".otros")
        with self.assertRaises(ValueError):
            sg.instalar_hooks(self.repo, "pre-commit")

    def test_hooks_locales(self):
        remoto = str(self.base / "prueba.git")
        self.git("init", "--bare", remoto)
        sg.instalar_hooks(self.repo, "ambos")
        (self.repo / "app.js").write_bytes(b"// ok")
        self.commit()
        self.git("push", remoto, "HEAD:refs/heads/test")
        (self.repo / "app.js").write_bytes(REF)
        self.git("add", ".")
        self.assertNotEqual(self.git("commit", "-qm", "bloquear", ok=False).returncode, 0)
        self.git("commit", "--no-verify", "-qm", "prueba aislada de pre-push")
        self.assertNotEqual(self.git("push", remoto, "HEAD:refs/heads/test", ok=False).returncode, 0)
