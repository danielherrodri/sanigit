# Sanigit

**Auditoría de secretos y archivos sensibles en repositorios Git, 100 % offline, sin dependencias externas y con redacción criptográfica Zero-Leak.**

[![CI y Release](https://img.shields.io/github/actions/workflow/status/danielherrodri/sanigit/release.yml?branch=main&label=CI%20y%20Release)](https://github.com/danielherrodri/sanigit/actions/workflows/release.yml)
[![Python 3.8+](https://img.shields.io/badge/python-3.8%2B-3776AB?logo=python&logoColor=white)](https://github.com/danielherrodri/sanigit/blob/main/pyproject.toml)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20(stdlib%20only)-10B981)](https://github.com/danielherrodri/sanigit/blob/main/sanigit.py)
[![100% Offline](https://img.shields.io/badge/runtime-100%25%20offline-0EA5E9)](#por-qué-sanigit)
[![Version v1.1.1](https://img.shields.io/badge/release-v1.1.1-F59E0B)](https://github.com/danielherrodri/sanigit/releases/tag/v1.1.1)
[![License: MIT](https://img.shields.io/badge/license-MIT-6366F1)](https://github.com/danielherrodri/sanigit/blob/main/LICENSE)

---

## Novedades de la versión 1.1.1

La versión `1.1.1` corrige las 3 alertas de CodeQL (analizador lineal $O(n)$ sin backtracking en referencias y migración de huellas/baseline a `PBKDF2-HMAC-SHA256` con `100 000` iteraciones), alinea la documentación con el motor `1.1` y habilita la publicación automática en **PyPI**. El módulo sigue siendo un archivo MIT independiente compatible con Python 3.8+ y Git.

El análisis distingue referencias públicas del frontend, literales sensibles de administración, IA o BaaS, roles declarados en JWT de Supabase y políticas SQL permisivas. Las variables de Vite, Next, React, Expo, Nuxt y otros entornos públicos se revisan sin ejecutar la aplicación. El rol del JWT se lee sin validar su firma. Las políticas se evalúan como indicios estáticos. Un aviso de falta de cobertura requiere revisar las migraciones o el panel. También se reconocen credenciales de agentes y MCP, webhooks de Stripe y Mercado Pago de producción o prueba.

Se revisan mapas de fuentes y salidas locales aunque Git las ignore en `dist`, `build`, `out`, `.astro`, `.next`, `.output`, `public`, `www`, `wwwroot` y `src-tauri/target/release`. El modo `--staged` sigue limitado al índice. La revisión de las reglas de exclusión de agentes es orientativa.

La inspección en memoria de ZIP (sin compresión o DEFLATE) y TAR (simple, gzip, bzip2 o xz) registra los miembros como `archivo.zip!/ruta`. Límites por contenedor de 256 entradas y 20 MiB descomprimidos, además de `--max-mb` por archivo. No extrae a disco, sigue enlaces ni abre contenedores anidados. Si la inspección queda incompleta, añade un aviso y devuelve 1 aun con umbral alto. Los archivos 7z se indican solo por nombre.

Para los dos perfiles de Lacre, `--fixtures-verificados archivo.json` acepta un objeto con rutas exactas bajo `tests/fixtures/security_synthetic/` o `tests/fixtures/saas_security_synthetic/` y su SHA-256 hexadecimal. Usa un manifiesto de confianza fuera del objetivo. Una coincidencia omite únicamente el contenido y aumenta el contador de supresiones. Los nombres sensibles se siguen comunicando.

La auditoría sigue siendo de lectura. La instalación opcional se pide por separado, por ejemplo con `python sanigit.py /ruta/al/repo --instalar-hooks ambos`. También acepta `pre-commit` o `pre-push`. Usa rutas absolutas al intérprete y a este archivo, que deben permanecer disponibles. Conserva los hooks existentes y rechaza rutas personalizadas. El primer hook comprueba el índice, el segundo revisa disco, HEAD e historial y solo permite publicar la revisión HEAD o borrar referencias. Para desinstalar, retira únicamente los scripts instalados en `.git/hooks/` tras comprobar su contenido.

## Demo en 10 segundos

```console
$ sanigit . --umbral high

Sanigit · auditoría de .
Archivos actuales revisados: 3 · versiones antiguas revisadas: 1
Hallazgos: 2 CRÍTICA · 0 ALTA · 0 MEDIA · 0 BAJA

[CRÍTICA] Llave secreta de AWS · config.yaml:1 · en disco (sin commit) · huella f32dda1376ee
[CRÍTICA] Token de GitHub · src/client.py:1 · en historial (commit 0f3f30c40ff19ba97dea70f82d2885da1fa81500, dev, 2026-12-12) · huella f348f0c99d22

Un secreto confirmado en git (en HEAD o en el historial) sigue expuesto para quien clone el repo:
rótalo (cámbialo en el proveedor) aunque ya lo hayas quitado de tus archivos locales.
```

*(Código de salida: `1` — bloquea automáticamente un hook `pre-commit` o un pipeline de CI/CD).*

---

## ¿Por qué Sanigit?

- **Cero dependencias externas (`stdlib` + `git`):** escrito en un único módulo Python 3.8+ usando exclusivamente la librería estándar y el binario `git`. Desplegable sin PyPI en entornos *air-gapped*, runners efímeros, contenedores mínimos y servidores corporativos restringidos.
- **Escaneo en 3 capas + soporte Git SHA-1 / SHA-256:** inspecciona en una sola pasada:
  1. **Árbol de trabajo en disco** (incluyendo archivos sin seguimiento no ignorados por `.gitignore`).
  2. **`HEAD` confirmado** (distingue secretos sin commit de secretos ya confirmados en `HEAD`, incluso si fueron modificados o borrados localmente sin hacer commit).
  3. **Historial completo de Git** (`--all` en streaming vía `git rev-list` + `git cat-file --batch`), atribuyendo cada hallazgo al primer commit y ruta original donde apareció, tanto en repositorios SHA-1 como SHA-256.
- **Diseño *Zero-Leak* por defecto:** jamás almacena, imprime ni exporta el valor en claro de un secreto. Solo reporta ubicación (`archivo`, `linea`, `commit`, `autor`, `fecha`) y una `huella` de 12 caracteres hexadecimales (`PBKDF2-HMAC-SHA256`, `100 000` iteraciones con una sal aleatoria generada en cada ejecución) para correlacionar el mismo secreto repetido entre archivos o commits **dentro del mismo informe**. Como la sal cambia en cada corrida y nunca se guarda, la huella encarece ataques por diccionario e impide correlacionar informes de corridas distintas. Para máxima privacidad, usa `--sin-huella`. Redacta además credenciales embebidas en URLs (`https://***@host` y tokens en la query como `?token=` o `?access_token=`).
- **Subprocesos Git endurecidos y sin *deadlocks*:** desactiva hooks (`core.hooksPath`), `fsmonitor`, `sshCommand`, reemplazos de objetos (`--no-replace-objects`), prompts interactivos, `pager`/`gpg`/firma (`log.showSignature=false`), y red (`protocol.allow=never` en local; `protocol.ext.allow=never`, `timeout` de 180 s y `ssh -o BatchMode=yes` al clonar URLs). Sanea variables de entorno peligrosas (`GIT_DIR`, `GIT_SSH_COMMAND`, `GIT_EXTERNAL_DIFF`…) y fija `GIT_CONFIG_NOSYSTEM=1`. No fuerza `safe.directory=*`: un error de propiedad devuelve código `3`. Drena `stderr` en hilos dedicados para evitar bloqueos de tuberías en repositorios de gran volumen.
- **Piping limpio (`stdout`/`stderr`) y CSV seguro para Excel:** cuando exportas con `--json -` o `--csv -`, la carga estructurada va a `stdout` y el resumen humano pasa automáticamente a `stderr` para no romper tuberías (`| jq`). La exportación CSV neutraliza *CSV Formula Injection* anteponiendo `'` a celdas que comiencen con `=`, `+`, `-`, `@`, `\t` o `\r`.

---

## Sanigit vs. Gitleaks

![Gráfica comparativa: Sanigit vs. Gitleaks](docs/sanigit-vs-gitleaks.svg)

| Dimensión | Sanigit v1.1 | Gitleaks v8 |
| --- | --- | --- |
| **Exposición del secreto por defecto** | **Zero-Leak por defecto:** jamás muestra ni guarda el valor (`PBKDF2-HMAC-SHA256` efímero o `--sin-huella`). | Imprime y exporta el valor en claro salvo que indiques `--redact`. |
| **Alcance Git en una corrida** | Unifica **disco + `HEAD` + historial completo** y revisa salidas de build ignoradas (`dist/`, `.next/`, `.astro/`, `build/`, `src-tauri/target/release`). | Separa `gitleaks git` (parches `git log -p`) y `gitleaks dir`. |
| **Semántica de apps modernas** | Distingue rol de JWT de Supabase (`anon` vs `service_role`), contexto Firebase/Maps, variables públicas (`VITE_`, `NEXT_PUBLIC_`, etc.), políticas SQL **RLS**, configs de agentes IA/MCP y tokens de Mercado Pago. | Detección generalista basada principalmente en regex y entropía. |
| **Archivos sensibles y comprimidos** | 18 reglas de ruta (`.env`, `.sqlite`, perfiles de navegador, `.p12`, descarte de Keynote `.key`) + `public-sourcemap`; inspecciona **ZIP/TAR en memoria por defecto** y falla si un archivo supera `--max-mb`. | Enfocado en contenido; la inspección de comprimidos (`--max-archive-depth`) viene desactivada por defecto (`0`). |
| **Distribución y aislamiento** | 1 archivo Python 3.8+ (`stdlib` + `git`), sin dependencias en runtime ni compilación, postura *fail-closed*, API Python en proceso y subprocesos Git endurecidos. | Binario Go portátil (sin dependencias en runtime), con Docker, Homebrew y GitHub Action oficial. |
| **Catálogo, velocidad XL y formatos empresariales** | ~45 reglas focalizadas (base + contextuales), Python en un solo hilo y salida JSON / CSV / Harden v1. | **~160+ proveedores**, binario Go concurrente mucho más rápido en monorepos enormes, `.gitleaks.toml` declarativo, **SARIF** y JUnit. |

> **Cuándo elegir cada uno:** usa **Sanigit** si priorizas privacidad Zero-Leak por defecto, auditorías de apps SaaS/web/IA modernas (incluyendo RLS y builds compilados), cero dependencias y postura estricta *fail-closed*. Usa **Gitleaks** (o combínalos en CI) si necesitas el catálogo más amplio de proveedores, velocidad máxima en monorepos muy grandes, reglas `.toml` personalizadas o integración nativa SARIF.

---

## Instalación y ejecución rápida

Requisitos: **Python 3.8+** y **`git`** en el `PATH` (Linux, macOS o Windows).

### 1. Ejecución efímera sin instalar (`uvx`)

```bash
# Desde PyPI
uvx sanigit .

# Alternativa directa desde GitHub (fijada al tag)
uvx --from git+https://github.com/danielherrodri/sanigit@v1.1.1 sanigit .
```

### 2. Instalación aislada como CLI global (`pipx` / `pip`)

```bash
# Recomendado: entorno aislado con pipx desde PyPI
pipx install sanigit

# Alternativa con pip en un entorno virtual
python3 -m pip install sanigit

# Alternativa directa desde GitHub (fijada al tag)
pipx install git+https://github.com/danielherrodri/sanigit@v1.1.1

sanigit .
```

### 3. Archivo único (`sanigit.py`) con verificación SHA-256

**Linux / macOS:**

```bash
curl -fsSLO https://github.com/danielherrodri/sanigit/releases/download/v1.1.1/sanigit.py
curl -fsSLO https://github.com/danielherrodri/sanigit/releases/download/v1.1.1/SHA256SUMS.txt
grep "  sanigit.py$" SHA256SUMS.txt | sha256sum -c -
python3 sanigit.py .
```

**Windows (PowerShell):**

```powershell
$base = "https://github.com/danielherrodri/sanigit/releases/download/v1.1.1"
irm "$base/sanigit.py" -OutFile sanigit.py
irm "$base/SHA256SUMS.txt" -OutFile SHA256SUMS.txt

$esperado = (Select-String -Path SHA256SUMS.txt -Pattern "  sanigit\.py$").Line.Split(" ")[0]
$actual   = (Get-FileHash .\sanigit.py -Algorithm SHA256).Hash.ToLower()
if ($actual -ne $esperado) { throw "Checksum SHA-256 inválido para sanigit.py" }

python .\sanigit.py .
```

> **Nota (repositorios públicos vs privados):** los comandos anteriores consumen directamente los assets públicos del Release. Si alojas un mirror o fork privado, descarga y verifica los mismos artefactos autenticándote con GitHub CLI (`gh release download v1.1.1 -R org/sanigit -p "sanigit.py" -p "SHA256SUMS.txt"`) o enviando `Authorization: Bearer $GH_TOKEN`.

---

## Matriz real de detección

### A. Reglas de contenido (`detector: "contenido"`)

Las reglas marcadas con **Binario** también inspeccionan archivos binarios/compilados (como `.pyc` o artefactos empaquetados); las reglas con **Entropía** aplican validación de entropía de Shannon, estructura léxica y descarte de plantillas (`${VAR}`, `{{VAR}}`), marcadores (`EXAMPLE`, `changeme`) y sufijos no secretos (`_ERROR`, `_MSG`, `_URL`, `_MODEL`, `_TIMEOUT`, etc.).

| Gravedad | Regla (`id`) | Categoría | Qué detecta | Binario |
| :---: | --- | --- | --- | :---: |
| **CRÍTICA** | `private-key-header` | `private_key` | Cabeceras PEM/PGP `-----BEGIN ... PRIVATE KEY-----` | Sí |
| **CRÍTICA** | `service-account-key` | `service_account_key` | Campo `"private_key"` con entropía alta en JSON de Google Cloud | No |
| **CRÍTICA** | `aws-secret-access-key` | `aws_secret_key` | Asignaciones de `aws_secret_access_key` (40 caracteres Base64, entropía ≥ 3.5) | No |
| **CRÍTICA** | `github-token` | `github_token` | Tokens `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_` y `github_pat_` | Sí |
| **CRÍTICA** | `openai-key` | `openai_key` | Llaves `sk-`, `sk-proj-`, `sk-svcacct-` y `sk-admin-` | Sí |
| **CRÍTICA** | `anthropic-key` | `anthropic_key` | Llaves `sk-ant-api...`, `sk-ant-admin...` y `sk-ant-sid...` | Sí |
| **CRÍTICA** | `groq-key` | `groq_key` | Llaves de API de Groq (`gsk_...`) | Sí |
| **CRÍTICA** | `huggingface-token` | `huggingface_token` | Tokens de Hugging Face (`hf_...`) | Sí |
| **CRÍTICA** | `google-api-key` | `google_api_key` | Llaves de API de Google (`AIzaSy...`) | Sí |
| **CRÍTICA** | `google-oauth-secret` | `google_oauth_secret` | Secretos de cliente OAuth de Google (`GOCSPX-...`) | Sí |
| **CRÍTICA** | `stripe-secret-key` | `stripe_key` | Llaves productivas de Stripe (`sk_live_...`, `rk_live_...`) | Sí |
| **CRÍTICA** | `stripe-webhook` | `stripe_webhook` | Secretos de firma de webhook de Stripe (`whsec_...`) | Sí |
| **CRÍTICA** | `mercadopago-access-token` | `mercadopago_access_token` | Tokens productivos de Mercado Pago (`APP_USR-...`) | Sí |
| **CRÍTICA** | `supabase-secret`, `supabase-service` | `supabase_service_role` | Llaves secretas `sb_secret_...` y JWTs de Supabase con rol `service_role` | Sí |
| **CRÍTICA** | `supabase-access-token` | `supabase_key` | Tokens de acceso de Supabase (`sbp_...`) | Sí |
| **CRÍTICA** | `polar-token` | `polar_token` | Tokens de Polar (`polar_oat_`, `polar_pat_`, `polar_sk_`) | Sí |
| **CRÍTICA** | `slack-token` | `slack_token` | Tokens de Slack (`xox[abeoprs]-...`) | Sí |
| **CRÍTICA** | `telegram-bot-token` | `telegram_token` | Tokens de Bot API de Telegram (`<id>:AA...`) | Sí |
| **CRÍTICA** | `sendgrid-key` | `sendgrid_key` | Llaves de API de SendGrid (`SG.<id>.<secret>`) | Sí |
| **CRÍTICA** | `npm-token` | `npm_token` | Tokens de publicación/acceso de npm (`npm_...`) | Sí |
| **CRÍTICA** | `pypi-token` | `pypi_token` | Macaroons de API de PyPI (`pypi-AgEIcHlwaS5vcmc...`) | Sí |
| **CRÍTICA** | `jfrog-artifactory` | `jfrog_artifactory` | Llaves de JFrog Artifactory (`AKCp...`) | Sí |
| **CRÍTICA** | `gitlab-token` | `gitlab_token` | Tokens de acceso personal de GitLab (`glpat-` + 20 caracteres; entropía ≥ 3.0) | Sí |
| **CRÍTICA** | `digitalocean-token` | `digitalocean_token` | Tokens de DigitalOcean (`dop_v1_`, `doo_v1_`, `dor_v1_` + 64 hexadecimales; entropía ≥ 3.0) | Sí |
| **CRÍTICA** | `shopify-token` | `shopify_token` | Tokens de Shopify (`shpat_`, `shpca_`, `shppa_`, `shpss_` + 32 hexadecimales; entropía ≥ 3.0) | Sí |
| **CRÍTICA** | `azure-storage-key` | `azure_storage_key` | Llaves de cuenta de Azure Storage en `AccountKey=` o `SharedAccessKey=` (base64 de ~88 caracteres; entropía ≥ 3.5) | No |
| **CRÍTICA** | `connection-password` | `database_credential` | Contraseñas en URIs (`postgres`/`postgresql`, `mysql`, `mariadb`, `mssql`, `sqlserver`, `oracle`, `cockroachdb`, `clickhouse` + drivers `+asyncpg`/etc., `mongodb`/`+srv`, `redis`/`rediss`, `amqp`/`amqps`, Artifactory) | No |
| **CRÍTICA** | `frontend-bundle-secret` | `frontend_bundle_secret` | Asignación con valor literal secreto en variables públicas de frontend (`VITE_`, `NEXT_PUBLIC_`, `EXPO_PUBLIC_`, `NUXT_PUBLIC_`, `PUBLIC_`) | No |
| **CRÍTICA** | `browser-baas` | `baas_privileged` | Credenciales privilegiadas (`supabase_service_role`, `firebase_private_key`, `stripe_secret_key`, `database_url`, `private_key`) en código cliente | No |
| **CRÍTICA** | `browser-ai-literal` | `ai_key_browser` | Llaves literales de IA (`AIza...`, `sk-...`, `gsk_...`) en código web con contexto de IA | No |
| **CRÍTICA / ALTA / MEDIA** | `rls-service-policy-open`, `rls-public-read`, `rls-public-write` | `rls_service_policy_open`, `rls_public_read`, `rls_public_write` | Políticas SQL `CREATE POLICY` permisivas (`USING (true)` / `WITH CHECK (true)`) abiertas a `public`/`anon` o sin restricción de rol | No |
| **ALTA** | `aws-access-key-id` | `aws_access_key` | IDs de acceso AWS `AKIA...` / `ASIA...` (ignora llaves dummy `...EXAMPLE`) | Sí |
| **ALTA** | `frontend-bundle-secret-ref` | `frontend_bundle_secret` | Referencias `import.meta.env.*` / `process.env.*` a variables públicas con nombre de secreto | No |
| **ALTA** | `browser-admin-ref`, `browser-admin-literal` | `admin_password_browser` | Referencias públicas o literales de acceso administrativo en código de navegador | No |
| **ALTA** | `browser-ai` | `ai_key_browser` | Flag `dangerouslyAllowBrowser` o variables públicas de frontend con llaves de IA | No |
| **ALTA** | `agent-literal` | `agent_credential` | Credenciales literales en archivos de configuración de agentes IA o MCP | No |
| **ALTA** | `database-header` | `database` | Cabeceras binarias de bases de datos SQLite 3 y Microsoft Access (Jet/ACE) | Sí |
| **ALTA** | `slack-webhook` | `slack_token` | Webhooks entrantes `https://hooks.slack.com/services/...` | Sí |
| **ALTA** | `jwt` | `jwt` | Tokens JWT firmados de 3 segmentos (`eyJ...`) | Sí |
| **ALTA** | `twilio-api-key` | `twilio_key` | Llaves de API de Twilio (`SK` + 32 hexadecimales, con límites y entropía ≥ 3.0) | Sí |
| **ALTA** | `mailgun-api-key` | `mailgun_key` | Llaves de API de Mailgun (`key-` + 32 hexadecimales, con límites y entropía ≥ 3.0) | Sí |
| **MEDIA** | `google-maps-api-key` | `google_maps_api_key` | Llaves `AIzaSy...` reclasificadas en contexto de Google Maps para navegador | No |
| **MEDIA** | `assignment-env` / `assignment-config` / `assignment-quoted` | `generic_secret_assignment` | Asignaciones de `PASSWORD`, `PASSWD`, `SECRET`, `TOKEN`, `API_KEY`, `CRYPTO_KEY`, `PRIVATE_KEY`, `ACCESS_KEY` con alta entropía o passphrases (`len ≥ 24`, `entropía ≥ 3.8`) | No |
| **BAJA** | `mercadopago-test-token` | `mercadopago_access_token` | Tokens de prueba de Mercado Pago (`TEST-...`) | Sí |
| **BAJA** | `supabase-anon` | `supabase_anon_key` | JWTs de Supabase con rol público `anon` (requiere revisar políticas RLS) | Sí |
| **BAJA** | `firebase-web-api-key` | `firebase_web_api_key` | Llaves `AIzaSy...` reclasificadas en configuración pública de Firebase Web | No |

### B. Reglas de ruta y archivos sensibles (`detector: "ruta"`)

Se evalúan incluso cuando un archivo supera `--max-mb`, evitando que volcados o bases de datos pesadas pasen desapercibidos. Además, Sanigit audita `.gitignore` y emite un aviso si falta o no cubre `.env`.

| Gravedad | Reglas (`id`) | Categoría | Archivos y directorios detectados |
| :---: | --- | --- | --- |
| **CRÍTICA** | `env-file`, `env-variant` | `env_file` | `.env` y variantes `.env.*` (excluye `.example`, `.sample`, `.template`, `.tpl`, `.dist` y `.defaults`; se rebaja a `MEDIA` si el archivo no contiene secretos `ALTA` o `CRÍTICA`) |
| **CRÍTICA** | `key-suffix`, `ssh-identity` | `key_material` | `.key`, `.pem`, `.p12`, `.pfx`, `.jks`, `.keystore`, `id_rsa`, `id_ed25519`, `id_ecdsa`, `id_dsa` |
| **CRÍTICA** | `ai-scoped-mcp-or-auth` | `ai_agent_config` | `mcp.json`, `auth.json`, `.credentials.json` dentro de `.cursor/`, `.claude/`, `.opencode/`, `.hermes/`, `.codex/`, `.continue/` |
| **CRÍTICA** | `browser-store`, `browser-store-scoped` | `browser_profile` | `Login Data`, `Login Data For Account`; y `Cookies`, `Web Data`, `History`, `Local State` (+ `-wal`/`-journal`/`-shm`) dentro de directorios de navegador o automatización (`Chrome`, `Edge`, `Brave`, `Playwright`, `Puppeteer`, `Selenium`, `User Data`) |
| **ALTA** | `env-suffix` | `env_file` | Archivos con sufijo `*.env` |
| **ALTA** | `credential-name` | `credential_file` | Archivos de datos/configuración que contengan `vault`, `master.key`, `service-account`, `service_account` o `credentials` |
| **ALTA** | `ai-mcp-file`, `agent-local` | `ai_agent_config` | `.mcp.json`, `claude_desktop_config.json`, `.claude.json`, `settings.local.json`, `.aider.conf.yml`, `.aider.chat.history.md` |
| **ALTA** | `browser-profile-dir`, `browser-default-dir` | `browser_profile` | Directorios `chrome_debug_profile`, `chrome*profile*`, `User Data` y perfiles `Default` de navegador |
| **ALTA** | `database-file` | `database` | `.sqlite`, `.sqlite3`, `.db`, `.dump`, `.bak`, `.mdb`, `.accdb` |
| **MEDIA** | `public-sourcemap` | `public_sourcemap` | Mapas de fuentes `*.map` en directorios de salida web (`dist`, `build`, `out`, `.astro`, `.next`, `.output`, `public`, `www`, `wwwroot`) o `src-tauri/target/release/` |
| **MEDIA** | `extract-csv` | `database` | Archivos `.csv` ubicados en carpetas de respaldo/extracción (`backup`, `dumps`, `exports`, `extracciones`, `volcados`) |
| **MEDIA** | `archive` | `archive` | `.tar`, `.tar.gz`, `.tgz`, `.tar.bz2`, `.tbz2`, `.tar.xz`, `.txz`, `.zip`, `.7z` |
| **BAJA** | `python-cache-dir`, `python-bytecode` | `noise` | `__pycache__/` y `*.pyc` versionados o presentes en el árbol auditado |

---

## Comprobar una corrección sin alterar el código

Sanigit informa de los hallazgos. La corrección del código es manual. La herramienta no edita tus fuentes, no prepara cambios ni reescribe commits.

1. Ejecuta `sanigit . --sin-huella` para revisar el disco, `HEAD` y el historial. Para obtener JSON sin crear archivos, añade `--json -`.
2. Si identificas un secreto real, revócalo o rótalo en el proveedor. Corrige solo el código afectado y ejecuta las pruebas del proyecto.
3. Revisa los cambios con `git diff`. Una vez preparados, ejecuta `sanigit . --staged` para comprobar lo que entraría en el commit. Una corrección local puede dejar un hallazgo en `HEAD` o en el historial.

**Cambio de compatibilidad en las exportaciones.** Los informes (`--json`, `--csv`) y el baseline (`--escribir-baseline`) solo se crean en archivos nuevos y con rutas distintas entre sí. Si el destino ya existe, incluso si es un enlace, Sanigit termina con código `3` y conserva el original intacto. También rechaza destinos dentro de los metadatos de Git. Evita redirigir la salida con `>` a archivos que quieras conservar. El intérprete de comandos puede vaciarlos antes de iniciar Sanigit.

## Recetas listas para CI/CD y Git Hooks

### Hook local `.git/hooks/pre-commit`

El hook admite el índice normal de Git y los índices temporales de `git commit -a` y `git commit --only`. Si se indica un índice externo o personalizado que no puede validar, la auditoría se detiene con código `3`.

Guarda este script en `.git/hooks/pre-commit` y dale permisos de ejecución (`chmod +x .git/hooks/pre-commit`) para bloquear commits locales con hallazgos de gravedad `ALTA` o `CRÍTICA` en lo que estás por commitear (índice / staged). El modo `--staged` detecta un secreto que hayas agregado con `git add` aunque después lo hayas borrado o limpiado del disco:

```sh
#!/usr/bin/env sh
set -eu

if command -v sanigit >/dev/null 2>&1; then
  exec sanigit . --staged --umbral high
elif [ -f "./sanigit.py" ]; then
  exec python3 ./sanigit.py . --staged --umbral high
else
  echo "sanigit no está instalado. Instálalo con: pipx install git+https://github.com/danielherrodri/sanigit@v1.1.1" >&2
  exit 1
fi
```

### GitHub Actions (bloqueo de Pull Requests y ramas)

Copia este workflow en `.github/workflows/secret-scan.yml`. Usa `fetch-depth: 0` para auditar también todos los commits introducidos en el historial, y falla automáticamente si `sanigit` devuelve código `1` (hallazgos) o `3` (error de Git):

```yaml
name: Secret Audit

on:
  pull_request:
  push:
    branches: ["main"]

permissions:
  contents: read

jobs:
  sanigit:
    name: Auditar secretos con Sanigit
    runs-on: ubuntu-latest
    steps:
      - name: Checkout completo
        uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Configurar Python
        uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Descargar y verificar Sanigit v1.1.1
        run: |
          curl -fsSLO https://github.com/danielherrodri/sanigit/releases/download/v1.1.1/sanigit.py
          curl -fsSLO https://github.com/danielherrodri/sanigit/releases/download/v1.1.1/SHA256SUMS.txt
          grep "  sanigit.py$" SHA256SUMS.txt | sha256sum -c -

      - name: Ejecutar auditoría (bloquea en gravedad ALTA o CRÍTICA)
        run: python3 -B sanigit.py . --umbral high
```

---

## Referencia completa del CLI, Esquema JSON y Códigos de Salida

### Argumentos del CLI

```text
sanigit [-h] [--solo-actual] [--staged] [--umbral {low,medium,high,critical}]
        [--json JSON] [--csv CSV] [--max-mb MAX_MB] [--excluir PATRON]
        [--fallar-si-omitidos] [--permitir-omitidos] [--sin-huella]
        [--baseline ARCHIVO.json] [--escribir-baseline ARCHIVO.json]
        [--instalar-hooks {pre-commit,pre-push,ambos}]
        [--fixtures-verificados FIXTURES_VERIFICADOS] [--version]
        objetivo
```

| Argumento | Por defecto | Descripción |
| --- | :---: | --- |
| `objetivo` | *(obligatorio)* | Carpeta local (`.`, `/ruta/repo`, `C:\ruta\repo`) o URL de Git (`https://`, `ssh://`, `git@host:org/repo.git`, `file://`). Las URLs se auditan en un clon `--bare` temporal que se elimina al terminar. |
| `--solo-actual` | `False` | Omite el escaneo del historial de commits y revisa solo la versión actual (disco + `HEAD`). |
| `--staged` | `False` | Audita solo el contenido del índice (`git add`), pensado para hooks `pre-commit`: detecta secretos staged aunque ya hayan sido borrados del disco. Requiere un repositorio git con índice. |
| `--umbral` | `low` | Gravedad mínima (`low`, `medium`, `high`, `critical`) que se imprime, se exporta y activa el código de salida `1`. |
| `--json RUTA` | — | Crea un archivo nuevo JSON UTF-8 con el informe filtrado por `--umbral` (si `RUTA` ya existe, termina con código `3`). Con `-`, escribe el JSON en `stdout` y envía el reporte humano a `stderr`. |
| `--csv RUTA` | — | Crea un archivo nuevo CSV filtrado por `--umbral` (`utf-8-sig` en disco para Excel, sanitizado contra *Formula Injection*; si `RUTA` ya existe, termina con código `3`). Con `-`, escribe en `stdout` y envía el reporte humano a `stderr`. |
| `--max-mb FLOAT` | `5` | Tamaño máximo en MB para inspeccionar el contenido de un archivo o blob (`> 0`). Los archivos mayores se registran en `omitidos_por_tamano`, siguen evaluándose por nombre/ruta y **hacen que la ejecución termine con código `1`** (evita evasión por tamaño) salvo que uses `--permitir-omitidos`. |
| `--excluir PATRON` | `[]` | Excluye rutas que coincidan con el patrón (`fnmatch`, repetible). Un patrón sin `/` aplica en cualquier nivel como en `.gitignore` (`--excluir fixtures` excluye `fixtures/`, `src/fixtures/`…); con `/` se ancla a la raíz (`tests/*`). En Windows y macOS no distingue mayúsculas. |
| `--fallar-si-omitidos` | `True` | Ya es el comportamiento por defecto; se conserva por compatibilidad con scripts existentes. |
| `--permitir-omitidos` | `False` | No falla por archivos sin revisar por dentro (más de `--max-mb`); solo los reporta. Úsalo a conciencia. |
| `--sin-huella` | `False` | Omite la huella (`PBKDF2-HMAC-SHA256`, `100 000` iteraciones con sal por ejecución) de cada secreto en la salida (más privacidad; impide correlacionar el mismo secreto en varias ubicaciones). |
| `--baseline ARCHIVO.json` | — | Omite los hallazgos ya registrados en ese baseline (creado con `--escribir-baseline`). Solo los hallazgos **nuevos** aparecen en el informe y cuentan para el código de salida. Si el archivo no existe o no es un baseline válido, sale con código `2`. El resumen indica cuántos se ignoraron (`ignorados_baseline` en el JSON). |
| `--escribir-baseline ARCHIVO.json` | — | Crea un archivo nuevo de baseline con los hallazgos reportados (tras `--umbral` y `--excluir`); si el destino ya existe, termina con código `3` sin sobrescribirlo. Cada entrada lleva un `id` estable: `PBKDF2-HMAC-SHA256` (`100 000` iteraciones) truncado con una sal aleatoria guardada en el propio archivo, sobre el valor del secreto + archivo + regla. El archivo **nunca contiene el valor de un secreto**. Puede combinarse con `--baseline` hacia una ruta nueva (reutiliza su sal). |
| `--instalar-hooks {pre-commit,pre-push,ambos}` | — | Instala hooks en `.git/hooks/` de la raíz local sin sobrescribir hooks existentes ni ejecutar una auditoría (incompatible con flags de escaneo). |
| `--fixtures-verificados ARCHIVO.json` | — | Manifiesto JSON externo (`{ruta: sha256}`) para eximir el contenido de fixtures sintéticos bajo `tests/fixtures/security_synthetic/` o `tests/fixtures/saas_security_synthetic/`. |
| `--version` | — | Muestra la versión (`sanigit 1.1.1`) y termina con código `0`. |
| `-h`, `--help` | — | Muestra la ayuda del CLI y termina con código `0`. |

### Supresión en línea (`sanigit:ignore`) y baseline

- **Supresión en línea:** si la línea de un hallazgo contiene el texto `sanigit:ignore` (distingue mayúsculas), ese hallazgo se descarta. Solo afecta a la línea que contiene la marca, en archivos de texto (no binarios), y aplica igual a disco, `HEAD`, `--staged` e historial. Las ocurrencias suprimidas se indican en el resumen y en el campo `suprimidos` del JSON; no aparecen en el informe ni cuentan para el código de salida.

  ```python
  fixture = cargar_fixture()  # sanigit:ignore  (esta línea no aparece en el informe)
  ```

- **Baseline:** úsalo para adoptar Sanigit en un repositorio con deudas conocidas sin que el CI falle por ellas:

  ```console
  $ sanigit . --escribir-baseline sanigit-baseline.json   # crea un archivo nuevo con lo que hay hoy
  $ sanigit . --baseline sanigit-baseline.json            # a partir de ahora solo falla con secretos nuevos
  ```

  El baseline solo se crea en un archivo nuevo: si el destino ya existe, termina con código `3`. Límites: la sal va dentro del archivo, así que el baseline no es un secreto. Con un secreto de baja entropía (p. ej. una contraseña corta), quien tenga el archivo puede probar candidatos offline. Trátalo como un artefacto interno y no lo subas a repositorios públicos. Los secretos aleatorios no son adivinables de esta forma.

### Piping a `jq` y esquema JSON real

```console
$ sanigit . --umbral high --json - | jq '{herramienta, resumen, primer_hallazgo: .hallazgos[0]}'
```

*(El resumen legible se imprime en `stderr`; por `stdout` viaja únicamente JSON válido):*

```json
{
  "herramienta": "sanigit 1.1.1",
  "resumen": {
    "critical": 2,
    "high": 0,
    "medium": 0,
    "low": 0
  },
  "primer_hallazgo": {
    "gravedad": "critical",
    "categoria": "aws_secret_key",
    "regla": "aws-secret-access-key",
    "archivo": "config.yaml",
    "linea": 1,
    "lugar": "actual",
    "commit": null,
    "autor": null,
    "fecha": null,
    "huella": "f32dda1376ee",
    "detector": "contenido",
    "descripcion": "Llave secreta de AWS"
  }
}
```

> **Columnas del reporte `--csv`:** `gravedad,descripcion,categoria,regla,archivo,linea,lugar,commit,autor,fecha,huella,detector`.

### Códigos de salida

| Código | Constante | Condición |
| :---: | --- | --- |
| `0` | `SALIDA_LIMPIA` | Auditoría completada sin hallazgos con gravedad igual o superior a `--umbral` (o ejecución de `--help` / `--version`). |
| `1` | `SALIDA_HALLAZGOS` | Se detectó al menos un hallazgo con gravedad igual o superior a `--umbral`, o algún archivo quedó sin revisar por dentro por superar `--max-mb` (salvo `--permitir-omitidos`). |
| `2` | `SALIDA_USO` | Error de uso o argumentos inválidos (carpeta inexistente, `--max-mb` no positivo o no finito, `--umbral` inválido, mismo destino entre `--json`, `--csv` y `--escribir-baseline`, o `--fallar-si-omitidos` junto con `--permitir-omitidos`). |
| `3` | `SALIDA_FALLA` | Falla de Git (`git` ausente en `PATH`, repositorio corrupto o lectura incompleta, error de permisos/propiedad, fallo de red al clonar una URL) o de sistema (por ejemplo, si el destino de `--json`, `--csv` o `--escribir-baseline` ya existe, está dentro de metadatos de Git o no se puede crear). |

---

## Desarrollo, Tests y Releases

La suite de pruebas construye repositorios Git temporales reales y ensambla todos los secretos sintéticos dinámicamente en tiempo de ejecución para no activar falsos positivos ni protecciones de *push*:

```bash
# Ejecutar la suite completa de tests (sin escribir bytecode .pyc)
python3 -B -m unittest -v

# Auto-auditar el propio árbol de trabajo del repositorio
python3 -B sanigit.py . --solo-actual
```

*(En Windows puedes usar `python` en lugar de `python3`).*

### Publicar una nueva versión

1. En la rama `dev`, actualiza la única fuente de verdad: la constante `VERSION` en `sanigit.py` (`pyproject.toml` la lee automáticamente vía `dynamic = ["version"]`, `attr = "sanigit.VERSION"`) y, si modificaste `sanigit.py`, regenera `SHA256SUMS.txt` (`sha256sum sanigit.py > SHA256SUMS.txt`).
2. Abre y fusiona el Pull Request `dev` → `main`.
3. Al mezclarse en `main`, el workflow **CI y Release** (`.github/workflows/release.yml`) ejecuta la matriz de tests en Ubuntu, Windows y macOS, resincroniza automáticamente la rama `dev` con `main` y, cuando `v<VERSION>` es nueva, construye `.whl` y `.tar.gz`, valida el wheel en un entorno limpio, firma las atestaciones **SLSA Build Provenance**, crea el tag `v<VERSION>`, publica el **GitHub Release** (`sanigit.py`, `.whl`, `.tar.gz` y `SHA256SUMS.txt`) y publica el paquete en **PyPI** mediante *Trusted Publishing* (OIDC + PEP 740). *(Si un merge en `main` no incrementa `VERSION`, el workflow pasa los tests y omite el release sin error).*

---

## Licencia

Distribuido bajo la licencia [MIT](LICENSE).
