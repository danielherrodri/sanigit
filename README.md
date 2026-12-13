# Sanigit

**Audita secretos y archivos sensibles en Git. Previsualiza correcciones locales, aplícalas con un respaldo cifrado y deshaz el lote cuando lo necesites.**

La auditoría y la vista previa funcionan con Python y Git. El [saneamiento reversible](#sanear-y-deshacer) está en desarrollo en esta rama y requiere el extra de cifrado para escribir. Las descargas de la versión publicada `v1.0.2` solo incluyen la auditoría.

[![CI y Release](https://img.shields.io/github/actions/workflow/status/danielherrodri/sanigit/release.yml?branch=main&label=CI%20y%20Release)](https://github.com/danielherrodri/sanigit/actions/workflows/release.yml)
[![Python 3.8+](https://img.shields.io/badge/python-3.8%2B-3776AB?logo=python&logoColor=white)](https://github.com/danielherrodri/sanigit/blob/main/pyproject.toml)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20(stdlib%20only)-10B981)](https://github.com/danielherrodri/sanigit/blob/main/sanigit.py)
[![100% Offline](https://img.shields.io/badge/runtime-100%25%20offline-0EA5E9)](#por-qué-sanigit)
[![Version v1.0.2](https://img.shields.io/badge/release-v1.0.2-F59E0B)](https://github.com/danielherrodri/sanigit/releases/tag/v1.0.2)
[![License: MIT](https://img.shields.io/badge/license-MIT-6366F1)](https://github.com/danielherrodri/sanigit/blob/main/LICENSE)

---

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

- **Auditoría y vista previa sin dependencias externas.** El módulo único funciona con Python 3.8+ y Git, incluso sin PyPI. Solo se importa `cryptography` al crear o recuperar un respaldo.
- **Escaneo en 3 capas + soporte Git SHA-1 / SHA-256:** inspecciona en una sola pasada:
  1. **Árbol de trabajo en disco** (incluyendo archivos sin seguimiento no ignorados por `.gitignore`).
  2. **`HEAD` confirmado** (distingue secretos sin commit de secretos ya confirmados en `HEAD`, incluso si fueron modificados o borrados localmente sin hacer commit).
  3. **Historial completo de Git** (`--all` en streaming vía `git rev-list` + `git cat-file --batch`), atribuyendo cada hallazgo al primer commit y ruta original donde apareció, tanto en repositorios SHA-1 como SHA-256.
- **Diseño *Zero-Leak* por defecto:** jamás almacena, imprime ni exporta el valor en claro de un secreto. Solo reporta ubicación (`archivo`, `linea`, `commit`, `autor`, `fecha`) y una `huella` de 12 caracteres hexadecimales (`HMAC-SHA256` con una clave aleatoria generada en cada ejecución) para correlacionar el mismo secreto repetido entre archivos o commits **dentro del mismo informe**. Como la clave cambia en cada corrida y nunca se guarda, la huella no permite confirmar contraseñas por diccionario ni correlacionar informes de corridas distintas. Para máxima privacidad, usa `--sin-huella`. Redacta además credenciales embebidas en URLs (`https://***@host` y tokens en la query como `?token=` o `?access_token=`).
- **Subprocesos Git endurecidos y sin *deadlocks*:** desactiva hooks (`core.hooksPath`), `fsmonitor`, `sshCommand`, reemplazos de objetos (`--no-replace-objects`), prompts interactivos, `pager`/`gpg`/firma (`log.showSignature=false`), y red (`protocol.allow=never` en local; `protocol.ext.allow=never`, `timeout` de 180 s y `ssh -o BatchMode=yes` al clonar URLs). Sanea variables de entorno peligrosas (`GIT_DIR`, `GIT_SSH_COMMAND`, `GIT_EXTERNAL_DIFF`…) y fija `GIT_CONFIG_NOSYSTEM=1`. No fuerza `safe.directory=*`: un error de propiedad devuelve código `3`. Drena `stderr` en hilos dedicados para evitar bloqueos de tuberías en repositorios de gran volumen.
- **Piping limpio (`stdout`/`stderr`) y CSV seguro para Excel:** cuando exportas con `--json -` o `--csv -`, la carga estructurada va a `stdout` y el resumen humano pasa automáticamente a `stderr` para no romper tuberías (`| jq`). La exportación CSV neutraliza *CSV Formula Injection* anteponiendo `'` a celdas que comiencen con `=`, `+`, `-`, `@`, `\t` o `\r`.

---

## Instalación y ejecución rápida

Requisitos: **Python 3.8+** y **`git`** en el `PATH` (Linux, macOS o Windows).

### 1. Ejecución efímera sin instalar (`uvx`)

```bash
uvx --from git+https://github.com/danielherrodri/sanigit@v1.0.2 sanigit .
```

### 2. Instalación aislada como CLI global (`pipx` / `pip`)

```bash
# Recomendado: entorno aislado con pipx
pipx install git+https://github.com/danielherrodri/sanigit@v1.0.2

# Alternativa con pip en un entorno virtual
python3 -m pip install git+https://github.com/danielherrodri/sanigit@v1.0.2

sanigit .
```

### 3. Archivo único (`sanigit.py`) con verificación SHA-256

**Linux / macOS:**

```bash
curl -fsSLO https://github.com/danielherrodri/sanigit/releases/download/v1.0.2/sanigit.py
curl -fsSLO https://github.com/danielherrodri/sanigit/releases/download/v1.0.2/SHA256SUMS.txt
grep "  sanigit.py$" SHA256SUMS.txt | sha256sum -c -
python3 sanigit.py .
```

**Windows (PowerShell):**

```powershell
$base = "https://github.com/danielherrodri/sanigit/releases/download/v1.0.2"
irm "$base/sanigit.py" -OutFile sanigit.py
irm "$base/SHA256SUMS.txt" -OutFile SHA256SUMS.txt

$esperado = (Select-String -Path SHA256SUMS.txt -Pattern "  sanigit\.py$").Line.Split(" ")[0]
$actual   = (Get-FileHash .\sanigit.py -Algorithm SHA256).Hash.ToLower()
if ($actual -ne $esperado) { throw "Checksum SHA-256 inválido para sanigit.py" }

python .\sanigit.py .
```

> **Nota (repositorios públicos vs privados):** los comandos anteriores consumen directamente los assets públicos del Release. Si alojas un mirror o fork privado, descarga y verifica los mismos artefactos autenticándote con GitHub CLI (`gh release download v1.0.2 -R org/sanigit -p "sanigit.py" -p "SHA256SUMS.txt"`) o enviando `Authorization: Bearer $GH_TOKEN`.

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
| **CRÍTICA** | `supabase-access-token` | `supabase_key` | Tokens de acceso de Supabase (`sbp_...`) | Sí |
| **CRÍTICA** | `polar-token` | `polar_token` | Tokens de Polar (`polar_oat_`, `polar_pat_`, `polar_sk_`) | Sí |
| **CRÍTICA** | `slack-token` | `slack_token` | Tokens de Slack (`xox[abeoprs]-...`) | Sí |
| **CRÍTICA** | `telegram-bot-token` | `telegram_token` | Tokens de Bot API de Telegram (`<id>:AA...`) | Sí |
| **CRÍTICA** | `sendgrid-key` | `sendgrid_key` | Llaves de API de SendGrid (`SG.<id>.<secret>`) | Sí |
| **CRÍTICA** | `npm-token` | `npm_token` | Tokens de publicación/acceso de npm (`npm_...`) | Sí |
| **CRÍTICA** | `pypi-token` | `pypi_token` | Macaroons de API de PyPI (`pypi-AgEIcHlwaS5vcmc...`) | Sí |
| **CRÍTICA** | `jfrog-artifactory` | `jfrog_artifactory` | Llaves de JFrog Artifactory (`AKCp...`) | Sí |
| **CRÍTICA** | `connection-password` | `database_credential` | Contraseñas en URIs (`postgres`/`postgresql`, `mysql`, `mariadb`, `mssql`, `sqlserver`, `oracle`, `cockroachdb`, `clickhouse` + drivers `+asyncpg`/etc., `mongodb`/`+srv`, `redis`/`rediss`, `amqp`/`amqps`, Artifactory) | No |
| **CRÍTICA** | `frontend-bundle-secret` | `frontend_bundle_secret` | Asignación con valor literal secreto en variables públicas de frontend (`VITE_`, `NEXT_PUBLIC_`, `EXPO_PUBLIC_`, `NUXT_PUBLIC_`, `PUBLIC_`) | No |
| **ALTA** | `aws-access-key-id` | `aws_access_key` | IDs de acceso AWS `AKIA...` / `ASIA...` (ignora llaves dummy `...EXAMPLE`) | Sí |
| **ALTA** | `frontend-bundle-secret-ref` | `frontend_bundle_secret` | Referencias `import.meta.env.*` / `process.env.*` a variables públicas con nombre de secreto | No |
| **ALTA** | `slack-webhook` | `slack_token` | Webhooks entrantes `https://hooks.slack.com/services/...` | Sí |
| **ALTA** | `jwt` | `jwt` | Tokens JWT firmados de 3 segmentos (`eyJ...`) | Sí |
| **MEDIA** | `assignment-env` / `assignment-config` / `assignment-quoted` | `generic_secret_assignment` | Asignaciones de `PASSWORD`, `PASSWD`, `SECRET`, `TOKEN`, `API_KEY`, `CRYPTO_KEY`, `PRIVATE_KEY`, `ACCESS_KEY` con alta entropía o passphrases (`len ≥ 24`, `entropía ≥ 3.8`) | No |

### B. Reglas de ruta y archivos sensibles (`detector: "ruta"`)

Se evalúan incluso cuando un archivo supera `--max-mb`, evitando que volcados o bases de datos pesadas pasen desapercibidos. Además, Sanigit audita `.gitignore` y emite un aviso si falta o no cubre `.env`.

| Gravedad | Reglas (`id`) | Categoría | Archivos y directorios detectados |
| :---: | --- | --- | --- |
| **CRÍTICA** | `env-file`, `env-variant` | `env_file` | `.env` y variantes `.env.*` (excluye `.env.example` y `.env.sample`) |
| **CRÍTICA** | `key-suffix`, `ssh-identity` | `key_material` | `.key`, `.pem`, `.p12`, `.pfx`, `.jks`, `.keystore`, `id_rsa`, `id_ed25519`, `id_ecdsa`, `id_dsa` |
| **CRÍTICA** | `ai-scoped-mcp-or-auth` | `ai_agent_config` | `mcp.json`, `auth.json`, `.credentials.json` dentro de `.cursor/`, `.claude/`, `.opencode/`, `.hermes/`, `.codex/`, `.continue/` |
| **CRÍTICA** | `browser-store`, `browser-store-scoped` | `browser_profile` | `Login Data`, `Login Data For Account`; y `Cookies`, `Web Data`, `History`, `Local State` (+ `-wal`/`-journal`/`-shm`) dentro de directorios de navegador o automatización (`Chrome`, `Edge`, `Brave`, `Playwright`, `Puppeteer`, `Selenium`, `User Data`) |
| **ALTA** | `env-suffix` | `env_file` | Archivos con sufijo `*.env` |
| **ALTA** | `credential-name` | `credential_file` | Archivos de datos/configuración que contengan `vault`, `master.key`, `service-account`, `service_account` o `credentials` |
| **ALTA** | `ai-mcp-file` | `ai_agent_config` | `.mcp.json`, `claude_desktop_config.json`, `.claude.json`, `settings.local.json` |
| **ALTA** | `browser-profile-dir`, `browser-default-dir` | `browser_profile` | Directorios `chrome_debug_profile`, `chrome*profile*`, `User Data` y perfiles `Default` de navegador |
| **ALTA** | `database-file` | `database` | `.sqlite`, `.sqlite3`, `.db`, `.dump`, `.bak`, `.mdb`, `.accdb` |
| **MEDIA** | `extract-csv` | `database` | Archivos `.csv` ubicados en carpetas de respaldo/extracción (`backup`, `dumps`, `exports`, `extracciones`, `volcados`) |
| **MEDIA** | `archive` | `archive` | `.tar`, `.tar.gz`, `.tgz`, `.tar.bz2`, `.tbz2`, `.tar.xz`, `.txz`, `.zip`, `.7z` |
| **BAJA** | `python-cache-dir`, `python-bytecode` | `noise` | `__pycache__/` y `*.pyc` versionados o presentes en el árbol auditado |

---

## Sanear y deshacer

Desde el código de esta rama, instala el extra en tu entorno virtual con `python -m pip install ".[saneamiento]"`. En los ejemplos, la carpeta actual es el proyecto que quieres revisar. Usa una ruta nueva para el respaldo en una carpeta privada existente fuera de cualquier repositorio.

```bash
# Ver las acciones propuestas sin escribir
sanigit . --sanear

# Aplicar y revertir automáticamente si falla la suite de este proyecto Python
sanigit . --sanear --aplicar ../cambios.sgit --probar python -B -m unittest discover

# Recuperar el lote completo, solo si quieres revertir la corrección
sanigit . --deshacer ../cambios.sgit
```

**Antes de aplicar**, revoca o rota cualquier credencial real expuesta y revisa el plan. El comando vuelve a calcularlo con los archivos actuales. Usa `--excluir` para apartar rutas que requieren revisión. Evita editar los archivos mientras se ejecuta el lote.

**Pruebas del proyecto.** Deja `--probar` al final y sustituye el ejemplo por un comando de confianza que ejecute las pruebas de tu proyecto. Se ejecuta desde la carpeta objetivo, sin intérprete de órdenes adicional, sin `SANIGIT_FRASE` y con la salida oculta. Cada ejecución tiene un límite de cinco minutos. Comprueba que la suite descubre casos reales y devuelve un código distinto de cero si falla. Si la primera ejecución falla, Sanigit no aplica cambios. Si la segunda falla, intenta revertir todo el lote y comprueba los originales.

Las pruebas se ejecutan con tus permisos y pueden producir efectos propios que el respaldo no cubre. Úsalas solo en proyectos de confianza. Si omites `--probar`, Sanigit verifica el contenido y la restauración disponible, pero no comprueba el funcionamiento de la aplicación. No ejecuta código del proyecto por iniciativa propia.

| Hallazgo en disco | Acción |
| --- | --- |
| Asignación simple de una cadena en el nivel superior de un módulo Python | Sustituye el literal por una lectura de `os.environ` y comprueba la compilación sin ejecutar el módulo. Indica el nombre de cada variable. Si alguna está vacía o ausente, deja el archivo pendiente. Configúralas también en el entorno donde se ejecutará la aplicación. |
| Valores de cadena en JSON, asignaciones sencillas en archivos de entorno, YAML, INI, properties, conf, cfg y cadenas entrecomilladas en TOML | Reemplaza el valor por `REDACTED`. En una URI compatible conserva el usuario, servidor y base. Valida la sintaxis del JSON. El marcador no autentica ni configura la aplicación. Conecta el servicio a su gestor de secretos y prueba su funcionamiento. |
| Texto UTF-8 en `.txt` y `.md` | Sustituye las coincidencias detectadas, incluidas las repetidas en la misma línea. |
| Archivo sensible por su ruta, como `.env` o una llave | Avisa. Para retirar su contenido completo del disco añade `--retirar .env` a la vista previa y al aplicar. Repite la opción con rutas exactas relativas a la carpeta objetivo y separadores `/`. Verifica primero que el proyecto pueda funcionar sin esos archivos. |
| Referencias de frontend, expresiones complejas, binarios, formatos no compatibles o coincidencias ambiguas | Señala la revisión manual y conserva el archivo. Un retiro explícito por ruta también puede incluir binarios. |

El plan usa los archivos locales que revisaría la auditoría. En Git incluye archivos rastreados y nuevos que Git no ignore. Los enlaces y archivos especiales quedan fuera de la edición. El límite `--max-mb` también se aplica al retiro. Los archivos con avisos pueden quedar pendientes aunque se apliquen otros cambios. El código `1` señala esos pendientes, o cambios propuestos durante una vista previa.

**Recuperación.** Introduce una frase privada de al menos 12 caracteres y consérvala en un gestor de secretos. En automatización puedes inyectar `SANIGIT_FRASE` en el entorno del proceso. El respaldo contiene los originales cifrados con AES-GCM y una clave derivada mediante scrypt. Sanigit comprueba el respaldo antes de escribir, vuelve a leer cada resultado y trata de revertir el lote si falla. Sin la frase o sin el archivo no podrá restaurarlo.

Deshacer requiere la misma carpeta. Comprueba el lote antes de escribir y se detiene ante cambios de contenido o permisos. Puede recuperar un lote interrumpido si los archivos conservan el estado original o el previsto. Se recuperan los bytes, los permisos básicos y la fecha de modificación. No se preservan necesariamente el propietario, las ACL, otros atributos o las fechas de creación y acceso. La restauración puede volver a exponer credenciales. Un corte del sistema puede dejar un lote parcial o un temporal junto al archivo. Conserva el respaldo hasta verificar la recuperación.

## Comprobar una corrección sin alterar el código

La auditoría normal es de solo lectura sobre tus fuentes. El saneamiento afecta al disco local. En ambos casos el índice y los commits quedan intactos.

1. Ejecuta `sanigit . --sin-huella` para revisar el disco, `HEAD` y el historial. Para obtener JSON sin crear archivos, añade `--json -`.
2. Si identificas un secreto real, revócalo o rótalo en el proveedor. Corrige solo el código afectado y ejecuta las pruebas del proyecto.
3. Revisa los cambios con `git diff`. Una vez preparados, ejecuta `sanigit . --staged` para comprobar lo que entraría en el commit. Una corrección local puede dejar un hallazgo en `HEAD` o en el historial.

**Cambio de compatibilidad en las exportaciones.** Usa nombres nuevos y distintos para los dos informes. Si ya existe el destino, incluso si es un enlace, Sanigit devuelve `3` y conserva el original. También rechaza destinos dentro de los metadatos de Git. Evita redirigir la salida con `>` a archivos que quieras conservar. El intérprete de comandos puede vaciarlos antes de iniciar Sanigit.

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
  echo "sanigit no está instalado. Instálalo con: pipx install git+https://github.com/danielherrodri/sanigit@v1.0.2" >&2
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

      - name: Descargar y verificar Sanigit v1.0.2
        run: |
          curl -fsSLO https://github.com/danielherrodri/sanigit/releases/download/v1.0.2/sanigit.py
          curl -fsSLO https://github.com/danielherrodri/sanigit/releases/download/v1.0.2/SHA256SUMS.txt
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
        [--fallar-si-omitidos] [--permitir-omitidos] [--sin-huella] [--version]
        [--sanear [--aplicar RESPALDO] [--retirar RUTA] | --deshacer RESPALDO]
        objetivo [--probar COMANDO ...]
```

| Argumento | Por defecto | Descripción |
| --- | :---: | --- |
| `objetivo` | *(obligatorio)* | Carpeta local (`.`, `/ruta/repo`, `C:\ruta\repo`) o URL de Git (`https://`, `ssh://`, `git@host:org/repo.git`, `file://`). Las URLs se auditan en un clon `--bare` temporal que se elimina al terminar. |
| `--solo-actual` | `False` | Omite el escaneo del historial de commits y revisa solo la versión actual (disco + `HEAD`). |
| `--sanear` | `False` | Previsualiza el saneamiento del disco local sin escribir. Respeta `--umbral`, `--max-mb` y `--excluir`. |
| `--aplicar RESPALDO` | — | Aplica el plan de `--sanear` tras crear un respaldo cifrado externo. Si no hay cambios, no crea el archivo. |
| `--retirar RUTA` | — | Incluye un archivo sensible exacto en el plan de retiro. Se puede repetir. |
| `--probar COMANDO ...` | — | Con `--sanear --aplicar`, ejecuta las pruebas antes y después. Los argumentos restantes pertenecen al comando. Un fallo devuelve `3`. |
| `--deshacer RESPALDO` | — | Restaura el lote original completo. No admite exclusiones. |
| `--staged` | `False` | Audita solo el contenido del índice (`git add`), pensado para hooks `pre-commit`: detecta secretos staged aunque ya hayan sido borrados del disco. Requiere un repositorio git con índice. |
| `--umbral` | `low` | Gravedad mínima (`low`, `medium`, `high`, `critical`) que se imprime, se exporta y activa el código de salida `1`. |
| `--json RUTA` | — | Crea un archivo nuevo JSON UTF-8 con el informe filtrado por `--umbral`. Con `-`, escribe el JSON en `stdout` y envía el reporte humano a `stderr`. |
| `--csv RUTA` | — | Crea un archivo nuevo CSV filtrado por `--umbral` (`utf-8-sig` en disco para Excel, sanitizado contra *Formula Injection*). Con `-`, escribe en `stdout` y envía el reporte humano a `stderr`. |
| `--max-mb FLOAT` | `5` | Tamaño máximo en MB para inspeccionar el contenido de un archivo o blob (`> 0`). Los archivos mayores se registran en `omitidos_por_tamano`, siguen evaluándose por nombre/ruta y **hacen que la ejecución termine con código `1`** (evita evasión por tamaño) salvo que uses `--permitir-omitidos`. |
| `--excluir PATRON` | `[]` | Excluye rutas que coincidan con el patrón (`fnmatch`, repetible). Un patrón sin `/` aplica en cualquier nivel como en `.gitignore` (`--excluir fixtures` excluye `fixtures/`, `src/fixtures/`…); con `/` se ancla a la raíz (`tests/*`). En Windows y macOS no distingue mayúsculas. |
| `--fallar-si-omitidos` | `True` | Ya es el comportamiento por defecto; se conserva por compatibilidad con scripts existentes. |
| `--permitir-omitidos` | `False` | No falla por archivos sin revisar por dentro (más de `--max-mb`); solo los reporta. Úsalo a conciencia. |
| `--sin-huella` | `False` | Omite la huella (`HMAC-SHA256` con clave por ejecución) de cada secreto en la salida (más privacidad; impide correlacionar el mismo secreto en varias ubicaciones). |
| `--version` | — | Muestra la versión instalada y termina con código `0`. |
| `-h`, `--help` | — | Muestra la ayuda del CLI y termina con código `0`. |

### Piping a `jq` y esquema JSON real

```console
$ sanigit . --umbral high --json - | jq '{herramienta, resumen, primer_hallazgo: .hallazgos[0]}'
```

*(El resumen legible se imprime en `stderr`; por `stdout` viaja únicamente JSON válido):*

```json
{
  "herramienta": "sanigit 1.0.2",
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

Escribe las opciones completas. Esta rama desactiva las abreviaturas para evitar activar escrituras por accidente. El saneamiento no admite URL, repositorios bare, `--staged`, `--json`, `--csv` ni `--permitir-omitidos`. Al deshacer, `0` indica que se recuperó el lote, incluso si contiene secretos. Un error de respaldo o un conflicto de escritura devuelve `3`.

| Código | Constante | Condición |
| :---: | --- | --- |
| `0` | `SALIDA_LIMPIA` | Auditoría completada sin hallazgos con gravedad igual o superior a `--umbral` (o ejecución de `--help` / `--version`). |
| `1` | `SALIDA_HALLAZGOS` | Se detectó al menos un hallazgo con gravedad igual o superior a `--umbral`, o algún archivo quedó sin revisar por dentro por superar `--max-mb` (salvo `--permitir-omitidos`). |
| `2` | `SALIDA_USO` | Error de uso o argumentos inválidos (carpeta inexistente, `--max-mb` no positivo o no finito, `--umbral` inválido, mismo destino para JSON y CSV, o `--fallar-si-omitidos` junto con `--permitir-omitidos`). |
| `3` | `SALIDA_FALLA` | Falla de Git (`git` ausente en `PATH`, repositorio corrupto, error de permisos/propiedad, fallo de red al clonar una URL) o de sistema (por ejemplo, no se pudo escribir `--json`/`--csv` en la ruta indicada). |

---

## Desarrollo, Tests y Releases

La suite de pruebas construye repositorios Git temporales reales y ensambla todos los secretos sintéticos dinámicamente en tiempo de ejecución para no activar falsos positivos ni protecciones de *push*:

```bash
# Ejecutar la suite completa de tests (sin escribir bytecode .pyc)
python3 -m pip install ".[saneamiento]"
python3 -B -m unittest -v

# Auto-auditar el propio árbol de trabajo del repositorio
python3 -B sanigit.py . --solo-actual
```

*(En Windows puedes usar `python` en lugar de `python3`).*

### Publicar una nueva versión

1. Actualiza la única fuente de verdad: la constante `VERSION` en `sanigit.py` (`pyproject.toml` la lee de ahí vía `dynamic = ["version"]`, `attr = "sanigit.VERSION"`).
2. Confirma los cambios en `main`, crea un tag anotado `v<VERSION>` coincidente y empújalo:
   ```bash
   git tag -a v1.0.2 -m "Release v1.0.2"
   git push origin main --follow-tags
   ```
3. El workflow **CI y Release** (`.github/workflows/release.yml`) ejecutará la matriz de tests en Ubuntu (Python 3.8, 3.11, 3.13), Windows (3.11, 3.13) y macOS (3.11, 3.13), validará que el tag coincida exactamente con `sanigit.VERSION`, probará el `.whl` en un entorno limpio y publicará el GitHub Release con `sanigit.py`, `.whl`, `.tar.gz` y `SHA256SUMS.txt`.

---

## Licencia

Distribuido bajo la licencia [MIT](LICENSE).
