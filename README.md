# Vigía · `vigia-auditar`

Auditoría de repositorios Git desde la consola en busca de secretos (llaves privadas, tokens de proveedores, cadenas de conexión, asignaciones y secretos expuestos en frontend) y archivos sensibles (`.env`, certificados, volcados, perfiles de navegador), tanto en el estado actual como en todo el historial.

- **Cero dependencias externas:** solo Python 3.8+ y `git`.
- **Multiplataforma:** Windows, Ubuntu/Linux y macOS.
- **Sin fugas:** nunca imprime ni guarda el valor en claro de un secreto; solo reporta ubicación y una huella SHA-256 truncada a 12 caracteres hex.

---

## Instalación y ejecución rápida

Requisitos: **Python 3.8+** y **`git`** en el `PATH`.

### Opción A — Ejecutar sin instalar (`uvx`, Windows / Ubuntu / macOS)

```bash
uvx --from git+https://github.com/danielherrodri/sanigit@v1.0.0 vigia-auditar .
```

### Opción B — Instalar como comando global (`pipx` o `pip`)

```bash
# Recomendado (aislado con pipx)
pipx install git+https://github.com/danielherrodri/sanigit@v1.0.0

# O con pip directamente
pip install git+https://github.com/danielherrodri/sanigit@v1.0.0
```

Una vez instalado, ejecuta desde cualquier carpeta:

```bash
vigia-auditar .
```

### Opción C — Descarga directa de un solo archivo (GitHub Releases)

**Ubuntu / Linux / macOS:**

```bash
curl -fsSLO https://github.com/danielherrodri/sanigit/releases/latest/download/vigia_auditar.py
python3 vigia_auditar.py .
```

**Windows (PowerShell):**

```powershell
irm https://github.com/danielherrodri/sanigit/releases/latest/download/vigia_auditar.py -OutFile vigia_auditar.py
python vigia_auditar.py .
```

*(Opcional: verifica la integridad descargando también `SHA256SUMS.txt` del mismo release).*

---

## Uso

```bash
# Auditar el repo actual (disco + HEAD + todo el historial)
vigia-auditar .

# Auditar una URL remota (clon --bare temporal)
vigia-auditar https://github.com/organizacion/repo.git

# Solo versión actual, fallando desde gravedad alta
vigia-auditar . --solo-actual --umbral high

# Excluir carpetas o archivos específicos
vigia-auditar . --excluir tests --excluir "*/fixtures/*"

# Exportar JSON o CSV a archivo (CSV protegido contra Formula Injection)
vigia-auditar . --json informe.json --csv hallazgos.csv

# Piping limpio a stdout (el resumen humano va a stderr)
vigia-auditar . --json - | jq '.resumen'
```

### Códigos de salida

| Código | Significado |
| :---: | --- |
| `0` | Sin hallazgos desde `--umbral` |
| `1` | Se encontraron hallazgos desde `--umbral` |
| `2` | Error de uso o argumentos inválidos |
| `3` | Falla de Git (ausencia de `git`, repo corrupto, permisos, etc.) |

---

## Desarrollo y tests

```bash
python -B -m unittest discover -s . -p "test_*.py" -v
python vigia_auditar.py . --solo-actual
```

## Publicar un nuevo release

1. Actualiza `VERSION` en `vigia_auditar.py` (ej. `"1.0.0"`).
2. Haz commit en `main`, crea el tag con el mismo número y súbelo:
   ```bash
   git tag -a v1.0.0 -m "Release v1.0.0"
   git push origin main --follow-tags
   ```
3. GitHub Actions ejecutará los tests en Ubuntu, Windows y macOS, compilará los paquetes (`.whl`, `.tar.gz`) y publicará el Release con `vigia_auditar.py`, los paquetes y `SHA256SUMS.txt`.
