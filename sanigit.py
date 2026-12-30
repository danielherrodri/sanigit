#!/usr/bin/env python3
r"""Sanigit 1.1.1 · auditoría de un repositorio desde la consola.

Revisa un repositorio de git (una carpeta local o una URL) y busca:

- archivos que no deberían estar versionados (.env, llaves, bases de datos, perfiles de navegador...);
- secretos dentro del contenido (llaves privadas, tokens de GitHub, OpenAI, Anthropic, Stripe, Slack,
  AWS, Google, contraseñas en cadenas de conexión y asignaciones del tipo PASSWORD=...);
- y lo mismo en HEAD y en todo el historial, no solo en los archivos actuales en disco.

Nunca imprime ni guarda el valor de un secreto: solo dice dónde está (archivo, línea, commit) y qué es.
Lo único que muestra de cada secreto es una huella corta (PBKDF2-HMAC-SHA256 con una sal aleatoria de cada
ejecución) para reconocer el mismo secreto repetido en varios lugares dentro de un mismo informe.

Solo usa Python estándar (3.8 o más) y el comando ``git``. Funciona en Windows, macOS y Linux.
No envía nada a internet: la única conexión es el ``git clone`` cuando le das una URL.

Ejemplos:
    python sanigit.py C:\ruta\a\mi-repo
    python sanigit.py https://github.com/organizacion/repo.git --json informe.json
    python sanigit.py . --solo-actual --umbral high
    python sanigit.py carpeta --csv hallazgos.csv
    python sanigit.py . --excluir "tests/*" --excluir "*/fixtures/*"
    python sanigit.py . --escribir-baseline sanigit-baseline.json
    python sanigit.py . --baseline sanigit-baseline.json
    python sanigit.py . --instalar-hooks ambos

Códigos de salida: 0 sin hallazgos desde el umbral, 1 con hallazgos, omisiones por tamaño o inspección incompleta de ZIP/TAR,
2 error de uso, 3 falla de git o de sistema.
"""

from __future__ import annotations

import argparse
import base64
import bz2
import lzma
import shlex
import tarfile
import zipfile
import zlib
import csv
from functools import lru_cache
import hashlib
import io
import json
import math
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import threading
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timezone
from fnmatch import fnmatchcase
from pathlib import Path
from typing import BinaryIO, Dict, Iterator, List, Optional, Set, TextIO, Tuple, Union

VERSION = "1.1.1"
__version__ = VERSION
SALIDA_LIMPIA, SALIDA_HALLAZGOS, SALIDA_USO, SALIDA_FALLA = 0, 1, 2, 3
GRAVEDADES = ("low", "medium", "high", "critical")
ORDEN = {nombre: posicion for posicion, nombre in enumerate(GRAVEDADES)}
NOMBRE_GRAVEDAD = {"critical": "CRÍTICA", "high": "ALTA", "medium": "MEDIA", "low": "BAJA"}
MAX_MB_POR_DEFECTO = 5
# Marca de supresión en línea: se descartan los hallazgos de cualquier línea de texto que la contenga.
MARCA_IGNORAR = b"sanigit:ignore"
# Versión del formato del archivo de baseline (--escribir-baseline / --baseline).
VERSION_BASELINE = 1
# dist/ y build/ NO se omiten: ahí terminan los bundles de frontend con secretos incrustados.
CARPETAS_OMITIDAS = {".git", "node_modules", ".venv", "venv", ".tox", ".mypy_cache"}

# ---------------------------------------------------------------------------
# Reglas de contenido (Sanigit)
# ---------------------------------------------------------------------------

GENERICA = "generic_secret_assignment"
PALABRAS = rb"(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|CRYPTO_?KEY|PRIVATE_?KEY|ACCESS_?KEY)"
SUFIJOS_NO_SECRETO = (
    rb"(?:ERROR|ERR|MSG|MESSAGE|HINT|LABEL|TITLE|TEXT|PROMPT|PLACEHOLDER|REGEX|PATTERN|FIELD|COLUMN|PARAM|"
    rb"NAME|KEY_NAME|ENV_VAR|VAR|TYPE|KIND|FORMAT|POLICY|RULE|MIN|MAX|LIMIT|RESET|CHANGED|EXPIRED|REQUIRED|"
    rb"INVALID|MISMATCH|HELP|DOC|DESC|DESCRIPTION|HEADER|URL|URI|PATH|FILE|DIR|TIMEOUT|TTL|LEN|LENGTH|COUNT|"
    rb"ENABLED|DISABLED|MODE)"
)
ENTROPIA_MINIMA = 3.0
MARCADOR = re.compile(
    rb"(?i)^(?:x+|\*+|\.+|-+|change[-_]?me.*|your[-_ ].*|example.*|placeholder.*|sample.*|dummy.*|redacted.*|"
    rb"todo|none|null|true|false|undefined)$"
)
MARCADOR_AQUI = re.compile(rb"(?i)(?:^|[^A-Za-z0-9])(?:here|aqui)(?:$|[^A-Za-z0-9])")
# Solo referencias inequívocas a variables, plantillas o llamadas; un valor como «$Tr0ngPassw0rd9»,
# «Passw0rd(12345)» o «{Xk9#mP2!}» es una contraseña real y no debe descartarse.
REFERENCIA = re.compile(
    rb"\$\{[^{}\r\n]+\}|\$\([^()\r\n]+\)|\{\{[^{}\r\n]+\}\}|"
    rb"\A\$(?:[A-Z_][A-Z0-9_]*|[a-z_][a-z0-9_]*)\Z|\A%[A-Za-z_]\w*%\Z|\A\{(?:env|file):[^{}\r\n]+\}\Z|"
    rb"\A\{[A-Za-z_][\w.]*\}\Z|"
    rb"\A(?:os\.environ|process\.env|ENV|env|environ)\[[^\[\]\r\n]+\]\Z|"
    rb"\A[A-Za-z][A-Za-z0-9+.-]*://[^@\r\n]*\Z|\A(?:\./|~/)"
)
_IDENT_REFERENCIA = re.compile(rb"\A[A-Za-z_][\w.]*\Z")


def _es_llamada_referencia(valor: bytes) -> bool:
    """Reconoce llamadas como getenv(KEY) o env("KEY", 1) en tiempo O(n) sin backtracking."""
    if not valor.endswith(b")"):
        return False
    apertura = valor.find(b"(")
    if apertura <= 0 or not _IDENT_REFERENCIA.match(valor[:apertura]):
        return False
    cuerpo = valor[apertura + 1 : -1]
    n = len(cuerpo)
    i = 0
    while i < n and cuerpo[i] in b" \t\r\n":
        i += 1
    if i == n:
        return True
    indice_arg = 0
    while True:
        if i >= n:
            return False
        ch = cuerpo[i]
        if ch in (34, 39):
            i += 1
            while i < n and cuerpo[i] not in (34, 39, 10, 13):
                i += 1
            if i >= n or cuerpo[i] not in (34, 39):
                return False
            i += 1
        elif (65 <= ch <= 90) or (97 <= ch <= 122) or ch == 95:
            i += 1
            while i < n and (
                (48 <= cuerpo[i] <= 57)
                or (65 <= cuerpo[i] <= 90)
                or (97 <= cuerpo[i] <= 122)
                or cuerpo[i] in (95, 46)
            ):
                i += 1
        elif indice_arg > 0 and (48 <= ch <= 57):
            i += 1
            while i < n and (48 <= cuerpo[i] <= 57):
                i += 1
        else:
            return False
        while i < n and cuerpo[i] in b" \t\r\n":
            i += 1
        if i == n:
            return True
        if cuerpo[i] != 44:
            return False
        i += 1
        while i < n and cuerpo[i] in b" \t\r\n":
            i += 1
        indice_arg += 1
ACCESO_ATRIBUTO = re.compile(rb"^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+$")
ACCESO_PREFIJO_COMUN = re.compile(rb"(?i)^(?:self|this|cls|process|import|os|sys|env|config|settings|app|req|ctx)\.")
PASSPHRASE_SEPARADORES = re.compile(rb"^[A-Za-z]+(?:[-_.][A-Za-z]+){2,}$")
SUFIJOS_CONFIG = (".properties", ".yml", ".yaml", ".ini", ".conf", ".cfg", ".env", ".toml", ".json", ".jsonc", ".xml")
FRONT_PUBLICAS = (
    rb"(?:ANON_?KEY|PUBLISHABLE_?KEY|PUBLIC_?KEY|PUBLIC_?(?:API_?KEY|TOKEN)|SITE_?KEY|FIREBASE_API_?KEY|"
    rb"CLIENT_?ID|MEASUREMENT_?ID|POSTHOG|SENTRY_?DSN|MAPS?_(?:API_?)?KEY)"
)
FRONT_SUFIJOS_PUBLICOS = (
    rb"(?:MODEL|URI|ENDPOINT|HOST|REGION|VERSION|ENABLED|DISABLED|FLAG|TIMEOUT|TTL|LENGTH|HEADER|PATH|MODE)"
)
FRONT_SECRETA = (
    rb"(?:VITE|NEXT_PUBLIC|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|PUBLIC)_"
    rb"(?![A-Z0-9_]*" + FRONT_PUBLICAS + rb")"
    rb"(?![A-Z0-9_]*_" + FRONT_SUFIJOS_PUBLICOS + rb"(?![A-Za-z0-9_]))"
    rb"(?![A-Z0-9_]*(?<!DATABASE)_URL(?![A-Za-z0-9_]))"
    rb"[A-Z0-9_]*(?:SECRET|PRIVATE|SERVICE_ROLE|OPENAI|ANTHROPIC|PASSWORD|PASSWD|DATABASE_URL|"
    rb"(?:(?<!ANON_)(?<!PUBLISHABLE_)(?<!SITE_)API_?KEY)|"
    rb"(?:(?<!ANON_)TOKEN))[A-Z0-9_]*(?![A-Za-z0-9_])"
)
USERINFO = rb"""[^\s:@/"'<>]*:(?P<value>[^\s@/"'<>`$}{]+)@"""
ESQUEMA_BD = (
    rb"(?:(?:postgres(?:ql)?|mysql|mariadb|mssql|sqlserver|oracle|cockroachdb|clickhouse)(?:\+[a-z0-9_]+)?|"
    rb"mongodb(?:\+srv)?|rediss?|amqps?)://"
)
ARTIFACTORY = rb"""https://(?=[^\s"'<>]+@[^\s"'<>?#]*artifactory)"""
VALOR_ASIGNACION = rb'(?:"(?P<dq>[^"\s\r\n]{8,})"|\'(?P<sq>[^\'\s\r\n]{8,})\'|(?P<uq>[^\s"\'#()\[\]<>]{8,}))'
VALOR_QUOTED = rb'(?:"(?P<dq>[^"\s\r\n]{8,})"|\'(?P<sq>[^\'\s\r\n]{8,})\')'
# El rechazo de claves que terminan en sufijo no secreto (PASSWORD_ERROR, API_KEY_TIMEOUT…)
# se hace en Python tras el match, no en un lookahead, para evitar backtracking cuadrático (ReDoS).
CLAVE_QUOTED = (
    rb'(?:'
    rb'"(?P<kdq>[\w.-]{0,40}?'
    + PALABRAS.replace(b"_?", b"[_-]?")
    + rb'[\w.-]{0,40})"'
    rb"|"
    rb"'(?P<ksq>[\w.-]{0,40}?"
    + PALABRAS.replace(b"_?", b"[_-]?")
    + rb"[\w.-]{0,40})'"
    rb"|"
    # Clave sin comillas con prefijo opcional (db_password, myApiKey, config.api_token, client_secret).
    # El lookbehind ancla el inicio al comienzo del identificador y los cuantificadores son acotados,
    # así que el trabajo por posición es constante: sin backtracking cuadrático.
    rb"(?<![\w.\"'-])(?P<kb>[\w.-]{0,40}?"
    + PALABRAS.replace(b"_?", b"[_-]?")
    + rb"[\w.-]{0,40})"
    rb")"
)
CLAVE_SUFIJO_NO_SECRETO = re.compile(rb"[_.-]" + SUFIJOS_NO_SECRETO + rb"$", re.IGNORECASE)
# Sufijo en camelCase: apiKeyUrl, passwordHint, secretTimeout…
CLAVE_SUFIJO_CAMEL = re.compile(rb"(?<=[a-z0-9])([A-Z][a-z]+)$")
SUFIJO_NO_SECRETO_EXACTO = re.compile(SUFIJOS_NO_SECRETO + rb"$")


def _clave_con_sufijo_no_secreto(coincidencia: re.Match[bytes]) -> bool:
    """True si la clave capturada por CLAVE_QUOTED termina en [_.-]SUFIJOS_NO_SECRETO."""
    grupos = coincidencia.groupdict()
    for nombre in ("kdq", "ksq", "kb"):
        clave = grupos.get(nombre)
        if clave is not None:
            if CLAVE_SUFIJO_NO_SECRETO.search(clave):
                return True
            camel = CLAVE_SUFIJO_CAMEL.search(clave)
            return bool(camel and SUFIJO_NO_SECRETO_EXACTO.match(camel.group(1).upper()))
    return False


@dataclass(frozen=True)
class ReglaContenido:
    id: str
    categoria: str
    gravedad: str
    patron: re.Pattern[bytes]
    binario: bool = False  # También se busca dentro de archivos binarios.
    entropia: Optional[float] = None  # El grupo «value» debe parecer aleatorio.
    solo_config: bool = False  # Solo en archivos de configuración.
    marcar: bool = False  # Elegible para verificación opt-in de claves vivas en memoria.
    capturar: bool = False  # Elegible para huella/enmascarado de secreto sustituible en Vigía.
    solo_binario: bool = False  # Solo aplica cuando el contenido es binario (p. ej. cabeceras SQLite/Access).


# Reglas que necesitan conocer el archivo. Solo indicios estáticos.
_SALIDAS_WEB = {"dist", "build", "out", ".astro", ".next", ".output", "public", "www", "wwwroot"}
_CODIGO_WEB = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts",
               ".vue", ".svelte", ".astro", ".html", ".htm")
_SERVIDOR = {"api", "functions", "workers", "server", "backend", "scripts", "edge-functions"}
_AGENTES = {".mcp.json", "mcp.json", "opencode.json", "opencode.jsonc", ".claude.json",
            "claude_desktop_config.json", ".aider.conf.yml", "settings.local.json", "auth.json"}
_AGENTES_ACOTADOS = {"auth.json", ".credentials.json"}
_CARPETAS_AGENTE = (".cursor", ".claude", ".opencode", ".hermes", ".codex", ".continue")
_PRIVADOS_AGENTE = (".claude/settings.local.json", ".aider.conf.yml", "claude_desktop_config.json")
_MP = rb"-[0-9]{10,20}-[0-9]{6}-[a-f0-9]{32}-[0-9]{6,12}(?![\w-])"
_PATRON_JWT = re.compile(rb"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
_PATRON_GOOGLE_KEY = re.compile(rb"AIzaSy[A-Za-z0-9_-]{30,}")
_PATRON_MP_TEST = re.compile(rb"(?<![\w-])TEST" + _MP)
_PATRON_STRIPE_PUBLICABLE = re.compile(rb"(?<![A-Za-z0-9_])pk_(?:test|live)_[A-Za-z0-9]{10,}")
_CAMPOS_FIREBASE = re.compile(rb"authDomain|firebaseapp\.com|messagingSenderId|firebasestorage\.app")
_CONTEXTO_MAPS = re.compile(
    rb"(?i)maps\.googleapis|google\.maps|react-google-maps|@vis\.gl/react-google-maps|"
    rb"GoogleMap|useJsApiLoader|LoadScript|places_?api|maps_?(?:api_?)?key"
)
_VENTANA_CONTEXTO = 400
_PALABRA_EJEMPLO = re.compile(
    rb"(?i)^(?:clave|contrase(?:n|\xc3\xb1)a|password|passwd|pass|pwd|pw|secret|secreto|usuario|user|username|"
    rb"root|admin|changeme|example|ejemplo|tu[-_]?clave|(?:your|my|db)[-_]?(?:db[-_]?)?pass(?:word)?|"
    rb"x{3,}|\*{3,}|\.{3,})$"
)
_ENTRE_CORCHETES = re.compile(rb"^(?:\[[^\]]*\]|<[^>]*>|\{\{?[^}]*\}?\}|%[^%]+%)$")
_HOST_EJEMPLO = re.compile(rb"@(?:[\w-]+\.)*?example\.(?:com|org|net)(?=[:/\"'\s?#]|$)", re.IGNORECASE)
_TIPOS_TS = {b"string", b"number", b"boolean", b"any", b"unknown", b"undefined", b"string;", b"string | undefined"}
_PUBLICA_WEB = rb"\b(?:import\.meta\.env|process\.env)\.(?:VITE|NEXT_PUBLIC|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|PUBLIC)_"
_EN_NAVEGADOR = (
    ReglaContenido("browser-admin-ref", "admin_password_browser", "high",
                   re.compile(_PUBLICA_WEB + rb"\w*ADMIN\w*(?:PASS|PWD|PIN|SECRET|KEY)\w*")),
    ReglaContenido("browser-admin-literal", "admin_password_browser", "high",
                   re.compile(rb"""(?i)\b(?:let|var|const)\s+\w*admin\w*(?:pass|pwd|pin|clave)\w*\s*(?::\s*string\s*)?=\s*(["'\x60])(?P<value>[^"'\x60\r\n]{4,})\1"""), entropia=0),
    ReglaContenido("browser-ai", "ai_key_browser", "high",
                   re.compile(rb"\bdangerouslyAllowBrowser\s*:\s*true\b|" + _PUBLICA_WEB +
                              rb"\w*(?:GEMINI|ANTHROPIC|OPENAI|GROQ|MISTRAL|DEEPSEEK|CLAUDE|COHERE|PERPLEXITY|XAI|OPENROUTER|GENAI|GOOGLE_AI)\w*(?:TOKEN|KEY)\w*")),
    ReglaContenido("browser-baas", "baas_privileged", "critical",
                   re.compile(rb"""(?i)\b(?:supabase_service_role(?:_key)?|firebase_private_key|serviceRoleKey|stripe_secret_key|database_url|private_key)["']?\s*[:=]\s*["'](?P<value>[^"'\r\n]{8,})["']"""), entropia=0),
)
_IA_LITERAL = ReglaContenido(
    "browser-ai-literal", "ai_key_browser", "critical",
    re.compile(rb"(?<![\w-])(?:AIza[\w-]{35}|sk-(?:ant-|proj-)?[\w-]{20,}|gsk_[A-Za-z0-9]{20,})"),
)
_CONFIG_IA = ReglaContenido(
    "agent-literal", "agent_credential", "high",
    re.compile(rb"""(?i)(?<![\w.-])["']?[\w.-]{0,128}(?:token|password|passwd|secret|api[_-]?key|authorization|credential|bearer|access[_-]?key)["']?\s*[:=]\s*["'](?:Bearer\s+)?(?P<value>[^"'\s]{6,})["']"""),
    entropia=0,
)
_POLITICA = re.compile(
    rb'(?i)\bcreate\s+policy\s+("[^"]*"|[\w$]+)\s+on\s+((?:"[^"]+"|[\w$]+)(?:\s*\.\s*(?:"[^"]+"|[\w$]+))?)([^;]*)')
_TABLA_CRITICA = re.compile(rb"token|payment|pago|secret|password|contrase|credent|verific|otp|codes?$|codigos?$|session|sesion|invoice|factura|pedido|orden|order|billing|card|tarjeta|wallet|cobro|api_?key")
_TABLA_PERSONAL = re.compile(rb"user|usuario|profile|perfil|cliente?|customer|code|codigo|key|transac|cuenta|account|subscription|suscrip|message|mensaje|address|direcci|phone|telefono|contact|lead|patient|paciente|medical|admin|employee|empleado")


def sql_sin_comentarios(datos: bytes) -> bytes:
    # Conservar los offsets para línea, baseline e ignore. Una consulta no prueba el estado del servidor.
    return re.sub(rb"(?s)/\*.*?\*/|--[^\r\n]*|'(?:''|[^'])*'", lambda m: b" " * len(m[0]), datos)


_sql_sin_comentarios = sql_sin_comentarios


def _politicas(datos: bytes):
    for m in _POLITICA.finditer(_sql_sin_comentarios(datos)):
        nombre, tabla, cuerpo = (grupo.lower() for grupo in m.groups())
        if not re.search(rb"\b(?:using|with\s+check)\s*\(\s*\(?\s*true\s*\)?\s*\)", cuerpo):
            continue
        roles = re.search(rb'\bto\s+([\w"$]+(?:\s*,\s*[\w"$]+)*)', cuerpo)
        if roles and not re.search(rb"\b(?:public|anon)\b", roles[1]):
            continue
        modo = re.search(rb"\bfor\s+(\w+)", cuerpo)
        verbo = modo[1] if modo else b"all"
        tabla = tabla.split(b".")[-1].strip(b' "')
        critica = _TABLA_CRITICA.search(tabla)
        sensible = critica or _TABLA_PERSONAL.search(tabla)
        if not roles and re.search(rb"service|servicio|server|backend|system|sistema|intern", nombre):
            categoria, nivel = "rls_service_policy_open", "critical"
        elif verbo in (b"select", b"insert") and not sensible:
            continue
        elif verbo == b"select":
            categoria, nivel = "rls_public_read", "critical" if critica else "high"
        else:
            categoria = "rls_public_write"
            nivel = "medium" if verbo == b"insert" else ("critical" if sensible else "high")
        regla = ReglaContenido(categoria.replace("_", "-"), categoria, nivel, _POLITICA)
        yield regla, m.start(), m.start(), m.end()


def _rol_jwt(valor: bytes):
    # Solo clasificación local de datos no confiables. No autentica ni valida firmas.
    try:
        parte = valor.split(b".")[1]
        if len(parte) <= 16384:
            objeto = json.loads(base64.urlsafe_b64decode(parte + b"=" * (-len(parte) % 4)))
            if isinstance(objeto, dict):
                return objeto.get("role")
    except (ValueError, RecursionError, UnicodeError):
        pass
    return None


def _limites_linea(datos: bytes, inicio: int, fin: int) -> Tuple[int, int]:
    ini = datos.rfind(b"\n", 0, inicio) + 1
    fin_l = datos.find(b"\n", fin)
    return ini, len(datos) if fin_l < 0 else fin_l


def _es_firebase_web_key(datos: bytes, inicio: int, fin: int) -> bool:
    ini_l, fin_l = _limites_linea(datos, inicio, fin)
    if b"firebase" in datos[ini_l:fin_l].lower():
        return True
    return bool(_CAMPOS_FIREBASE.search(datos, max(0, inicio - _VENTANA_CONTEXTO), min(len(datos), fin + _VENTANA_CONTEXTO)))


def _es_google_maps_key(datos: bytes, inicio: int, fin: int) -> bool:
    ini_l, fin_l = _limites_linea(datos, inicio, fin)
    if b"map" in datos[ini_l:fin_l].lower():
        return True
    return bool(_CONTEXTO_MAPS.search(datos, max(0, inicio - _VENTANA_CONTEXTO), min(len(datos), fin + _VENTANA_CONTEXTO)))


def _es_credencial_ejemplo(datos: bytes, desde: int, hasta: int) -> bool:
    valor = datos[desde:hasta]
    if len(valor) < 4 or _PALABRA_EJEMPLO.match(valor) or _ENTRE_CORCHETES.match(valor) or MARCADOR.match(valor):
        return True
    return bool(_HOST_EJEMPLO.match(datos, hasta, hasta + 200))


def _es_valor_publico(datos: bytes, desde: int, hasta: int) -> bool:
    valor = datos[desde:hasta].strip(b"\"'\x60")
    if _PATRON_JWT.fullmatch(valor):
        return _rol_jwt(valor) == "anon"
    if _PATRON_MP_TEST.fullmatch(valor):
        return True
    if _PATRON_GOOGLE_KEY.fullmatch(valor):
        return _es_firebase_web_key(datos, desde, hasta) or _es_google_maps_key(datos, desde, hasta)
    return bool(_PATRON_STRIPE_PUBLICABLE.fullmatch(valor))


def _contiene_valor_publico(datos: bytes, desde: int, hasta: int) -> bool:
    for patron in (_PATRON_JWT, _PATRON_MP_TEST, _PATRON_GOOGLE_KEY, _PATRON_STRIPE_PUBLICABLE):
        for coincidencia in patron.finditer(datos, desde, hasta):
            if _es_valor_publico(datos, coincidencia.start(), coincidencia.end()):
                return True
    return False


def _es_ruta_agente(partes: List[str]) -> bool:
    nombre = partes[-1]
    if nombre in _AGENTES_ACOTADOS:
        return any(carpeta in _CARPETAS_AGENTE for carpeta in partes[:-1])
    return nombre in _AGENTES


def _coincidencias(
    datos: bytes,
    ruta: str,
    *,
    binario_forzado: Optional[bool] = None,
    solo_reglas_contenido: bool = False,
) -> Iterator[Tuple[ReglaContenido, int, int, int]]:
    """Posiciones sobre el contenido normalizado, antes de agrupar por línea."""
    binario = es_binario(datos) if binario_forzado is None else binario_forzado
    config = es_config(ruta)
    partes = ruta.replace("\\", "/").casefold().split("/")
    nombre = partes[-1]
    es_agente = _es_ruta_agente(partes)
    web = (not solo_reglas_contenido and not binario and nombre.endswith(_CODIGO_WEB)
           and not _SERVIDOR.intersection(partes[:-1])
           and ".server." not in nombre and not datos.lstrip().startswith((b'"use server"', b"'use server'")))
    reglas = REGLAS_CONTENIDO
    if not solo_reglas_contenido:
        if web:
            reglas += _EN_NAVEGADOR
        if es_agente:
            reglas += (_CONFIG_IA,)
        if nombre.endswith(".sql") and not binario:
            yield from _politicas(datos)
        if web and re.search(rb"(?i)gemini|openai|anthropic|groq|google/genai|google/generative-ai|chat/completions|generativelanguage", datos):
            reglas += (_IA_LITERAL,)
    for regla in reglas:
        if (binario and not regla.binario) or (not binario and regla.solo_binario) or (regla.solo_config and not config):
            continue
        for m in regla.patron.finditer(datos):
            if regla.id == "assignment-quoted" and _clave_con_sufijo_no_secreto(m):
                continue
            grupo = _grupo_valor(m)
            valor = m[grupo]
            if regla.entropia is not None and (not grupo or not parece_aleatorio(valor, regla.entropia)):
                continue
            if regla.id in ("agent-literal", "assignment-config", "assignment-quoted") and es_agente:
                if valor.startswith((b"env:", b"file:", b"Bearer $", b"Bearer {")):
                    continue
            if (
                regla.id == "browser-baas"
                and b" " in valor
                and not re.search(rb"(?i)-----BEGIN\s|://|=|^Bearer\s+\S+$", valor)
            ):
                continue
            if regla.id == "connection-password":
                if not binario and _es_credencial_ejemplo(datos, *m.span(grupo)):
                    continue
                actual = replace(regla, categoria="jfrog_artifactory") if m.group(0).lower().startswith(b"https://") else regla
                yield actual, m.start(), *m.span(grupo)
                continue
            if regla.id == "frontend-bundle-secret" and (
                valor.strip() in _TIPOS_TS or (not binario and _es_valor_publico(datos, *m.span(grupo)))
            ):
                continue
            if regla.categoria == GENERICA and not binario and _contiene_valor_publico(datos, *m.span(grupo)):
                continue
            actual = regla
            if regla.id == "stripe-webhook" and valor == b"whsec_" + b"synthetic_test_only_0000":
                continue  # Único literal público de los ejemplos de Lacre v0.2.
            if regla.id == "jwt":
                rol = _rol_jwt(valor)
                if rol == "anon":
                    actual = replace(regla, id="supabase-anon", categoria="supabase_anon_key",
                                     gravedad="low", marcar=False, capturar=False)
                elif rol == "service_role":
                    actual = replace(regla, id="supabase-service", categoria="supabase_service_role",
                                     gravedad="critical", marcar=True, capturar=True)
            elif regla.id == "google-api-key" and not binario:
                if _es_firebase_web_key(datos, m.start(), m.end()):
                    actual = replace(regla, id="firebase-web-api-key", categoria="firebase_web_api_key",
                                     gravedad="low", marcar=False, capturar=False)
                elif _es_google_maps_key(datos, m.start(), m.end()):
                    actual = replace(regla, id="google-maps-api-key", categoria="google_maps_api_key",
                                     gravedad="medium", marcar=False, capturar=False)
            elif regla.id == "browser-ai-literal" and valor.startswith(b"AIza"):
                if _es_firebase_web_key(datos, m.start(), m.end()) or _es_google_maps_key(datos, m.start(), m.end()):
                    continue
            yield actual, m.start(), *m.span(grupo)


REGLAS_CONTENIDO: Tuple[ReglaContenido, ...] = (
    ReglaContenido("stripe-webhook", "stripe_webhook", "critical",
                   re.compile(rb"(?<![\w-])whsec_[A-Za-z0-9_]{16,}"), binario=True, capturar=True),
    ReglaContenido("mercadopago-access-token", "mercadopago_access_token", "critical",
                   re.compile(rb"(?<![\w-])APP_USR" + _MP), binario=True, marcar=True, capturar=True),
    ReglaContenido("mercadopago-test-token", "mercadopago_access_token", "low",
                   re.compile(rb"(?<![\w-])TEST" + _MP), binario=True),
    ReglaContenido("supabase-secret", "supabase_service_role", "critical",
                   re.compile(rb"(?<![\w-])sb_secret_[\w-]{20,}"), binario=True, capturar=True),
    ReglaContenido(
        "private-key-header",
        "private_key",
        "critical",
        re.compile(
            rb"-----BEGIN (?:[A-Z0-9]+ ){0,3}PRIVATE KEY(?: BLOCK)?-----"
            rb"(?=(?:\\+[rn]|[\s\"',+])*(?:[A-Za-z-]+:[^\r\n]*(?:\\+[rn]|[\s\"',+])+)*[A-Za-z0-9+/_-]{16})"
        ),
        binario=True,
    ),
    ReglaContenido(
        "service-account-key",
        "service_account_key",
        "critical",
        re.compile(rb'"private_key"\s*:\s*"(?P<value>[^"\s][^"]{19,})'),
        entropia=3.5,
    ),
    ReglaContenido(
        "aws-access-key-id",
        "aws_access_key",
        "high",
        re.compile(rb"(?<![A-Za-z0-9])(?:AKIA|ASIA)(?![0-9A-Z]{9}EXAMPLE(?![A-Za-z0-9]))[0-9A-Z]{16}(?![A-Za-z0-9])"),
        binario=True,
    ),
    ReglaContenido(
        "aws-secret-access-key",
        "aws_secret_key",
        "critical",
        re.compile(
            rb"(?i)aws_?secret_?access_?key[\"']?[ \t]*[=:][ \t]*[\"']?"
            rb"(?P<value>[A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])"
        ),
        entropia=3.5,
    ),
    ReglaContenido(
        "github-token",
        "github_token",
        "critical",
        re.compile(rb"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})"),
        binario=True,
        marcar=True,
        capturar=True,
    ),
    ReglaContenido(
        "anthropic-key",
        "anthropic_key",
        "critical",
        re.compile(rb"(?<![A-Za-z0-9_-])sk-ant-(?:api|admin|sid)\d{2}-[A-Za-z0-9_-]{40,200}(?![A-Za-z0-9_-])"),
        binario=True,
        marcar=True,
        capturar=True,
    ),
    ReglaContenido(
        "stripe-secret-key",
        "stripe_key",
        "critical",
        re.compile(rb"(?<![A-Za-z0-9_])(?:sk|rk)_live_[0-9A-Za-z]{24,120}(?![A-Za-z0-9_])"),
        binario=True,
        marcar=True,
        capturar=True,
    ),
    ReglaContenido(
        "supabase-access-token",
        "supabase_key",
        "critical",
        re.compile(rb"(?<![A-Za-z0-9_])sbp_[a-f0-9]{40}(?![A-Za-z0-9_])"),
        binario=True,
        marcar=True,
        capturar=True,
    ),
    ReglaContenido(
        "openai-key",
        "openai_key",
        "critical",
        re.compile(
            rb"(?<![A-Za-z0-9_-])sk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,200}"
            rb"(?![A-Za-z0-9_-])"
        ),
        binario=True,
        marcar=True,
        capturar=True,
    ),
    ReglaContenido(
        "google-api-key",
        "google_api_key",
        "critical",
        re.compile(rb"(?<![A-Za-z0-9_-])AIzaSy[A-Za-z0-9_-]{30,}"),
        binario=True,
        marcar=True,
        capturar=True,
    ),
    ReglaContenido(
        "google-oauth-secret",
        "google_oauth_secret",
        "critical",
        re.compile(rb"(?<![A-Za-z0-9_-])GOCSPX-[A-Za-z0-9_-]{20,}"),
        binario=True,
        capturar=True,
    ),
    ReglaContenido(
        "jfrog-artifactory",
        "jfrog_artifactory",
        "critical",
        re.compile(rb"(?<![A-Za-z0-9])AKCp[A-Za-z0-9]{20,}"),
        binario=True,
        capturar=True,
    ),
    ReglaContenido(
        "gitlab-token",
        "gitlab_token",
        "critical",
        re.compile(rb"(?<![A-Za-z0-9_-])glpat-(?P<value>[A-Za-z0-9_-]{20})(?![A-Za-z0-9_-])"),
        binario=True,
        entropia=3.0,
        capturar=True,
    ),
    ReglaContenido(
        "digitalocean-token",
        "digitalocean_token",
        "critical",
        re.compile(rb"(?<![A-Za-z0-9_])do[opr]_v1_(?P<value>[a-f0-9]{64})(?![A-Za-z0-9_])"),
        binario=True,
        entropia=3.0,
        capturar=True,
    ),
    ReglaContenido(
        "shopify-token",
        "shopify_token",
        "critical",
        re.compile(rb"(?<![A-Za-z0-9_])shp(?:at|ca|pa|ss)_(?P<value>[a-fA-F0-9]{32})(?![A-Za-z0-9_])"),
        binario=True,
        entropia=3.0,
        capturar=True,
    ),
    ReglaContenido(
        "azure-storage-key",
        "azure_storage_key",
        "critical",
        re.compile(
            rb"(?<![A-Za-z0-9_])(?:AccountKey|SharedAccessKey)=(?P<value>[A-Za-z0-9+/]{80,90}={0,2})"
            rb"(?![A-Za-z0-9+/=])"
        ),
        entropia=3.5,
    ),
    ReglaContenido(
        "telegram-bot-token",
        "telegram_token",
        "critical",
        re.compile(rb"(?<![0-9A-Za-z_-])\d{8,10}:AA[A-Za-z0-9_-]{33}(?![A-Za-z0-9_-])"),
        binario=True,
        marcar=True,
        capturar=True,
    ),
    ReglaContenido(
        "huggingface-token",
        "huggingface_token",
        "critical",
        re.compile(rb"(?<![A-Za-z0-9_])hf_[A-Za-z0-9]{34,120}(?![A-Za-z0-9_])"),
        binario=True,
        marcar=True,
        capturar=True,
    ),
    ReglaContenido(
        "sendgrid-key",
        "sendgrid_key",
        "critical",
        re.compile(rb"(?<![A-Za-z0-9_.-])SG\.[A-Za-z0-9_-]{16,64}\.[A-Za-z0-9_-]{32,128}(?![A-Za-z0-9_-])"),
        binario=True,
        capturar=True,
    ),
    ReglaContenido(
        "npm-token",
        "npm_token",
        "critical",
        re.compile(rb"(?<![A-Za-z0-9_])npm_[A-Za-z0-9]{36}(?![A-Za-z0-9_])"),
        binario=True,
        marcar=True,
        capturar=True,
    ),
    ReglaContenido(
        "pypi-token",
        "pypi_token",
        "critical",
        re.compile(rb"(?<![A-Za-z0-9_-])pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}(?![A-Za-z0-9_-])"),
        binario=True,
        capturar=True,
    ),
    ReglaContenido(
        "groq-key",
        "groq_key",
        "critical",
        re.compile(rb"(?<![A-Za-z0-9_])gsk_[A-Za-z0-9]{48,120}(?![A-Za-z0-9_])"),
        binario=True,
        marcar=True,
        capturar=True,
    ),
    ReglaContenido(
        "polar-token",
        "polar_token",
        "critical",
        re.compile(rb"(?<![A-Za-z0-9_])polar_(?:oat|pat|sk)_[A-Za-z0-9_]{20,120}(?![A-Za-z0-9_])"),
        binario=True,
        capturar=True,
    ),
    ReglaContenido(
        "connection-password",
        "database_credential",
        "critical",
        re.compile(rb"(?i)(?:" + ESQUEMA_BD + rb"|" + ARTIFACTORY + rb")" + USERINFO),
        entropia=0.0,
        capturar=True,
    ),
    ReglaContenido(
        "frontend-bundle-secret",
        "frontend_bundle_secret",
        "critical",
        re.compile(
            rb"(?<![A-Za-z0-9_.\x60-])"
            + FRONT_SECRETA
            + rb"[\"']?[ \t]*[=:][ \t]*"
            + rb'(?:"(?P<dq>[^"\r\n]+)"|\'(?P<sq>[^\'\r\n]+)\'|(?P<uq>[^\s#"\';,\r\n]+))'
        ),
        entropia=0.0,
    ),
    ReglaContenido(
        "frontend-bundle-secret-ref",
        "frontend_bundle_secret",
        "high",
        re.compile(rb"(?<![A-Za-z0-9_$\x60])(?:import\.meta\.env|process\.env)\." + FRONT_SECRETA),
    ),
    ReglaContenido(
        "slack-token",
        "slack_token",
        "critical",
        re.compile(rb"(?<![A-Za-z0-9])xox[abeoprs]-[A-Za-z0-9-]{10,}"),
        binario=True,
        capturar=True,
    ),
    ReglaContenido(
        "slack-webhook",
        "slack_token",
        "high",
        re.compile(rb"https://hooks\.slack\.com/services/T[A-Za-z0-9_]+/B[A-Za-z0-9_]+/[A-Za-z0-9_]{8,}"),
        binario=True,
    ),
    ReglaContenido(
        "jwt",
        "jwt",
        "high",
        _PATRON_JWT,
        binario=True,
    ),
    # Prefijos cortos y genéricos (SK, key-): sin entropía darían demasiados falsos positivos.
    ReglaContenido(
        "twilio-api-key",
        "twilio_key",
        "high",
        re.compile(rb"(?<![A-Za-z0-9_])SK(?P<value>[0-9a-fA-F]{32})(?![A-Za-z0-9_])"),
        binario=True,
        entropia=3.0,
        capturar=True,
    ),
    ReglaContenido(
        "mailgun-api-key",
        "mailgun_key",
        "high",
        re.compile(rb"(?<![A-Za-z0-9_-])key-(?P<value>[0-9a-f]{32})(?![A-Za-z0-9_-])"),
        binario=True,
        entropia=3.0,
        capturar=True,
    ),
    ReglaContenido(
        "database-header",
        "database",
        "high",
        re.compile(rb"\A(?:SQLite format 3\0|\x00\x01\x00\x00Standard (?:Jet|ACE) DB)"),
        binario=True,
        solo_binario=True,
    ),
    ReglaContenido(
        "assignment-env",
        GENERICA,
        "medium",
        re.compile(
            rb"(?m)^[ \t]*(?:export[ \t]+)?(?![A-Z0-9_]*_"
            + SUFIJOS_NO_SECRETO
            + rb"[ \t]*=)[A-Z0-9_]{0,60}?"
            + PALABRAS
            + rb"[A-Z0-9_]{0,60}[ \t]*=[ \t]*"
            + VALOR_ASIGNACION
            + rb"[ \t\r]*(?:#.*)?$"
        ),
        entropia=ENTROPIA_MINIMA,
    ),
    ReglaContenido(
        "assignment-config",
        GENERICA,
        "medium",
        re.compile(
            rb"(?im)^[ \t]*(?:-[ \t]+)?(?![\w.-]*[_.-]"
            + SUFIJOS_NO_SECRETO
            + rb"[ \t]*[=:])[\w.-]{0,80}?"
            + PALABRAS.replace(b"_?", b"[._-]?")
            + rb"[\w.-]{0,60}[ \t]*[=:][ \t]*"
            + VALOR_ASIGNACION
            + rb"[ \t\r]*(?:#.*)?$"
        ),
        entropia=ENTROPIA_MINIMA,
        solo_config=True,
    ),
    ReglaContenido(
        "assignment-quoted",
        GENERICA,
        "medium",
        re.compile(rb"(?i)" + CLAVE_QUOTED + rb"[ \t]*[:=][ \t]*" + VALOR_QUOTED),
        entropia=ENTROPIA_MINIMA,
    ),
)

DESCRIPCION_CATEGORIA = {
    "mercadopago_access_token": "Token de Mercado Pago (producción o pruebas)",
    "supabase_service_role": "Credencial privilegiada de Supabase",
    "supabase_anon_key": "Clave anónima de Supabase. Revisar las políticas RLS",
    "firebase_web_api_key": "Configuración web de Firebase (pública)",
    "google_maps_api_key": "Llave de Google Maps para navegador (restringir por dominio)",
    "admin_password_browser": "Acceso administrativo en el navegador",
    "ai_key_browser": "Acceso a servicios de IA desde el navegador",
    "baas_privileged": "Configuración privada en el cliente",
    "stripe_webhook": "Secreto de firma de webhook de Stripe",
    "public_sourcemap": "Mapa de fuentes en artefactos web",
    "agent_credential": "Credencial literal en configuración de agente",
    "rls_service_policy_open": "Política de servicio sin restricción de rol",
    "rls_public_read": "Lectura pública en una tabla sensible",
    "rls_public_write": "Escritura pública en una tabla",
    "private_key": "Llave privada",
    "service_account_key": "Llave de cuenta de servicio (Google Cloud)",
    "aws_access_key": "ID de llave de acceso de AWS",
    "aws_secret_key": "Llave secreta de AWS",
    "github_token": "Token de GitHub",
    "anthropic_key": "Llave de Anthropic",
    "stripe_key": "Llave secreta de Stripe",
    "supabase_key": "Token de Supabase",
    "openai_key": "Llave de OpenAI",
    "google_api_key": "Llave de API de Google",
    "google_oauth_secret": "Secreto de cliente OAuth de Google",
    "jfrog_artifactory": "Llave de JFrog Artifactory",
    "gitlab_token": "Token de acceso personal de GitLab",
    "digitalocean_token": "Token de DigitalOcean",
    "shopify_token": "Token de Shopify",
    "azure_storage_key": "Llave de cuenta de Azure Storage",
    "twilio_key": "Llave de API de Twilio",
    "mailgun_key": "Llave de API de Mailgun",
    "telegram_token": "Token de bot de Telegram",
    "huggingface_token": "Token de Hugging Face",
    "sendgrid_key": "Llave de API de SendGrid",
    "npm_token": "Token de acceso de npm",
    "pypi_token": "Token de API de PyPI",
    "groq_key": "Llave de API de Groq",
    "polar_token": "Token de Polar",
    "database_credential": "Contraseña dentro de una cadena de conexión",
    "frontend_bundle_secret": "Secreto expuesto en variables públicas del frontend",
    "slack_token": "Token o webhook de Slack",
    "jwt": "Token JWT",
    GENERICA: "Asignación de contraseña, token o llave",
    "browser_profile": "Datos de un perfil de navegador",
    "key_material": "Llave privada o certificado",
    "credential_file": "Almacén de credenciales",
    "ai_agent_config": "Configuración o sesión de un agente de IA",
    "env_file": "Archivo de entorno (.env)",
    "database": "Base de datos o volcado",
    "archive": "Archivo comprimido",
    "noise": "Archivo que no debería versionarse",
}


def entropia(valor: bytes) -> float:
    """Entropía de Shannon en bits por carácter."""
    if not valor:
        return 0.0
    total = len(valor)
    return -sum(n / total * math.log2(n / total) for n in (valor.count(b) for b in set(valor)))


def _grupo_valor(coincidencia: re.Match[bytes]) -> Union[str, int]:
    for nombre in ("value", "dq", "sq", "uq"):
        if nombre in coincidencia.re.groupindex and coincidencia.start(nombre) >= 0:
            return nombre
    return 0


def parece_aleatorio(valor: bytes, minimo: float) -> bool:
    """Distingue un secreto real de marcadores, rutas o identificadores comunes."""
    if MARCADOR.match(valor) or REFERENCIA.search(valor) or _es_llamada_referencia(valor):
        return False
    valor_entropia = entropia(valor)
    if MARCADOR_AQUI.search(valor) and valor_entropia < 4.2:
        return False
    es_passphrase = (
        minimo > 0
        and len(valor) >= 24
        and valor_entropia >= 3.8
        and bool(PASSPHRASE_SEPARADORES.match(valor))
        and not ACCESO_PREFIJO_COMUN.match(valor)
    )
    if ACCESO_ATRIBUTO.match(valor) and not es_passphrase:
        return False
    if minimo <= 0:
        return True
    if valor_entropia < minimo:
        return False
    if es_passphrase:
        return True
    tiene_letras = bool(re.search(rb"[A-Za-z]", valor))
    tiene_digitos = bool(re.search(rb"[0-9]", valor))
    if tiene_letras and tiene_digitos:
        return True
    tiene_simbolos = bool(re.search(rb"[!@#$%^&*~+=?()]", valor))
    if tiene_letras and tiene_simbolos and valor_entropia >= max(minimo, 3.5):
        return True
    tiene_mayus_minus = bool(re.search(rb"[a-z]", valor) and re.search(rb"[A-Z]", valor))
    return tiene_mayus_minus and len(valor) >= 20 and valor_entropia >= 4.0


def es_config(ruta: str) -> bool:
    nombre = ruta.replace("\\", "/").rsplit("/", 1)[-1].casefold()
    return nombre.endswith(SUFIJOS_CONFIG) or nombre.startswith(".env")


def normalizar_unicode(datos: bytes) -> bytes:
    """Convierte texto Unicode (BOM UTF-8/UTF-16 o UTF-16 sin BOM) a UTF-8 para no perder
    secretos en archivos guardados con otra codificación. Devuelve los bytes sin cambios
    si no detecta Unicode con NULs."""
    if datos.startswith((b"\xff\xfe", b"\xfe\xff")):
        return datos.decode("utf-16", errors="replace").encode("utf-8", "replace")
    if datos.startswith(b"\xef\xbb\xbf"):
        return datos[3:]
    # UTF-16 sin BOM: en texto ASCII los bytes impares (LE) o pares (BE) son NUL.
    muestra = datos[:1024]
    if len(muestra) >= 4 and b"\x00" in muestra:
        if all(muestra[i] == 0 for i in range(1, len(muestra), 2)):
            return datos.decode("utf-16-le", errors="replace").encode("utf-8", "replace")
        if all(muestra[i] == 0 for i in range(0, len(muestra), 2)):
            return datos.decode("utf-16-be", errors="replace").encode("utf-8", "replace")
    return datos


_normalizar_unicode = normalizar_unicode


def es_binario(datos: bytes) -> bool:
    return b"\0" in datos


# Sal aleatoria por ejecución: la huella es estable dentro de un mismo informe, pero costosa de atacar
# por diccionario offline (PBKDF2-HMAC-SHA256) e incorrelacionable entre corridas distintas.
_CLAVE_HUELLA = os.urandom(32)
_ITERACIONES_KDF = 100_000


@lru_cache(maxsize=4096)
def _derivar_kdf(carga: bytes, sal_bytes: bytes) -> str:
    return hashlib.pbkdf2_hmac("sha256", carga, sal_bytes, _ITERACIONES_KDF, dklen=16).hex()[:12]


def huella(valor: bytes) -> str:
    """PBKDF2-HMAC-SHA256 truncado con sal aleatoria por ejecución: reconoce el mismo secreto en varios lugares sin revelarlo."""
    return _derivar_kdf(valor, _CLAVE_HUELLA)


def _id_base(sal: str, secreto: bytes, archivo: str, regla: str) -> str:
    """Identificador estable para el baseline: PBKDF2-HMAC-SHA256 con la sal del baseline sobre secreto + archivo + regla.

    Es determinista con la misma sal (así se reconoce el mismo hallazgo en otra ejecución), encarece ataques de
    diccionario offline y no permite recuperar el secreto. Cada campo va precedido de su longitud para que no haya ambigüedad.
    """
    partes = (secreto, archivo.encode("utf-8", "surrogatepass"), regla.encode("utf-8"))
    carga = b"".join(len(campo).to_bytes(8, "big") + campo for campo in partes)
    return _derivar_kdf(carga, bytes.fromhex(sal))


def _lineas_con_marca(datos: bytes) -> Set[int]:
    """Números de línea (desde 1) donde aparece «sanigit:ignore». Recorre el contenido una sola vez."""
    lineas: Set[int] = set()
    pos = datos.find(MARCA_IGNORAR)
    linea, posicion = 1, 0
    while pos != -1:
        linea += datos.count(b"\n", posicion, pos)
        posicion = pos
        lineas.add(linea)
        pos = datos.find(MARCA_IGNORAR, pos + 1)
    return lineas


def escanear_contenido(datos: bytes, ruta: str = "", sal: Optional[str] = None) -> List[Dict]:
    """Busca secretos en un contenido. Devuelve línea, categoría, gravedad, regla y huella; nunca el valor.

    Con ``sal`` añade ``id``: identificador estable para el baseline (ver ``_id_base``).
    """
    return _escanear(datos, ruta, sal)[0]


def evaluar_contenido(
    datos: bytes,
    ruta: str = "",
    *,
    ruta_base: Optional[str] = None,
    sal: Optional[str] = None,
    ids_baseline: Optional[Set[str]] = None,
    binario: Optional[bool] = None,
    solo_reglas_contenido: bool = False,
    valores_marcados: Optional[Dict[Tuple[Optional[int], str], List[bytes]]] = None,
    todos_valores: Optional[Dict[Tuple[Optional[int], str], List[bytes]]] = None,
) -> Tuple[List[Dict], int, int]:
    """Evalúa un contenido en memoria y devuelve (filas, suprimidos, ignorados_baseline)."""
    if ids_baseline and sal is None:
        raise ValueError("Para usar un baseline hace falta su sal.")
    archivo_id = ruta_base if ruta_base is not None else ruta
    datos_norm = datos if binario else normalizar_unicode(datos)
    es_bin = es_binario(datos_norm) if binario is None else binario
    encontrados: Dict[Tuple[int, str, str], Dict] = {}
    marcados_offset: Dict[Tuple[int, str, str], List[bytes]] = {}
    capturas_offset: Dict[Tuple[int, str, str], List[bytes]] = {}
    for regla, inicio, desde, hasta in _coincidencias(
        datos_norm, ruta, binario_forzado=es_bin, solo_reglas_contenido=solo_reglas_contenido
    ):
        secreto = datos_norm[desde:hasta]
        huella_secreto = huella(secreto)
        clave = (inicio, regla.categoria, huella_secreto)
        previo = encontrados.get(clave)
        if previo is None or ORDEN[regla.gravedad] > ORDEN[previo["gravedad"]]:
            nuevo: Dict = {"regla": regla.id, "gravedad": regla.gravedad, "huella": huella_secreto}
            if sal is not None:
                nuevo["id"] = _id_base(sal, secreto, archivo_id, regla.id)
            encontrados[clave] = nuevo
        if valores_marcados is not None and regla.marcar:
            marcados_offset.setdefault(clave, []).append(secreto)
        if todos_valores is not None and (regla.marcar or regla.capturar):
            capturas_offset.setdefault(clave, []).append(secreto)
    filas: Dict[Tuple[Optional[int], str, str], Dict] = {}
    marcados_fila: Dict[Tuple[Optional[int], str, str], List[bytes]] = {}
    capturas_fila: Dict[Tuple[Optional[int], str, str], List[bytes]] = {}
    linea, posicion = 1, 0
    for (inicio, categoria, huella_secreto), datos_regla in sorted(encontrados.items()):
        linea += datos_norm.count(b"\n", posicion, inicio)
        posicion = inicio
        linea_hallazgo = None if es_bin else linea
        clave_fila = (linea_hallazgo, categoria, huella_secreto)
        previo = filas.get(clave_fila)
        if previo is None or ORDEN[datos_regla["gravedad"]] > ORDEN[previo["gravedad"]]:
            filas[clave_fila] = {"linea": linea_hallazgo, "categoria": categoria, **datos_regla}
        clave_off = (inicio, categoria, huella_secreto)
        if clave_off in marcados_offset:
            marcados_fila.setdefault(clave_fila, []).extend(marcados_offset[clave_off])
        if clave_off in capturas_offset:
            capturas_fila.setdefault(clave_fila, []).extend(capturas_offset[clave_off])
    # En una misma línea, una categoría concreta describe mejor que la genérica, y service_account_key cubre private_key.
    lineas_concretas = {lin for (lin, cat, _) in filas if cat != GENERICA}
    lineas_cuenta_servicio = {lin for (lin, cat, _) in filas if cat == "service_account_key"}
    # «sanigit:ignore» en la línea del hallazgo lo descarta (solo en texto; en binarios no aplica).
    marcadas = set() if es_bin else _lineas_con_marca(datos_norm)
    resultado: List[Dict] = []
    suprimidos = 0
    ignorados = 0
    for clave_fila, fila in filas.items():
        lin, cat, _ = clave_fila
        if cat == GENERICA and lin in lineas_concretas:
            continue
        if cat == "private_key" and lin is not None and lin in lineas_cuenta_servicio:
            continue
        if lin is not None and lin in marcadas:
            suprimidos += 1
            continue
        if ids_baseline and fila.get("id") in ids_baseline:
            ignorados += 1
            continue
        resultado.append(fila)
        if valores_marcados is not None and clave_fila in marcados_fila:
            valores_marcados.setdefault((lin, cat), []).extend(marcados_fila[clave_fila])
        if todos_valores is not None and clave_fila in capturas_fila:
            todos_valores.setdefault((lin, cat), []).extend(capturas_fila[clave_fila])
    return resultado, suprimidos, ignorados


def _escanear(datos: bytes, ruta: str, sal: Optional[str]) -> Tuple[List[Dict], int]:
    """Como escanear_contenido, pero devuelve también cuántos hallazgos suprimió «sanigit:ignore»."""
    filas, suprimidos, _ = evaluar_contenido(datos, ruta, sal=sal)
    return filas, suprimidos


# ---------------------------------------------------------------------------
# Reglas de ruta (Sanigit)
# ---------------------------------------------------------------------------

SUFIJOS_CODIGO = (
    ".py",
    ".pyi",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".vue",
    ".java",
    ".kt",
    ".go",
    ".rs",
    ".rb",
    ".php",
    ".cs",
    ".c",
    ".h",
    ".cpp",
    ".swift",
    ".scala",
    ".sh",
    ".ps1",
    ".md",
    ".rst",
    ".html",
    ".css",
    ".scss",
    ".svg",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
)
SUFIJOS_ANEXOS = ("-journal", "-wal", "-shm")
CARPETAS_RESPALDO = (
    "backup",
    "backups",
    "respaldo",
    "respaldos",
    "dump",
    "dumps",
    "export",
    "exports",
    "extract",
    "extracts",
    "extraccion",
    "extracciones",
    "extracción",
    "volcado",
    "volcados",
)
CARPETAS_NAVEGADOR = (
    "user data",
    "chrome",
    "chromium",
    "brave",
    "edge",
    "vivaldi",
    "opera",
    "profile",
    "profiles",
    "perfil",
    "perfiles",
    "navegador",
    "puppeteer",
    "playwright",
    "selenium",
)


@dataclass(frozen=True)
class ReglaRuta:
    id: str
    categoria: str
    gravedad: str
    tipo: str  # name, suffix, prefix, contains, dir
    valores: Tuple[str, ...]
    mayusculas: bool = False
    excluir_nombres: Tuple[str, ...] = ()
    excluir_sufijos: Tuple[str, ...] = ()
    dentro_de: Tuple[str, ...] = ()


REGLAS_RUTA: Tuple[ReglaRuta, ...] = (
    ReglaRuta(
        "browser-store",
        "browser_profile",
        "critical",
        "name",
        ("Login Data", "Login Data For Account"),
        mayusculas=True,
    ),
    ReglaRuta(
        "browser-store-scoped",
        "browser_profile",
        "critical",
        "name",
        ("Cookies", "Web Data", "History", "Local State"),
        mayusculas=True,
        dentro_de=CARPETAS_NAVEGADOR,
    ),
    ReglaRuta(
        "browser-profile-dir",
        "browser_profile",
        "high",
        "dir",
        ("chrome_debug_profile", "chrome*profile*", "User Data"),
    ),
    ReglaRuta(
        "browser-default-dir",
        "browser_profile",
        "high",
        "dir",
        ("Default",),
        mayusculas=True,
        dentro_de=CARPETAS_NAVEGADOR,
    ),
    ReglaRuta(
        "key-suffix",
        "key_material",
        "critical",
        "suffix",
        (".key", ".pem", ".p12", ".pfx", ".jks", ".keystore"),
        # Certificados públicos y bundles de CA no son material secreto.
        excluir_nombres=("cacert.pem", "ca-bundle.pem", "ca-certificates.pem", "cert.pem", "fullchain.pem", "chain.pem"),
        excluir_sufijos=(".pub.pem", ".crt.pem", "-cert.pem", "_cert.pem", ".cert.pem"),
    ),
    ReglaRuta("ssh-identity", "key_material", "critical", "name", ("id_rsa", "id_ed25519", "id_ecdsa", "id_dsa")),
    ReglaRuta(
        "credential-name",
        "credential_file",
        "high",
        "contains",
        ("vault", "master.key", "service-account", "service_account", "credentials"),
        excluir_sufijos=SUFIJOS_CODIGO,
    ),
    ReglaRuta(
        "ai-mcp-file",
        "ai_agent_config",
        "high",
        "name",
        (".mcp.json", "claude_desktop_config.json", ".claude.json", "settings.local.json"),
    ),
    ReglaRuta(
        "ai-scoped-mcp-or-auth",
        "ai_agent_config",
        "critical",
        "name",
        ("mcp.json", "auth.json", ".credentials.json"),
        dentro_de=(".cursor", ".claude", ".opencode", ".hermes", ".codex", ".continue"),
    ),
    ReglaRuta("agent-local", "ai_agent_config", "high", "name", (".aider.conf.yml", ".aider.chat.history.md")),
    ReglaRuta("env-file", "env_file", "critical", "name", (".env",)),
    ReglaRuta(
        "env-variant",
        "env_file",
        "critical",
        "prefix",
        (".env.",),
        excluir_sufijos=(".example", ".sample", ".template", ".tpl", ".dist", ".defaults"),
    ),
    ReglaRuta("env-suffix", "env_file", "high", "suffix", (".env",), excluir_nombres=(".env",)),
    ReglaRuta(
        "database-file", "database", "high", "suffix", (".sqlite", ".sqlite3", ".db", ".dump", ".bak", ".mdb", ".accdb")
    ),
    ReglaRuta("extract-csv", "database", "medium", "suffix", (".csv",), dentro_de=CARPETAS_RESPALDO),
    ReglaRuta(
        "archive",
        "archive",
        "medium",
        "suffix",
        (".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz", ".zip", ".7z"),
    ),
    ReglaRuta("python-cache-dir", "noise", "low", "dir", ("__pycache__",)),
    ReglaRuta("python-bytecode", "noise", "low", "suffix", (".pyc",)),
)


def _coincide_carpeta(carpeta: str, parte: str) -> bool:
    carpeta_cf = carpeta.casefold()
    parte_cf = parte.casefold()
    if parte_cf.startswith("."):
        return carpeta_cf == parte_cf
    return bool(re.search(r"(?<![A-Za-z0-9])" + re.escape(parte_cf) + r"(?![A-Za-z0-9])", carpeta_cf))


def _aplica(regla: ReglaRuta, nombre: str, carpetas: List[str]) -> bool:
    minusculas = nombre.casefold()
    if minusculas in regla.excluir_nombres or (regla.excluir_sufijos and minusculas.endswith(regla.excluir_sufijos)):
        return False
    if regla.dentro_de and not any(_coincide_carpeta(carpeta, parte) for carpeta in carpetas for parte in regla.dentro_de):
        return False

    def doblar(texto: str) -> str:
        return texto if regla.mayusculas else texto.casefold()

    candidato = doblar(nombre)
    valores = tuple(doblar(valor) for valor in regla.valores)
    if regla.tipo == "name":
        for anexo in SUFIJOS_ANEXOS:  # SQLite deja «Cookies-journal» junto a «Cookies».
            if candidato.endswith(anexo):
                candidato = candidato[: -len(anexo)]
        return candidato in valores
    if regla.tipo == "suffix":
        return candidato.endswith(valores)
    if regla.tipo == "prefix":
        return candidato.startswith(valores)
    if regla.tipo == "contains":
        return any(valor in candidato for valor in valores)
    if regla.tipo == "dir":
        return any(fnmatchcase(doblar(carpeta), valor) for carpeta in carpetas for valor in valores)
    raise ValueError("Tipo de regla desconocido: " + regla.tipo)


def clasificar_ruta(ruta: str) -> List[Dict]:
    """Dice si un archivo es sensible por su nombre o carpeta, sin leerlo. Una fila por categoría."""
    partes = [parte for parte in ruta.replace("\\", "/").split("/") if parte]
    if not partes:
        return []
    nombre, carpetas = partes[-1], partes[:-1]
    if nombre.casefold().endswith(".map") and (
        _SALIDAS_WEB.intersection(p.casefold() for p in carpetas)
        or "/src-tauri/target/release/" in "/" + "/".join(carpetas).casefold() + "/"
    ):
        return [{"regla": "public-sourcemap", "categoria": "public_sourcemap", "gravedad": "medium"}]
    mejor: Dict[str, ReglaRuta] = {}
    for regla in REGLAS_RUTA:
        if _aplica(regla, nombre, carpetas):
            actual = mejor.get(regla.categoria)
            if actual is None or ORDEN[regla.gravedad] > ORDEN[actual.gravedad]:
                mejor[regla.categoria] = regla
    return [
        {"regla": r.id, "categoria": r.categoria, "gravedad": r.gravedad}
        for r in sorted(mejor.values(), key=lambda r: (-ORDEN[r.gravedad], r.categoria))
    ]


def _normalizar_exclusiones(patrones: Optional[List[str]]) -> Tuple[str, ...]:
    """Normaliza patrones de exclusión para que funcionen igual en Windows, macOS y Linux."""
    if not patrones:
        return ()
    normalizados: List[str] = []
    for patron in patrones:
        limpio = patron.strip().replace("\\", "/")
        while limpio.startswith("./"):
            limpio = limpio[2:]
        limpio = limpio.lstrip("/")
        if not limpio:
            continue
        if limpio.endswith("/"):
            limpio += "*"
        variantes = [limpio]
        if "/" not in limpio.rstrip("*"):
            # Sin barra (como en .gitignore): aplica en cualquier nivel, no solo en la raíz.
            variantes.append("*/" + limpio)
        if limpio.startswith("**/"):
            variantes.append(limpio[3:])
            variantes.append("*/" + limpio[3:])
        elif limpio.startswith("*/"):
            variantes.append(limpio[2:])
        for variante in variantes:
            normalizados.append(variante)
            if not variante.endswith("*"):
                normalizados.append(variante + "/*")
    return tuple(dict.fromkeys(normalizados))


def _ruta_excluida(ruta: str, patrones: Tuple[str, ...]) -> bool:
    if not patrones:
        return False
    ruta_posix = ruta.replace("\\", "/").lstrip("/")
    if _SISTEMA_SIN_MAYUSCULAS:
        ruta_posix = ruta_posix.casefold()
        return any(fnmatchcase(ruta_posix, patron.casefold()) for patron in patrones)
    return any(fnmatchcase(ruta_posix, patron) for patron in patrones)


# Windows y macOS usan sistemas de archivos que no distinguen mayúsculas por defecto.
_SISTEMA_SIN_MAYUSCULAS = sys.platform.startswith(("win", "darwin"))


# ---------------------------------------------------------------------------
# Hallazgos e informe
# ---------------------------------------------------------------------------


@dataclass
class Hallazgo:
    gravedad: str
    categoria: str
    regla: str
    archivo: str
    linea: Optional[int] = None
    lugar: str = "actual"  # actual: versión de hoy (disco o HEAD) · historial: solo en commits anteriores
    commit: Optional[str] = None
    autor: Optional[str] = None
    fecha: Optional[str] = None
    huella: Optional[str] = None
    detector: str = "contenido"  # contenido o ruta
    # Identificador estable para el baseline. Es interno: no se exporta en JSON ni CSV.
    ident_base: Optional[str] = field(default=None, repr=False, compare=False)
    _solo_en_head: bool = field(default=False, init=False, repr=False, compare=False)

    @property
    def descripcion(self) -> str:
        return DESCRIPCION_CATEGORIA.get(self.categoria, self.categoria)

    def como_dict(self) -> Dict:
        fila = asdict(self)
        fila.pop("_solo_en_head", None)
        fila.pop("ident_base", None)
        fila["descripcion"] = self.descripcion
        return fila


# Campos internos de Hallazgo que no forman parte del informe exportado.
_CAMPOS_INTERNOS = ("ident_base", "_solo_en_head")


def _publico(hallazgo: "Hallazgo") -> Dict:
    return {k: v for k, v in asdict(hallazgo).items() if k not in _CAMPOS_INTERNOS}


@dataclass
class Informe:
    objetivo: str
    generado: str
    hallazgos: List[Hallazgo] = field(default_factory=list)
    archivos_revisados: int = 0
    versiones_historial: int = 0
    omitidos_grandes: List[str] = field(default_factory=list)
    avisos: List[str] = field(default_factory=list)
    suprimidos: int = 0  # Ocurrencias con marca y contenidos de fixtures verificados.
    fixtures_verificados: int = 0  # Archivos sintéticos sellados por SHA-256 eximidos.
    ignorados_baseline: int = 0  # hallazgos omitidos porque su id figura en el baseline
    entradas_baseline: List[Dict] = field(default_factory=list, repr=False, compare=False)
    _sal: Optional[str] = field(default=None, repr=False, compare=False)
    _limite: int = MAX_MB_POR_DEFECTO * 1024 * 1024
    _paquete_incompleto: bool = False
    _usa_supabase: bool = False
    _hay_rls: bool = False
    _agentes: bool = False
    _fixtures: Dict[str, str] = field(default_factory=dict, repr=False)

    def conteo(self) -> Dict[str, int]:
        cuenta = {g: 0 for g in reversed(GRAVEDADES)}
        for hallazgo in self.hallazgos:
            cuenta[hallazgo.gravedad] += 1
        return cuenta

    def como_dict(self) -> Dict:
        return {
            "herramienta": "sanigit " + VERSION,
            "objetivo": self.objetivo,
            "generado": self.generado,
            "resumen": self.conteo(),
            "archivos_revisados": self.archivos_revisados,
            "versiones_historial": self.versiones_historial,
            "omitidos_por_tamano": self.omitidos_grandes,
            "avisos": self.avisos,
            "suprimidos": self.suprimidos,
            "fixtures_verificados": self.fixtures_verificados,
            "ignorados_baseline": self.ignorados_baseline,
            "hallazgos": [{**_publico(h), "descripcion": h.descripcion} for h in self.hallazgos],
        }


_PARAMETROS_SENSIBLES = re.compile(
    r"(?i)([?&](?:access[_-]?token|auth[_-]?token|refresh[_-]?token|private[_-]?token|"
    r"token|apikey|api[_-]?key|password|passwd|pwd|secret|client[_-]?secret|"
    r"signature|sig|x-amz-signature|x-amz-credential|key|code)=)[^&#\s]+"
)


def ocultar_credenciales_url(texto: str) -> str:
    """Redacta credenciales de una URL antes de mostrarla: usuario:contraseña@ y tokens en la query."""
    # usuario:contraseña@ aunque la contraseña lleve «/» sin codificar; o usuario@ / token@ sin dos puntos.
    texto = re.sub(r"(?i)\b([a-z][a-z0-9+.-]*://)(?:[^\s@/?#:]*:[^\s@]*|[^\s@/?#]+)@", r"\1***@", texto)
    return _PARAMETROS_SENSIBLES.sub(r"\1***", texto)


# ---------------------------------------------------------------------------
# Git
# ---------------------------------------------------------------------------


class FallaGit(RuntimeError):
    pass


def _verificar_git() -> None:
    if shutil.which("git") is None:
        raise FallaGit("No encuentro el comando git. Instálalo y vuelve a intentar.")


# Variables de entorno que git evalúa y que un entorno hostil podría aprovechar para
# ejecutar código arbitrario (p. ej. GIT_SSH_COMMAND, GIT_EXTERNAL_DIFF) o alterar la
# auditoría (GIT_DIR, GIT_INDEX_FILE). Se eliminan antes de invocar cualquier git.
_GIT_ENV_PELIGROSAS = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_EXTERNAL_DIFF",
    "GIT_PAGER",
    "GIT_SSH_COMMAND",
    "SANIGIT_FRASE",
    "GIT_SSH",
    "GIT_PROXY_COMMAND",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "SSH_ASKPASS",
)


def _entorno_git(*, sin_red: bool = True) -> Dict[str, str]:
    entorno = {clave: valor for clave, valor in os.environ.items() if clave not in _GIT_ENV_PELIGROSAS}
    entorno["GIT_TERMINAL_PROMPT"] = "0"
    entorno["GIT_CONFIG_NOSYSTEM"] = "1"
    if sin_red:
        entorno["GIT_NO_LAZY_FETCH"] = "1"
        entorno["GIT_OPTIONAL_LOCKS"] = "0"
    return entorno


def _argumentos_git_local(repo: Path) -> List[str]:
    return [
        "git",
        "--no-replace-objects",
        "-c",
        "core.hooksPath=" + os.devnull,
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.sshCommand=false",
        "-c",
        "core.quotepath=off",
        "-c",
        "protocol.allow=never",
        "-c",
        "log.showSignature=false",
        "-c",
        "core.pager=cat",
        "-c",
        "gpg.program=false",
        "-C",
        str(repo),
    ]


def _git(
    repo: Path, *args: str, entrada: Optional[bytes] = None, aceptados=(0,), indice: Optional[Path] = None
) -> bytes:
    _verificar_git()
    comando = [*_argumentos_git_local(repo), *args]
    entorno = _entorno_git(sin_red=True)
    if indice is not None:
        entorno["GIT_INDEX_FILE"] = str(indice)
    resultado = subprocess.run(
        comando,
        input=entrada,
        capture_output=True,
        check=False,
        env=entorno,
    )
    if resultado.returncode not in aceptados:
        lineas = resultado.stderr.decode("utf-8", "replace").strip().splitlines()
        detalle = ocultar_credenciales_url(lineas[-1]) if lineas else ""
        raise FallaGit(f"git {args[0]} falló ({resultado.returncode}). {detalle}".strip())
    return resultado.stdout


def _terminar_proceso(proceso: subprocess.Popen, completo: bool = False) -> None:
    if not completo and proceso.poll() is None:
        proceso.terminate()
    try:
        proceso.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proceso.kill()
        proceso.wait()


def _drenar_stderr(
    flujo: Optional[BinaryIO], limite: int = 16384
) -> Tuple[Optional[threading.Thread], bytearray]:
    """Consume stderr en segundo plano para evitar deadlocks y conserva los últimos ``limite`` bytes."""
    acumulado = bytearray()
    if flujo is None:
        return None, acumulado

    def consumir() -> None:
        try:
            while True:
                bloque = flujo.read(4096)
                if not bloque:
                    break
                if limite > 0:
                    if len(bloque) >= limite:
                        acumulado[:] = bloque[-limite:]
                    else:
                        acumulado.extend(bloque)
                        exceso = len(acumulado) - limite
                        if exceso > 0:
                            del acumulado[:exceso]
        except OSError:
            pass
        finally:
            try:
                flujo.close()
            except OSError:
                pass

    hilo = threading.Thread(target=consumir, daemon=True)
    hilo.start()
    return hilo, acumulado


def _leer_nul(flujo: BinaryIO) -> Iterator[bytes]:
    """Lee entradas terminadas en byte nulo sin cargar toda la salida en memoria."""
    resto = b""
    while True:
        bloque = flujo.read(65536)
        if not bloque:
            if resto:
                yield resto
            break
        partes = (resto + bloque).split(b"\0")
        resto = partes.pop()
        for parte in partes:
            yield parte


def _hashes_blob_git(datos: bytes) -> Set[str]:
    """Calcula el hash del objeto blob de git (incluyendo variante LF si en disco hay CRLF)."""
    variantes = {datos}
    if b"\r\n" in datos:
        variantes.add(datos.replace(b"\r\n", b"\n"))
    hashes: Set[str] = set()
    for variante in variantes:
        cabecera = f"blob {len(variante)}\0".encode("ascii")
        hashes.add(hashlib.sha1(cabecera + variante).hexdigest())
        hashes.add(hashlib.sha256(cabecera + variante).hexdigest())
    return hashes


def es_repo_git(carpeta: Path) -> bool:
    _verificar_git()
    comando = [*_argumentos_git_local(carpeta), "rev-parse", "--git-dir"]
    entorno = {**_entorno_git(sin_red=True), "LC_MESSAGES": "C", "LANGUAGE": "C"}
    try:
        resultado = subprocess.run(
            comando,
            capture_output=True,
            check=False,
            env=entorno,
        )
    except OSError as error:
        raise FallaGit(f"No pude ejecutar git rev-parse: {error.strerror or error}") from error
    if resultado.returncode == 0:
        return resultado.stdout.strip() != b""
    stderr_texto = resultado.stderr.decode("utf-8", "replace")
    if "not a git repository" in stderr_texto.casefold():
        return False
    lineas = stderr_texto.strip().splitlines()
    detalle = ocultar_credenciales_url(lineas[-1]) if lineas else ""
    raise FallaGit(f"git rev-parse falló ({resultado.returncode}). {detalle}".strip())


def _contexto_repo_local(carpeta: Path) -> Tuple[bool, Path, str]:
    """Devuelve (es_bare, raiz_para_gitignore, prefijo_subcarpeta)."""
    es_bare = _git(carpeta, "rev-parse", "--is-bare-repository").strip() == b"true"
    if es_bare:
        return True, carpeta, ""
    salida_raiz = _git(carpeta, "rev-parse", "--show-toplevel").decode("utf-8", "replace").strip()
    if not salida_raiz:
        return True, carpeta, ""
    raiz = Path(salida_raiz).resolve()
    carpeta_resuelta = carpeta.resolve()
    try:
        relativa = carpeta_resuelta.relative_to(raiz).as_posix()
    except ValueError:
        relativa = "."
    prefijo = "" if relativa in ("", ".") else relativa.rstrip("/") + "/"
    return False, raiz, prefijo


def _recortar_prefijo(ruta: str, prefijo: str) -> Optional[str]:
    if not prefijo:
        return ruta
    return ruta[len(prefijo) :] if ruta.startswith(prefijo) else None


def es_url(objetivo: str) -> bool:
    return bool(re.match(r"(?i)^(?:https?|ssh|git|file)://|^[A-Za-z0-9_][\w.-]*@[A-Za-z0-9_][\w.-]*:.", objetivo))


def clonar(url: str, destino: Path) -> Path:
    """Clona sin checkout (solo objetos) para revisar todas las ramas. Usa las credenciales que ya tenga git."""
    _verificar_git()
    print(f"Clonando {ocultar_credenciales_url(url)} ...", file=sys.stderr)
    comando = [
        "git",
        "-c",
        "core.hooksPath=" + os.devnull,
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.sshCommand=ssh -o BatchMode=yes",
        "-c",
        "protocol.ext.allow=never",
        "clone",
        "--bare",
        "--quiet",
        "--",
        url,
        str(destino),
    ]
    try:
        resultado = subprocess.run(
            comando,
            capture_output=True,
            check=False,
            timeout=180,
            env=_entorno_git(sin_red=False),
        )
    except subprocess.TimeoutExpired as error:
        raise FallaGit("El clon tardó demasiado (timeout de 180 s).") from error
    if resultado.returncode != 0:
        detalle = ocultar_credenciales_url(resultado.stderr.decode("utf-8", "replace").strip())
        raise FallaGit("No pude clonar el repositorio. " + detalle)
    return destino


def _leer_blobs(repo: Path, ids: List[str]) -> Iterator[Tuple[str, bytes]]:
    """Entrega (id, contenido) leyendo los objetos de git en un solo proceso aislado."""
    if not ids:
        return
    _verificar_git()
    proceso = subprocess.Popen(
        [*_argumentos_git_local(repo), "cat-file", "--batch"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=_entorno_git(sin_red=True),
    )

    def escribir() -> None:
        try:
            assert proceso.stdin is not None
            for objeto in ids:
                proceso.stdin.write(objeto.encode("ascii") + b"\n")
            proceso.stdin.close()
        except (BrokenPipeError, OSError):
            pass

    hilo = threading.Thread(target=escribir, daemon=True)
    hilo.start()
    salida = proceso.stdout
    assert salida is not None
    completo = False
    try:
        for objeto in ids:
            cabecera = salida.readline().split()
            if len(cabecera) != 3 or cabecera[:2] != [objeto.encode("ascii"), b"blob"] or not cabecera[2].isdigit():
                raise FallaGit("Git no pudo entregar el objeto solicitado. Auditoría incompleta.")
            tamano = int(cabecera[2])
            contenido = salida.read(tamano)
            if len(contenido) != tamano or salida.read(1) != b"\n":
                raise FallaGit("Git entregó un objeto incompleto.")
            yield objeto, contenido
        completo = True
    finally:
        salida.close()
        _terminar_proceso(proceso, completo=completo)
        hilo.join(timeout=5)
        if proceso.stdin and not proceso.stdin.closed:
            proceso.stdin.close()
    if proceso.returncode != 0:
        raise FallaGit(f"git cat-file falló ({proceso.returncode}). Auditoría incompleta.")


def _arbol_head(repo: Path, prefijo: str = "") -> Dict[str, str]:
    """{ruta: id del blob} de la versión confirmada actual (HEAD)."""
    if not _git(repo, "rev-parse", "--verify", "--quiet", "HEAD", aceptados=(0, 1)).strip():
        return {}  # HEAD aún no existe (repositorio sin commits).
    salida = _git(repo, "ls-tree", "-r", "-z", "--full-tree", "HEAD")
    arbol: Dict[str, str] = {}
    for entrada in salida.split(b"\0"):
        if not entrada:
            continue
        meta, _, ruta = entrada.partition(b"\t")
        partes_meta = meta.split()
        if len(partes_meta) != 3:
            continue
        modo, tipo, objeto = partes_meta
        if tipo == b"blob" and modo in (b"100644", b"100755"):
            ruta_rel = _recortar_prefijo(ruta.decode("utf-8", "replace"), prefijo)
            if ruta_rel is not None:
                arbol[ruta_rel] = objeto.decode("ascii", "replace")
    return arbol


def _tamanos_blobs_historial(repo: Path) -> Dict[str, int]:
    """Obtiene {id del blob: tamaño} de todos los objetos alcanzables en flujo continuo."""
    _verificar_git()
    rev_list = subprocess.Popen(
        [*_argumentos_git_local(repo), "rev-list", "--objects", "--all", "--no-object-names"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=_entorno_git(sin_red=True),
    )
    cat_file = subprocess.Popen(
        [*_argumentos_git_local(repo), "cat-file", "--batch-check=%(objectname) %(objecttype) %(objectsize)"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=_entorno_git(sin_red=True),
    )

    hilo_err_rev, err_rev = _drenar_stderr(rev_list.stderr)
    hilo_err_cat, err_cat = _drenar_stderr(cat_file.stderr)

    def bombear() -> None:
        try:
            assert rev_list.stdout is not None and cat_file.stdin is not None
            shutil.copyfileobj(rev_list.stdout, cat_file.stdin, 65536)
        except (BrokenPipeError, OSError):
            pass
        finally:
            for tuberia in (rev_list.stdout, cat_file.stdin):
                try:
                    if tuberia:
                        tuberia.close()
                except OSError:
                    pass

    hilo = threading.Thread(target=bombear, daemon=True)
    hilo.start()
    blobs: Dict[str, int] = {}
    completo = False
    try:
        assert cat_file.stdout is not None
        for linea in cat_file.stdout:
            partes = linea.split()
            if len(partes) != 3 or not partes[2].isdigit():
                raise FallaGit("No pude comprobar un objeto del historial.")
            if partes[1] == b"blob":
                blobs[partes[0].decode("ascii", "replace")] = int(partes[2])
        completo = True
    finally:
        if cat_file.stdout:
            cat_file.stdout.close()
        _terminar_proceso(cat_file, completo=completo)
        _terminar_proceso(rev_list, completo=completo)
        hilo.join(timeout=5)
        if hilo_err_rev:
            hilo_err_rev.join(timeout=5)
        if hilo_err_cat:
            hilo_err_cat.join(timeout=5)
    if rev_list.returncode != 0:
        lineas = bytes(err_rev).decode("utf-8", "replace").strip().splitlines()
        detalle = ocultar_credenciales_url(lineas[-1]) if lineas else ""
        raise FallaGit(f"git rev-list falló ({rev_list.returncode}). {detalle}".strip())
    if cat_file.returncode != 0:
        lineas = bytes(err_cat).decode("utf-8", "replace").strip().splitlines()
        detalle = ocultar_credenciales_url(lineas[-1]) if lineas else ""
        raise FallaGit(f"git cat-file falló ({cat_file.returncode}). {detalle}".strip())
    return blobs


@dataclass
class _IndiceHistorial:
    tamanos: Dict[str, int]
    rutas_por_blob: Dict[str, Set[str]]
    primer_commit_blob: Dict[str, Tuple[Optional[str], Optional[str], Optional[str]]]
    primer_commit_blob_ruta: Dict[Tuple[str, str], Tuple[Optional[str], Optional[str], Optional[str]]]
    orden_antiguedad_blob: Dict[str, int]
    primer_commit_ruta: Dict[str, Tuple[Optional[str], Optional[str], Optional[str]]]


def _indexar_historial(repo: Path, prefijo: str = "") -> _IndiceHistorial:
    """Recorre el historial en un solo proceso en streaming para mapear blobs, rutas y commits."""
    blobs = _tamanos_blobs_historial(repo)
    if not blobs:
        return _IndiceHistorial({}, {}, {}, {}, {}, {})

    proceso = subprocess.Popen(
        [
            *_argumentos_git_local(repo),
            "log",
            "--all",
            "--format=%x00COMMIT%x1f%h%x1f%an%x1f%ad%x00",
            "--date=short",
            "--raw",
            "--no-abbrev",
            "--no-renames",
            "-m",
            "--root",
            "-z",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=_entorno_git(sin_red=True),
    )
    hilo_err_log, err_log = _drenar_stderr(proceso.stderr)
    rutas_por_blob: Dict[str, Set[str]] = {}
    primer_commit_blob: Dict[str, Tuple[Optional[str], Optional[str], Optional[str]]] = {}
    primer_commit_blob_ruta: Dict[Tuple[str, str], Tuple[Optional[str], Optional[str], Optional[str]]] = {}
    orden_antiguedad_blob: Dict[str, int] = {}
    primer_commit_ruta: Dict[str, Tuple[Optional[str], Optional[str], Optional[str]]] = {}
    commit_actual: Tuple[Optional[str], Optional[str], Optional[str]] = (None, None, None)
    indice_commit = 0
    completo = False
    try:
        assert proceso.stdout is not None
        tokens = _leer_nul(proceso.stdout)
        for trozo in tokens:
            meta = trozo.lstrip(b"\r\n")
            if not meta:
                continue
            if meta.startswith(b"COMMIT\x1f"):
                partes = meta.decode("utf-8", "replace").split("\x1f", 3)
                if len(partes) == 4:
                    commit_actual = (partes[1], partes[2], partes[3])
                    indice_commit += 1
            elif meta.startswith(b":"):
                ruta_bytes = next(tokens, None)
                if ruta_bytes is None:
                    break
                campos = meta.split()
                if len(campos) < 5:
                    continue
                nuevo = campos[3].decode("ascii", "replace")
                estado = campos[4]
                if estado.startswith((b"R", b"C")):
                    destino_bytes = next(tokens, None)
                    if destino_bytes is not None:
                        ruta_bytes = destino_bytes
                ruta_rel = _recortar_prefijo(ruta_bytes.decode("utf-8", "replace"), prefijo)
                if ruta_rel is None:
                    continue
                if nuevo in blobs:
                    rutas_por_blob.setdefault(nuevo, set()).add(ruta_rel)
                    primer_commit_blob[nuevo] = commit_actual
                    primer_commit_blob_ruta[(nuevo, ruta_rel)] = commit_actual
                    orden_antiguedad_blob[nuevo] = indice_commit
                if estado.startswith(b"A") and clasificar_ruta(ruta_rel):
                    primer_commit_ruta[ruta_rel] = commit_actual
        completo = True
    finally:
        if proceso.stdout:
            proceso.stdout.close()
        _terminar_proceso(proceso, completo=completo)
        if hilo_err_log:
            hilo_err_log.join(timeout=5)
    if proceso.returncode != 0:
        lineas = bytes(err_log).decode("utf-8", "replace").strip().splitlines()
        detalle = ocultar_credenciales_url(lineas[-1]) if lineas else ""
        raise FallaGit(f"git log falló ({proceso.returncode}). {detalle}".strip())

    if prefijo:
        tamanos_filtrados = {obj: blobs[obj] for obj in rutas_por_blob}
        rutas_completas = rutas_por_blob
    else:
        tamanos_filtrados = blobs
        rutas_completas = {obj: rutas_por_blob.get(obj, {"(ruta desconocida)"}) for obj in blobs}

    return _IndiceHistorial(
        tamanos=tamanos_filtrados,
        rutas_por_blob=rutas_completas,
        primer_commit_blob=primer_commit_blob,
        primer_commit_blob_ruta=primer_commit_blob_ruta,
        orden_antiguedad_blob=orden_antiguedad_blob,
        primer_commit_ruta=primer_commit_ruta,
    )


def _primer_commit(repo: Path, objeto: str) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """Respaldo para objetos sin entrada en git log (p. ej. etiqueta directa a un blob)."""
    try:
        salida = _git(
            repo, "log", "--all", "--reverse", "--format=%h%x1f%an%x1f%ad", "--date=short", "--find-object=" + objeto
        ).decode("utf-8", "replace")
    except FallaGit:
        return None, None, None
    primera = salida.splitlines()[0] if salida.strip() else ""
    partes = primera.split("\x1f")
    if len(partes) != 3:
        return None, None, None
    return partes[0], partes[1], partes[2]


# ---------------------------------------------------------------------------
# Auditorías
# ---------------------------------------------------------------------------


def _ruta_bytes_a_texto(ruta: bytes) -> str:
    """Ruta de git (bytes) a str sin perder bytes no UTF-8, para poder abrirla en disco o pedirla a git."""
    return ruta.decode("utf-8", "surrogateescape")


def _ruta_visible(ruta: str) -> str:
    """Forma imprimible (y comparable con HEAD/historial) de una ruta que puede traer bytes no UTF-8."""
    return ruta.encode("utf-8", "surrogateescape").decode("utf-8", "replace")


def _es_paquete_zip(datos: Optional[bytes]) -> bool:
    return bool(datos) and datos[:4] in (b"PK\x03\x04", b"PK\x05\x06")


def _es_tar_por_firma(datos: Optional[bytes], ruta: str = "") -> bool:
    return bool(datos) and not ruta.casefold().endswith(".key") and len(datos) >= 262 and datos[257:262] == b"ustar"


def evaluar_ruta(
    ruta: str,
    datos: Optional[bytes] = None,
    *,
    ruta_base: Optional[str] = None,
    hallazgos_contenido: Optional[List[Dict]] = None,
    sal: Optional[str] = None,
    ids_baseline: Optional[Set[str]] = None,
) -> Tuple[List[Dict], int]:
    """Evalúa reglas de ruta sobre un archivo o miembro y aplica calibración de .key y .env."""
    if ids_baseline and sal is None:
        raise ValueError("Para usar un baseline hace falta su sal.")
    archivo_id = ruta_base if ruta_base is not None else ruta
    candidatas: List[Dict] = []
    for f in clasificar_ruta(ruta):
        # Un «.key» que es un ZIP es una presentación de Keynote, no una llave privada.
        if f["regla"] == "key-suffix" and ruta.casefold().endswith(".key") and _es_paquete_zip(datos):
            continue
        candidatas.append(dict(f))
    if candidatas and datos is not None and all(f["categoria"] == "env_file" for f in candidatas):
        datos_norm = normalizar_unicode(datos)
        if not es_binario(datos_norm):
            contenido_ref = (
                escanear_contenido(datos_norm, ruta) if hallazgos_contenido is None else hallazgos_contenido
            )
            if not any((item.get("gravedad") if isinstance(item, dict) else item.gravedad) in ("critical", "high")
                       for item in contenido_ref):
                for f in candidatas:
                    f["gravedad"] = "medium"
    filas: List[Dict] = []
    ignorados = 0
    for f in candidatas:
        if sal is not None:
            f["id"] = _id_base(sal, b"", archivo_id, f["regla"])
        if ids_baseline and f.get("id") in ids_baseline:
            ignorados += 1
            continue
        filas.append(f)
    return filas, ignorados


def evaluar_archivo(
    datos: Optional[bytes],
    ruta: str,
    *,
    ruta_base: Optional[str] = None,
    sal: Optional[str] = None,
    ids_baseline: Optional[Set[str]] = None,
    fixtures: Optional[Dict[str, str]] = None,
    todos_valores: Optional[Dict[Tuple[Optional[int], str], List[bytes]]] = None,
) -> Dict:
    """API pública en proceso para evaluar ruta y contenido de un archivo o miembro de paquete."""
    archivo_id = ruta_base if ruta_base is not None else ruta
    if datos is None:
        filas_ruta, ign_ruta = evaluar_ruta(
            ruta, None, ruta_base=archivo_id, sal=sal, ids_baseline=ids_baseline
        )
        return {
            "ruta": filas_ruta,
            "contenido": [],
            "es_binario": False,
            "reconocido_binario": False,
            "suprimidos": 0,
            "ignorados_baseline": ign_ruta,
        }
    if fixtures and archivo_id in fixtures and hashlib.sha256(datos).hexdigest() == fixtures[archivo_id]:
        es_bin_fix = es_binario(normalizar_unicode(datos))
        return {
            "ruta": [],
            "contenido": [],
            "es_binario": es_bin_fix,
            "reconocido_binario": es_bin_fix,
            "suprimidos": 1,
            "ignorados_baseline": 0,
        }
    datos_norm = normalizar_unicode(datos)
    es_bin = es_binario(datos_norm)
    # Evaluamos primero sin filtrar baseline para calibrar .env de forma idéntica con y sin baseline.
    capturas_crudas: Optional[Dict[Tuple[Optional[int], str], List[bytes]]] = (
        {} if todos_valores is not None else None
    )
    todos_cont, suprimidos, _ = evaluar_contenido(
        datos_norm,
        ruta,
        ruta_base=archivo_id,
        sal=sal,
        ids_baseline=None,
        binario=es_bin,
        todos_valores=capturas_crudas,
    )
    filas_ruta, ign_ruta = evaluar_ruta(
        ruta,
        datos,
        ruta_base=archivo_id,
        hallazgos_contenido=todos_cont,
        sal=sal,
        ids_baseline=ids_baseline,
    )
    if ids_baseline:
        filas_cont = [f for f in todos_cont if f.get("id") not in ids_baseline]
        ign_cont = len(todos_cont) - len(filas_cont)
        if todos_valores is not None and capturas_crudas:
            activos = {(f["linea"], f["categoria"]) for f in filas_cont}
            for clave_cap, lista_cap in capturas_crudas.items():
                if clave_cap in activos:
                    todos_valores.setdefault(clave_cap, []).extend(lista_cap)
    else:
        filas_cont = todos_cont
        ign_cont = 0
        if todos_valores is not None and capturas_crudas:
            for clave_cap, lista_cap in capturas_crudas.items():
                todos_valores.setdefault(clave_cap, []).extend(lista_cap)
    return {
        "ruta": filas_ruta,
        "contenido": filas_cont,
        "es_binario": es_bin,
        "reconocido_binario": bool(es_bin and todos_cont),
        "suprimidos": suprimidos,
        "ignorados_baseline": ign_ruta + ign_cont,
    }


def _hallazgos_de_ruta(
    ruta: str,
    lugar: str,
    commit: Optional[str] = None,
    datos: Optional[bytes] = None,
    *,
    hallazgos_contenido: Optional[Union[List[Dict], List[Hallazgo]]] = None,
    fixtures: Optional[Dict[str, str]] = None,
) -> List[Hallazgo]:
    if datos is not None and fixtures and ruta in fixtures and hashlib.sha256(datos).hexdigest() == fixtures[ruta]:
        return []
    filas, _ = evaluar_ruta(ruta, datos, hallazgos_contenido=hallazgos_contenido)  # type: ignore[arg-type]
    return [
        Hallazgo(f["gravedad"], f["categoria"], f["regla"], ruta, lugar=lugar, commit=commit, detector="ruta")
        for f in filas
    ]


_TAR = (".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz")
_MAX_MIEMBROS = 256
_MAX_DESCOMPRIMIDO = 20 * 1024 * 1024


def _tar_acotado(datos: bytes) -> bytes:
    # Acotar también los encabezados extendidos antes de permitir que tarfile los interprete.
    if datos.startswith(b"\x1f\x8b"):
        lector = zlib.decompressobj(31)
        plano = lector.decompress(datos, _MAX_DESCOMPRIMIDO + 1)
    elif datos.startswith((b"BZh", b"\xfd7zXZ\x00")):
        lector = (bz2.BZ2Decompressor() if datos.startswith(b"BZh")
                  else lzma.LZMADecompressor(memlimit=64 * 1024 * 1024))
        plano = lector.decompress(datos, max_length=_MAX_DESCOMPRIMIDO + 1)
    else:
        plano, lector = datos, None
    if lector and (not lector.eof or lector.unused_data.strip(b"\0")):
        raise ValueError
    if len(plano) > _MAX_DESCOMPRIMIDO or not plano.endswith(b"\0" * 1024):
        raise ValueError
    return plano


def _miembros(datos: bytes, zip_: bool, limite: int):
    total = 0
    if zip_:
        # zipfile materializa el directorio central al abrir.
        if datos.count(b"PK\x01\x02") > _MAX_MIEMBROS:
            raise ValueError
        paquete = zipfile.ZipFile(io.BytesIO(datos))
    else:
        paquete = tarfile.open(fileobj=io.BytesIO(_tar_acotado(datos)), mode="r:", errorlevel=2)
    with paquete:
        entradas = paquete.infolist() if zip_ else paquete
        for indice, info in enumerate(entradas):
            if indice >= _MAX_MIEMBROS:
                raise ValueError
            if zip_:
                nombre, tam = info.orig_filename, info.file_size
                tipo = stat.S_IFMT(info.external_attr >> 16)
                if info.is_dir() and not tam and tipo in (0, stat.S_IFDIR):
                    continue
                valido = (tipo in (0, stat.S_IFREG) and not info.flag_bits & 1
                          and info.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED))
            else:
                nombre, tam = info.name, info.size
                if info.isdir() and not tam:
                    continue
                valido = info.isreg() and not info.issparse()
            partes = nombre.replace("\\", "/").split("/")
            if (not valido or not 0 <= tam <= limite or not partes[0] or ".." in partes
                    or ":" in partes[0] or "\0" in nombre or len(nombre) > 1024):
                yield None, None
                continue
            total += tam
            if total > _MAX_DESCOMPRIMIDO:
                raise ValueError
            with (paquete.open(info) if zip_ else paquete.extractfile(info)) as archivo:
                contenido = archivo.read(tam + 1)
            if len(contenido) != tam:
                raise ValueError
            yield "/".join(partes), contenido


def _inspeccionar_paquete(informe, datos, ruta, lugar, commit):
    resultado = []
    parcial = False
    es_zip = ruta.lower().endswith(".zip") or (_es_paquete_zip(datos) and not ruta.lower().endswith(_TAR))
    try:
        for nombre, contenido in _miembros(datos, es_zip, informe._limite):
            if nombre is None:
                parcial = True
                continue
            interior = ruta + "!/" + nombre
            hallazgos_miembro = _hallazgos_de_contenido(informe, contenido, interior, lugar, commit, interior=True)
            for h in _hallazgos_de_ruta(nombre, lugar, commit, contenido, hallazgos_contenido=hallazgos_miembro):
                h.archivo = interior
                resultado.append(h)
                if h.categoria == "archive":
                    parcial = True
            resultado.extend(hallazgos_miembro)
    except (OSError, EOFError, ValueError, OverflowError, RuntimeError, NotImplementedError,
            struct.error, zipfile.BadZipFile, tarfile.TarError, zlib.error, lzma.LZMAError, RecursionError):
        parcial = True
        # Un archivo dañado o con extensión incorrecta aún puede contener texto sensible.
        resultado.extend(_hallazgos_de_contenido(informe, datos, ruta, lugar, commit, interior=True))
    if parcial:
        informe.avisos.append("Inspección de comprimido incompleta: " + ruta)
        informe._paquete_incompleto = True
    return resultado



def _hallazgos_de_contenido(
    informe: Informe, datos: bytes, ruta: str, lugar: str, commit: Optional[str] = None, *, interior=False
) -> List[Hallazgo]:
    if ruta in informe._fixtures and hashlib.sha256(datos).hexdigest() == informe._fixtures[ruta]:
        informe.suprimidos += 1
        informe.fixtures_verificados += 1
        return []
    if not interior and (ruta.lower().endswith((".zip",) + _TAR) or _es_tar_por_firma(datos, ruta)):
        return _inspeccionar_paquete(informe, datos, ruta, lugar, commit)
    if lugar == "actual" and not interior:
        nombre = ruta.lower().split("/")[-1]
        informe._agentes |= nombre in _AGENTES
        informe._usa_supabase |= "supabase" in ruta.lower().split("/")[:-1]
        if nombre in ("package.json", "pyproject.toml", "deno.json", "deno.jsonc", "import_map.json", "pipfile",
                      "pubspec.yaml", "go.mod", "cargo.toml", "gemfile", "composer.json") or fnmatchcase(nombre, "requirements*.txt"):
            informe._usa_supabase |= bool(re.search(rb"(?i)(?:@supabase/|\bsupabase\b|supabase_flutter)", datos))
        if nombre.endswith(".sql"):
            sql = _sql_sin_comentarios(_normalizar_unicode(datos))
            informe._hay_rls |= bool(_POLITICA.search(sql) or re.search(rb"(?i)\benable\s+row\s+level\s+security\b", sql))
    filas, suprimidos = _escanear(datos, ruta, informe._sal)
    informe.suprimidos += suprimidos
    return [
        Hallazgo(
            f["gravedad"],
            f["categoria"],
            f["regla"],
            ruta,
            linea=f["linea"],
            lugar=lugar,
            commit=commit,
            huella=f["huella"],
            ident_base=f.get("id"),
        )
        for f in filas
    ]


def _archivos_de_carpeta(carpeta: Path) -> Iterator[str]:
    def propagar(error: OSError) -> None:
        raise error

    for raiz, carpetas, archivos in os.walk(carpeta, onerror=propagar):
        carpetas[:] = [c for c in carpetas if c not in CARPETAS_OMITIDAS]
        for nombre in archivos:
            yield Path(raiz, nombre).relative_to(carpeta).as_posix()


def _registrar_omitido_grande(informe: Informe, etiqueta: str) -> None:
    if etiqueta not in informe.omitidos_grandes:
        informe.omitidos_grandes.append(etiqueta)


def auditar_carpeta(
    carpeta: Path,
    informe: Informe,
    max_bytes: int,
    patrones_excluir: Tuple[str, ...] = (),
    usar_git: bool = False,
    hashes_por_ruta: Optional[Dict[str, Set[str]]] = None,
) -> Tuple[Set[str], Set[str]]:
    """Revisa los archivos de hoy en disco y devuelve (rutas_revisadas, hashes_blobs_revisados)."""
    if usar_git:
        salida = _git(carpeta, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
        # Los artefactos de publicación suelen estar ignorados por Git.
        ignorados = _git(carpeta, "ls-files", "-z", "--others", "--ignored", "--exclude-standard",
                         "--", ":(glob)**/src-tauri/target/release/**", *[":(glob)**/" + d + "/**" for d in sorted(_SALIDAS_WEB)])
        rutas = {_ruta_bytes_a_texto(r) for r in salida.split(b"\0") if r}
        for raw in ignorados.split(b"\0"):
            if raw:
                nombre = _ruta_bytes_a_texto(raw)
                if not CARPETAS_OMITIDAS.intersection(nombre.split("/")[:-1]):
                    rutas.add(nombre)
        rutas_fs = sorted(rutas)
    else:
        rutas_fs = sorted(_archivos_de_carpeta(carpeta))
    rutas_revisadas: Set[str] = set()
    blobs_revisados: Set[str] = set()
    for ruta_fs in rutas_fs:
        # ruta_fs abre el archivo (conserva bytes no UTF-8); ruta es la forma imprimible del informe.
        ruta = _ruta_visible(ruta_fs)
        if ruta != ruta_fs:
            informe.avisos.append(f"Nombre de archivo no UTF-8 (se muestra aproximado): {ruta}")
        if _ruta_excluida(ruta, patrones_excluir):
            continue
        archivo = carpeta / ruta_fs
        if any(p.is_symlink() for p in archivo.parents if p != carpeta and carpeta in p.parents):
            raise FallaGit("La ruta atraviesa un enlace simbólico.")
        try:
            estado = archivo.lstat()
        except (FileNotFoundError, NotADirectoryError):
            # ls-files incluye rutas borradas localmente. Se revisan después en HEAD.
            if usar_git:
                continue
            raise
        if not stat.S_ISREG(estado.st_mode):
            continue
        rutas_revisadas.add(ruta)
        if estado.st_size > max_bytes:
            _registrar_omitido_grande(informe, ruta)
            informe.hallazgos.extend(_hallazgos_de_ruta(ruta, "actual"))
            continue
        datos = archivo.read_bytes()
        informe.archivos_revisados += 1
        hashes_archivo = _hashes_blob_git(datos)
        blobs_revisados.update(hashes_archivo)
        if hashes_por_ruta is not None:
            hashes_por_ruta[ruta] = hashes_archivo
        hallazgos_cont = _hallazgos_de_contenido(informe, datos, ruta, "actual")
        informe.hallazgos.extend(
            _hallazgos_de_ruta(ruta, "actual", datos=datos, hallazgos_contenido=hallazgos_cont, fixtures=informe._fixtures)
        )
        informe.hallazgos.extend(hallazgos_cont)
    return rutas_revisadas, blobs_revisados


def auditar_diferencias_head(
    repo: Path,
    informe: Informe,
    max_bytes: int,
    rutas_disco: Set[str],
    blobs_disco: Set[str],
    patrones_excluir: Tuple[str, ...] = (),
    prefijo: str = "",
    hashes_por_ruta: Optional[Dict[str, Set[str]]] = None,
) -> Tuple[Set[str], Set[str]]:
    """Cruza los hallazgos en disco contra HEAD y revisa archivos/versiones confirmadas modificadas o borradas."""
    arbol = _arbol_head(repo, prefijo=prefijo)
    rutas_cubiertas = set(rutas_disco)
    blobs_cubiertos = set(blobs_disco)
    if not arbol:
        return rutas_cubiertas, blobs_cubiertos

    hallazgos_ruta_disco = {}
    for hallazgo in informe.hallazgos:
        if hallazgo.lugar != "actual" or hallazgo.archivo not in arbol:
            continue
        objeto_head = arbol[hallazgo.archivo]
        hashes = hashes_por_ruta.get(hallazgo.archivo, ()) if hashes_por_ruta is not None else blobs_disco
        if hallazgo.detector == "ruta":
            hallazgos_ruta_disco[hallazgo.archivo, hallazgo.regla] = hallazgo
        if objeto_head in hashes:
            hallazgo.commit = "HEAD"

    def revisar_ruta_head(ruta: str, datos: Optional[bytes], hallazgos_cont: Optional[List[Hallazgo]] = None) -> None:
        for h in _hallazgos_de_ruta(
            ruta, "actual", commit="HEAD", datos=datos, hallazgos_contenido=hallazgos_cont, fixtures=informe._fixtures
        ):
            en_disco = hallazgos_ruta_disco.get((ruta, h.regla))
            if en_disco:
                en_disco.commit = "HEAD"
            else:
                h._solo_en_head = True
                informe.hallazgos.append(h)

    pendientes_por_objeto: Dict[str, List[str]] = {}
    rutas_borradas_disco: Set[str] = set()
    for ruta, objeto in sorted(arbol.items()):
        if _ruta_excluida(ruta, patrones_excluir):
            continue
        if ruta not in rutas_disco:
            rutas_borradas_disco.add(ruta)
        rutas_cubiertas.add(ruta)
        coincide_en_disco = (
            objeto in hashes_por_ruta.get(ruta, ()) if hashes_por_ruta is not None else objeto in blobs_disco
        )
        if coincide_en_disco:
            blobs_cubiertos.add(objeto)
        else:
            pendientes_por_objeto.setdefault(objeto, []).append(ruta)

    if not pendientes_por_objeto:
        return rutas_cubiertas, blobs_cubiertos

    grandes = {
        objeto for objeto, tamano in _tamanos(repo, list(pendientes_por_objeto)).items() if tamano > max_bytes
    }
    a_leer: Dict[str, List[str]] = {}
    for objeto, rutas in pendientes_por_objeto.items():
        blobs_cubiertos.add(objeto)
        if objeto in grandes:
            for ruta in rutas:
                revisar_ruta_head(ruta, None)
                etiqueta = ruta if ruta in rutas_borradas_disco else f"{ruta} (HEAD)"
                _registrar_omitido_grande(informe, etiqueta)
        else:
            a_leer[objeto] = rutas

    hallazgos_disco_por_clave: Dict[Tuple[str, str, Optional[str]], List[Hallazgo]] = {}
    for hallazgo in informe.hallazgos:
        if hallazgo.detector == "contenido" and hallazgo.lugar == "actual":
            clave = (hallazgo.archivo, hallazgo.categoria, hallazgo.huella)
            hallazgos_disco_por_clave.setdefault(clave, []).append(hallazgo)

    vistos_contenido = set(hallazgos_disco_por_clave)
    for objeto, datos in _leer_blobs(repo, list(a_leer)):
        for ruta in a_leer.get(objeto, []):
            hallazgos_cont = _hallazgos_de_contenido(informe, datos, ruta, "actual", commit="HEAD")
            revisar_ruta_head(ruta, datos, hallazgos_cont)
            if ruta in rutas_borradas_disco:
                informe.archivos_revisados += 1
            for hallazgo in hallazgos_cont:
                clave = (hallazgo.archivo, hallazgo.categoria, hallazgo.huella)
                if clave in hallazgos_disco_por_clave:
                    for existente in hallazgos_disco_por_clave[clave]:
                        existente.commit = "HEAD"
                elif clave not in vistos_contenido:
                    vistos_contenido.add(clave)
                    informe.hallazgos.append(hallazgo)
                    hallazgo._solo_en_head = True
    return rutas_cubiertas, blobs_cubiertos


def auditar_head(
    repo: Path,
    informe: Informe,
    max_bytes: int,
    patrones_excluir: Tuple[str, ...] = (),
) -> Tuple[Set[str], Set[str]]:
    """Revisa la versión actual (HEAD) de un clon sin archivos de trabajo (bare o URL)."""
    arbol = _arbol_head(repo)
    arbol_filtrado = {r: obj for r, obj in arbol.items() if not _ruta_excluida(r, patrones_excluir)}
    _auditar_objetos(repo, informe, max_bytes, arbol_filtrado, "actual")
    return set(arbol_filtrado), set(arbol_filtrado.values())


def _auditar_objetos(repo: Path, informe: Informe, max_bytes: int, arbol: Dict[str, str], lugar: str) -> None:
    """Lee cada blob una sola vez, tras comprobar su tamaño, y evalúa cada ruta por separado."""
    commit = "HEAD" if lugar == "actual" else None
    tamanos = _tamanos(repo, sorted(set(arbol.values())))
    por_objeto: Dict[str, List[str]] = {}
    for ruta_fs, objeto in sorted(arbol.items()):
        ruta = _ruta_visible(ruta_fs)
        if tamanos[objeto] > max_bytes:
            informe.hallazgos.extend(_hallazgos_de_ruta(ruta, lugar, commit))
            _registrar_omitido_grande(informe, ruta if commit else f"{ruta} (staged)")
        else:
            por_objeto.setdefault(objeto, []).append(ruta)
    for objeto, datos in _leer_blobs(repo, list(por_objeto)):
        for ruta in por_objeto[objeto]:
            informe.archivos_revisados += 1
            hallazgos_cont = _hallazgos_de_contenido(informe, datos, ruta, lugar, commit)
            informe.hallazgos.extend(
                _hallazgos_de_ruta(ruta, lugar, commit, datos, hallazgos_contenido=hallazgos_cont, fixtures=informe._fixtures)
            )
            informe.hallazgos.extend(hallazgos_cont)


def _tamanos(repo: Path, objetos: List[str]) -> Dict[str, int]:
    if not objetos:
        return {}
    salida = _git(
        repo, "cat-file", "--batch-check=%(objectname) %(objectsize)", entrada="\n".join(objetos).encode() + b"\n"
    )
    tamanos: Dict[str, int] = {}
    for fila in salida.decode("utf-8", "replace").splitlines():
        partes = fila.split()
        if len(partes) == 2 and partes[1].isdigit():
            tamanos[partes[0]] = int(partes[1])
    if set(tamanos) != set(objetos):
        raise FallaGit("No pude comprobar el tamaño de todos los objetos de Git.")
    return tamanos


def auditar_historial(
    repo: Path,
    informe: Informe,
    max_bytes: int,
    *,
    rutas_actuales: Optional[Set[str]] = None,
    blobs_actuales: Optional[Set[str]] = None,
    patrones_excluir: Tuple[str, ...] = (),
    umbral: str = "low",
    prefijo: str = "",
    max_commits_buscados: int = 300,
) -> None:
    """Revisa cada versión y ruta histórica en todas las ramas que no esté ya cubierta en la versión actual."""
    arbol = _arbol_head(repo, prefijo=prefijo)
    if rutas_actuales is None or blobs_actuales is None:
        arbol_filtrado = {r: obj for r, obj in arbol.items() if not _ruta_excluida(r, patrones_excluir)}
        if rutas_actuales is None:
            rutas_actuales = set(arbol_filtrado)
        if blobs_actuales is None:
            blobs_actuales = set(arbol_filtrado.values())

    indice = _indexar_historial(repo, prefijo=prefijo)
    orden_minimo = ORDEN[umbral]

    # Solo las rutas ya confirmadas en HEAD cubren la exposición de un nombre sensible.
    rutas_vistas = {h.archivo for h in informe.hallazgos if h.detector == "ruta" and h.commit == "HEAD"}

    def revisar_ruta_historica(
        ruta: str, objeto: str, datos: Optional[bytes], hallazgos_cont: Optional[List[Hallazgo]] = None
    ) -> None:
        if ruta in rutas_vistas or ruta not in indice.primer_commit_ruta:
            return
        for h in _hallazgos_de_ruta(
            ruta, "historial", datos=datos, hallazgos_contenido=hallazgos_cont, fixtures=informe._fixtures
        ):
            if ORDEN[h.gravedad] < orden_minimo:
                continue
            origen = indice.primer_commit_ruta[ruta]
            if ruta.casefold().endswith(".key"):
                origen = indice.primer_commit_blob_ruta.get((objeto, ruta), origen)
            h.commit, h.autor, h.fecha = origen
            informe.hallazgos.append(h)
            rutas_vistas.add(ruta)

    rutas_validas_por_blob: Dict[str, List[str]] = {}
    pendientes: List[str] = []
    for objeto, tamano in indice.tamanos.items():
        # Un mismo blob puede activar reglas distintas según su ruta. Una copia sin
        # commit tampoco sustituye la evidencia de que se publicó en el pasado.
        rutas_validas = sorted(
            r for r in indice.rutas_por_blob.get(objeto, ())
            if not (objeto in blobs_actuales and r in rutas_actuales and arbol.get(r) == objeto)
            and not _ruta_excluida(r, patrones_excluir)
        )
        if not rutas_validas:
            continue
        if tamano > max_bytes:
            for ruta in rutas_validas:
                revisar_ruta_historica(ruta, objeto, None)
                _registrar_omitido_grande(informe, f"{ruta} (historial)")
            continue
        rutas_validas_por_blob[objeto] = rutas_validas
        pendientes.append(objeto)

    # Se procesan primero los blobs más antiguos para atribuir cada secreto al primer commit que lo introdujo.
    pendientes.sort(key=lambda obj: -indice.orden_antiguedad_blob.get(obj, -1))
    informe.versiones_historial = len(pendientes)

    vistos_contenido = {
        (h.archivo, h.categoria, h.huella) for h in informe.hallazgos
        if h.detector == "contenido" and h.commit == "HEAD"
    }
    busquedas_respaldo = 0
    truncado_respaldo = False
    for objeto, datos in _leer_blobs(repo, pendientes):
        rutas_objeto = rutas_validas_por_blob[objeto]
        hallazgos_blob: List[Hallazgo] = []
        for ruta in rutas_objeto:
            hallazgos_ruta_actual = _hallazgos_de_contenido(informe, datos, ruta, "historial")
            revisar_ruta_historica(ruta, objeto, datos, hallazgos_ruta_actual)
            for hallazgo in hallazgos_ruta_actual:
                if ORDEN[hallazgo.gravedad] < orden_minimo:
                    continue
                clave = (hallazgo.archivo, hallazgo.categoria, hallazgo.huella)
                if clave in vistos_contenido:
                    continue
                vistos_contenido.add(clave)
                hallazgos_blob.append(hallazgo)
        if not hallazgos_blob:
            continue
        respaldo_blob: Optional[Tuple[Optional[str], Optional[str], Optional[str]]] = None
        for hallazgo in hallazgos_blob:
            commit_info = indice.primer_commit_blob_ruta.get((objeto, hallazgo.archivo.split("!/", 1)[0]))
            if commit_info is None:
                commit_info = indice.primer_commit_blob.get(objeto)
            if commit_info is None:
                if respaldo_blob is None:
                    if busquedas_respaldo < max_commits_buscados:
                        respaldo_blob = _primer_commit(repo, objeto)
                        busquedas_respaldo += 1
                    else:
                        respaldo_blob = (None, None, None)
                        truncado_respaldo = True
                commit_info = respaldo_blob
            hallazgo.commit, hallazgo.autor, hallazgo.fecha = commit_info
            informe.hallazgos.append(hallazgo)

    if truncado_respaldo:
        informe.avisos.append(
            f"Hay muchos objetos sueltos en el historial; solo busqué el commit de los primeros {max_commits_buscados}."
        )
    try:
        es_superficial = _git(repo, "rev-parse", "--is-shallow-repository").strip() == b"true"
    except FallaGit:
        es_superficial = False
    if es_superficial:
        informe.avisos.append("El clon es superficial (shallow): el historial está incompleto.")


def _gitignore_cubre_env(contenido: str) -> bool:
    """Comprueba si las reglas efectivas de .gitignore ignoran el archivo «.env»."""
    cubre = False
    for linea in contenido.splitlines():
        limpia = linea.strip()
        if not limpia or limpia.startswith("#"):
            continue
        if limpia.startswith("!"):
            negada = limpia[1:].strip().lstrip("/")
            if negada in (".env", "*.env", ".env*", "**/.env", "**/*.env"):
                cubre = False
            continue
        if re.match(r"^/?(?:\*\*/)?(?:\*\.env|\.env\*?)$", limpia):
            cubre = True
    return cubre


def _avisar_gitignore(contenido: Optional[str], informe: Informe) -> None:
    if informe._agentes:
        for ruta in _PRIVADOS_AGENTE:
            cubierta = False
            for linea in (contenido or "").splitlines():
                patron = linea.strip().lstrip("!").lstrip("/")
                if not patron or patron.startswith("#"):
                    continue
                objetivo = ruta if "/" in patron else ruta.split("/")[-1]
                if fnmatchcase(objetivo, patron) or ruta.startswith(patron.rstrip("/") + "/"):
                    cubierta = not linea.strip().startswith("!")
            if not cubierta:
                informe.avisos.append("Revisar .gitignore para configuraciones de agentes IA.")
                break
    if contenido is None:
        informe.avisos.append("No hay .gitignore en la raíz: nada impide versionar .env o llaves por error.")
    elif not _gitignore_cubre_env(contenido):
        informe.avisos.append(".gitignore no cubre .env: conviene añadir «.env» y «.env.*» con «!.env.example».")


def revisar_gitignore(carpeta: Path, informe: Informe, max_bytes: Optional[int] = None) -> None:
    """Avisa si .gitignore en disco no existe o no cubre «.env»."""
    gitignore = carpeta / ".gitignore"
    if gitignore.is_symlink() or not gitignore.is_file():
        _avisar_gitignore(None, informe)
        return
    if max_bytes is not None and gitignore.stat().st_size > max_bytes:
        return
    contenido = gitignore.read_text("utf-8", "replace")
    _avisar_gitignore(contenido, informe)


def revisar_gitignore_head(repo: Path, informe: Informe, max_bytes: Optional[int] = None) -> None:
    """Avisa si HEAD en un clon bare o remoto no tiene .gitignore o no cubre «.env»."""
    arbol = _arbol_head(repo)
    if not arbol:
        return
    objeto = arbol.get(".gitignore")
    if objeto is None:
        _avisar_gitignore(None, informe)
        return
    if max_bytes is not None and _tamanos(repo, [objeto])[objeto] > max_bytes:
        return
    for _, datos in _leer_blobs(repo, [objeto]):
        _avisar_gitignore(datos.decode("utf-8", "replace"), informe)


def _indice_del_commit(repo: Path) -> Optional[Path]:
    """En pre-commit, Git prepara un índice temporal para -a y commits parciales."""
    valor = os.environ.get("GIT_INDEX_FILE")
    if not valor:
        return None
    directorio = Path(os.fsdecode(_git(repo, "rev-parse", "--absolute-git-dir").rstrip(b"\n"))).resolve()
    indice = Path(valor)
    if indice.parent.resolve() != directorio or indice.is_symlink():
        raise FallaGit("El índice indicado no pertenece al repositorio que se está auditando.")
    if indice.name == "index":
        return None
    if not re.fullmatch(r"(?:index|next-index-[0-9]+)\.lock", indice.name) or not indice.is_file():
        raise FallaGit("No pude validar el índice temporal del commit.")
    return directorio / indice.name


def auditar_staged(
    repo: Path,
    informe: Informe,
    max_bytes: int,
    patrones_excluir: Tuple[str, ...] = (),
) -> Set[str]:
    """Revisa el contenido del índice (git add) para detectar secretos ya agregados aunque
    hayan sido limpiados del disco. Devuelve las rutas revisadas en el índice."""
    # Una instantánea de nombres e identificadores. Sin renames, cada alta tiene una sola ruta.
    salida = _git(
        repo, "diff", "--cached", "--raw", "--no-abbrev", "--no-renames", "-z", "--diff-filter=AMTU",
        indice=_indice_del_commit(repo),
    )
    entradas = iter(salida.split(b"\0"))
    arbol: Dict[str, str] = {}
    for meta in entradas:
        if not meta:
            continue
        campos = meta.split()
        nombre = next(entradas, None)
        if len(campos) != 5 or not nombre or campos[4] == b"U":
            raise FallaGit("No pude leer el índice de Git. Comprueba si hay conflictos sin resolver.")
        if campos[1] == b"160000":  # Gitlink de un submódulo, no es un blob.
            continue
        ruta = _ruta_bytes_a_texto(nombre)
        if not _ruta_excluida(_ruta_visible(ruta), patrones_excluir):
            arbol[ruta] = campos[3].decode("ascii")
    _auditar_objetos(repo, informe, max_bytes, arbol, "staged")
    return {_ruta_visible(ruta) for ruta in arbol}


def auditar(
    objetivo: str,
    *,
    historial: bool = True,
    max_mb: float = MAX_MB_POR_DEFECTO,
    excluir: Optional[List[str]] = None,
    umbral: str = "low",
    staged: bool = False,
    sin_huella: bool = False,
    fixtures: Optional[Dict[str, str]] = None,
    ids_baseline: Optional[Set[str]] = None,
    sal: Optional[str] = None,
) -> Informe:
    """Audita una carpeta local o una URL de git. Es la función principal para usar desde otro script.

    ``sal`` activa los identificadores estables del baseline (ver ``Informe.entradas_baseline``);
    ``ids_baseline`` omite los hallazgos cuyo id figure en el baseline (requiere ``sal``).
    """
    if umbral not in ORDEN:
        raise ValueError(f"Umbral desconocido: {umbral}. Usa uno de {', '.join(GRAVEDADES)}.")
    if not math.isfinite(max_mb * 1024 * 1024) or max_mb <= 0:
        raise ValueError("El tamaño máximo (--max-mb) debe ser mayor que 0.")
    if ids_baseline and sal is None:
        raise ValueError("Para usar un baseline hace falta su sal.")

    informe = Informe(
        objetivo=ocultar_credenciales_url(objetivo),
        generado=datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        _sal=sal,
        _limite=int(max_mb * 1024 * 1024),
        _fixtures=fixtures or {},
    )
    max_bytes = int(max_mb * 1024 * 1024)
    patrones_excluir = _normalizar_exclusiones(excluir)

    if staged and es_url(objetivo):
        raise ValueError("--staged no aplica a una URL; usa una carpeta local.")

    if es_url(objetivo):
        temporal = Path(tempfile.mkdtemp(prefix="sanigit-"))
        try:
            repo = clonar(objetivo, temporal / "repo.git")
            rutas_act, blobs_act = auditar_head(repo, informe, max_bytes, patrones_excluir)
            revisar_gitignore_head(repo, informe, max_bytes)
            if historial:
                auditar_historial(
                    repo,
                    informe,
                    max_bytes,
                    rutas_actuales=rutas_act,
                    blobs_actuales=blobs_act,
                    patrones_excluir=patrones_excluir,
                    umbral=umbral,
                )
        finally:
            _borrar(temporal)
    else:
        carpeta = Path(objetivo).expanduser().resolve()
        if not carpeta.is_dir():
            raise ValueError(f"No existe la carpeta: {carpeta}")
        if staged:
            if not es_repo_git(carpeta):
                raise ValueError("--staged requiere un repositorio git.")
            es_bare, raiz_repo, _prefijo = _contexto_repo_local(carpeta)
            if es_bare:
                raise ValueError("--staged no aplica a un repositorio bare.")
            auditar_staged(raiz_repo, informe, max_bytes, patrones_excluir)
        elif es_repo_git(carpeta):
            es_bare, raiz_repo, prefijo = _contexto_repo_local(carpeta)
            if es_bare:
                rutas_act, blobs_act = auditar_head(carpeta, informe, max_bytes, patrones_excluir)
                revisar_gitignore_head(carpeta, informe, max_bytes)
            else:
                hashes_por_ruta: Dict[str, Set[str]] = {}
                rutas_disco, blobs_disco = auditar_carpeta(
                    carpeta,
                    informe,
                    max_bytes,
                    patrones_excluir,
                    usar_git=True,
                    hashes_por_ruta=hashes_por_ruta,
                )
                rutas_act, blobs_act = auditar_diferencias_head(
                    carpeta,
                    informe,
                    max_bytes,
                    rutas_disco,
                    blobs_disco,
                    patrones_excluir,
                    prefijo=prefijo,
                    hashes_por_ruta=hashes_por_ruta,
                )
                revisar_gitignore(raiz_repo, informe, max_bytes)
            if historial:
                auditar_historial(
                    carpeta,
                    informe,
                    max_bytes,
                    rutas_actuales=rutas_act,
                    blobs_actuales=blobs_act,
                    patrones_excluir=patrones_excluir,
                    umbral=umbral,
                    prefijo=prefijo,
                )
        else:
            auditar_carpeta(carpeta, informe, max_bytes, patrones_excluir, usar_git=False)
            informe.avisos.append("La carpeta no es un repositorio de git: solo revisé los archivos actuales.")

    if informe._usa_supabase and not informe._hay_rls:
        informe.avisos.append("RLS sin cobertura: se detectó Supabase sin políticas SQL verificables.")
    orden_minimo = ORDEN[umbral]
    informe.hallazgos = [
        h
        for h in informe.hallazgos
        if ORDEN[h.gravedad] >= orden_minimo and not _ruta_excluida(h.archivo, patrones_excluir)
    ]
    informe.hallazgos.sort(key=lambda h: (-ORDEN[h.gravedad], h.lugar != "actual", h.archivo, h.linea or 0))
    if sal is not None:
        for h in informe.hallazgos:
            if h.detector == "ruta":
                h.ident_base = _id_base(sal, b"", h.archivo, h.regla)
        # Se calcula antes de quitar lo ya conocido: un baseline nuevo recoge todo lo que se reporta.
        informe.entradas_baseline = _entradas_baseline(informe.hallazgos)
    if ids_baseline:
        antes = len(informe.hallazgos)
        informe.hallazgos = [h for h in informe.hallazgos if h.ident_base not in ids_baseline]
        informe.ignorados_baseline = antes - len(informe.hallazgos)
    if sin_huella:
        for h in informe.hallazgos:
            h.huella = None
    return informe


def _entradas_baseline(hallazgos: List[Hallazgo]) -> List[Dict]:
    vistas: Set[Tuple[str, str, str, str]] = set()
    entradas: List[Dict] = []
    for h in hallazgos:
        if h.ident_base is None:
            continue
        clave = (h.archivo, h.regla, h.categoria, h.ident_base)
        if clave in vistas:
            continue
        vistas.add(clave)
        entradas.append({"archivo": h.archivo, "regla": h.regla, "categoria": h.categoria, "id": h.ident_base})
    entradas.sort(key=lambda e: (e["archivo"], e["regla"], e["categoria"], e["id"]))
    return entradas


_RE_SAL_BASELINE = re.compile(r"[0-9a-f]{32}(?:[0-9a-f]{2})*")
_RE_ID_BASELINE = re.compile(r"[0-9a-f]{12}")


def cargar_baseline(ruta: Union[Path, str]) -> Tuple[str, Set[str]]:
    """Lee un baseline y devuelve (sal, ids). Lanza ValueError con un mensaje legible si no es válido."""
    nombre = _escapar_control(str(ruta))
    try:
        texto = Path(ruta).read_text(encoding="utf-8")
    except FileNotFoundError:
        raise ValueError(f"No existe el baseline: {nombre}") from None
    except (OSError, UnicodeDecodeError) as error:
        raise ValueError(f"No pude leer el baseline {nombre}: {error}") from None
    try:
        datos = json.loads(texto)
    except ValueError:
        raise ValueError(f"El baseline {nombre} no es JSON válido.") from None
    invalido = f"El baseline {nombre} no es válido: se esperaba un JSON de sanigit con version {VERSION_BASELINE}."
    version = datos.get("version") if isinstance(datos, dict) else None
    if type(version) is not int or version != VERSION_BASELINE:
        raise ValueError(invalido)
    sal = datos.get("sal")
    entradas = datos.get("entradas")
    if not isinstance(sal, str) or not _RE_SAL_BASELINE.fullmatch(sal) or not isinstance(entradas, list):
        raise ValueError(invalido)
    ids: Set[str] = set()
    for entrada in entradas:
        if not isinstance(entrada, dict) or not all(
            isinstance(entrada.get(campo), str) for campo in ("archivo", "regla", "categoria", "id")
        ):
            raise ValueError(invalido)
        if not _RE_ID_BASELINE.fullmatch(entrada["id"]):
            raise ValueError(invalido)
        ids.add(entrada["id"])
    return sal, ids


def escribir_baseline(informe: Informe, ruta: Union[Path, str], sal: str) -> None:
    """Guarda las huellas estables de los hallazgos reportados. Nunca contiene el valor de un secreto."""
    contenido = {"version": VERSION_BASELINE, "sal": sal, "entradas": informe.entradas_baseline}
    with _destino_informe(ruta).open("x", encoding="utf-8") as archivo:
        archivo.write(json.dumps(contenido, ensure_ascii=False, indent=2) + "\n")


def _borrar(carpeta: Path) -> None:
    """Borra el clon temporal. En Windows git deja objetos de solo lectura, así que se les quita la marca."""

    def dar_permiso(ruta: str) -> None:
        modo = os.lstat(ruta).st_mode
        if stat.S_ISLNK(modo):
            return
        extra = stat.S_IREAD | stat.S_IWRITE | (stat.S_IEXEC if stat.S_ISDIR(modo) else 0)
        # Se suman permisos (no se reemplazan): a un directorio no se le quita lectura ni ejecución.
        os.chmod(ruta, stat.S_IMODE(modo) | extra)

    def quitar_solo_lectura(funcion, ruta, _error):
        padre = os.path.dirname(ruta)
        for objetivo in (padre, ruta):
            if objetivo and os.path.lexists(objetivo):
                try:
                    dar_permiso(objetivo)
                except OSError:
                    pass
        funcion(ruta)

    try:
        if sys.version_info >= (3, 12):
            shutil.rmtree(carpeta, onexc=quitar_solo_lectura)
        else:
            shutil.rmtree(carpeta, onerror=quitar_solo_lectura)
    except FileNotFoundError:
        pass
    except OSError as error:
        # No tapar la excepción original de la auditoría por una limpieza fallida del temporal.
        print(f"Aviso: no pude borrar el temporal {carpeta}: {error}", file=sys.stderr)


# ---------------------------------------------------------------------------
# Salida
# ---------------------------------------------------------------------------


def _sanitizar_celda_csv(valor: object) -> object:
    if isinstance(valor, str) and valor.lstrip(" ").startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + valor
    return valor


# C0, DEL, C1 (incluye CSI 0x9b), marcas bidi (Trojan Source) y separadores invisibles.
_ESC_CONTROL = re.compile("[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff]")


def _escapar_control(texto: str) -> str:
    """Escapa caracteres de control y bidi para impedir inyección de secuencias en la terminal o en logs de CI."""

    def escapar(m: re.Match[str]) -> str:
        codigo = ord(m.group())
        return "\\x%02x" % codigo if codigo <= 0xFF else "\\u%04x" % codigo

    return _ESC_CONTROL.sub(escapar, texto)


def imprimir(informe: Informe, umbral: str, limite: int = 200, *, archivo: Optional[TextIO] = None) -> None:
    salida = archivo if archivo is not None else sys.stdout
    conteo = informe.conteo()
    print(file=salida)
    print("Sanigit · auditoría de " + _escapar_control(informe.objetivo), file=salida)
    print(
        f"Archivos actuales revisados: {informe.archivos_revisados} · "
        f"versiones antiguas revisadas: {informe.versiones_historial}",
        file=salida,
    )
    print("Hallazgos: " + " · ".join(f"{conteo[g]} {NOMBRE_GRAVEDAD[g]}" for g in conteo), file=salida)
    print(file=salida)
    visibles = [h for h in informe.hallazgos if ORDEN[h.gravedad] >= ORDEN[umbral]]
    if not visibles:
        print(f"Sin hallazgos desde la gravedad «{umbral}».", file=salida)
    for hallazgo in visibles[:limite]:
        lugar = _escapar_control(hallazgo.archivo) + (f":{hallazgo.linea}" if hallazgo.linea else "")
        partes = [f"[{NOMBRE_GRAVEDAD[hallazgo.gravedad]}]", _escapar_control(hallazgo.descripcion), "·", lugar]
        if hallazgo.lugar == "historial":
            partes.append("· en historial")
            if hallazgo.commit:
                autor = _escapar_control(hallazgo.autor or "")
                fecha = _escapar_control(hallazgo.fecha or "")
                partes.append(f"(commit {hallazgo.commit}, {autor}, {fecha})")
        elif hallazgo.lugar == "staged":
            partes.append("· en el índice (staged, sin commit)")
        elif hallazgo.commit == "HEAD":
            if hallazgo._solo_en_head:
                partes.append("· confirmado en HEAD (modificado o borrado en disco sin commit)")
            else:
                partes.append("· confirmado en HEAD")
        else:
            partes.append("· en disco (sin commit)")
        if hallazgo.huella:
            partes.append("· huella " + hallazgo.huella)
        print(" ".join(partes), file=salida)
    if len(visibles) > limite:
        print(f"... y {len(visibles) - limite} más. Usa --json o --csv para verlos todos.", file=salida)
    if informe.omitidos_grandes:
        print(file=salida)
        print(
            "{} archivos grandes sin revisar por dentro (más de --max-mb): {}".format(
                len(informe.omitidos_grandes), ", ".join(_escapar_control(r) for r in informe.omitidos_grandes[:5])
            ),
            file=salida,
        )
    for aviso in informe.avisos:
        print("Aviso: " + _escapar_control(aviso), file=salida)
    if any(h.lugar == "historial" or h.commit == "HEAD" for h in visibles):
        print(file=salida)
        print(
            "Un secreto confirmado en git (en HEAD o en el historial) sigue expuesto para quien clone el repo:",
            file=salida,
        )
        print("rótalo (cámbialo en el proveedor) aunque ya lo hayas quitado de tus archivos locales.", file=salida)


def _destino_informe(ruta: Union[Path, str]) -> Path:
    destino = Path(ruta)
    if os.path.lexists(destino):
        raise FileExistsError(f"Ya existe {destino}. Elige un archivo nuevo.")
    padre = destino.parent.resolve(strict=True)
    if not padre.is_dir():
        raise NotADirectoryError(str(padre))
    # También cubre alias de directorio y los repositorios bare sin carpeta .git.
    for carpeta in (padre, *padre.parents):
        if carpeta.name.casefold() == ".git" or (
            (carpeta / "HEAD").is_file() and (carpeta / "objects").is_dir() and (carpeta / "refs").is_dir()
        ):
            raise PermissionError("El informe debe guardarse fuera de los metadatos de Git.")
    return padre / destino.name


def _error_informe(error: Exception) -> int:
    print(f"No pude escribir el informe: {_escapar_control(str(error))}", file=sys.stderr)
    return SALIDA_FALLA


def escribir_json(informe: Informe, ruta: Union[Path, str], umbral: str = "low") -> None:
    filtrado = Informe(
        objetivo=informe.objetivo,
        generado=informe.generado,
        hallazgos=[h for h in informe.hallazgos if ORDEN[h.gravedad] >= ORDEN[umbral]],
        archivos_revisados=informe.archivos_revisados,
        versiones_historial=informe.versiones_historial,
        omitidos_grandes=informe.omitidos_grandes,
        avisos=informe.avisos,
        suprimidos=informe.suprimidos,
        fixtures_verificados=informe.fixtures_verificados,
        ignorados_baseline=informe.ignorados_baseline,
    )
    contenido = json.dumps(filtrado.como_dict(), ensure_ascii=False, indent=2)
    if str(ruta) == "-":
        sys.stdout.write(contenido + "\n")
    else:
        # Creación exclusiva incluso si el destino aparece después de validar la ruta.
        with _destino_informe(ruta).open("x", encoding="utf-8") as archivo:
            archivo.write(contenido)


def escribir_csv(informe: Informe, ruta: Union[Path, str], umbral: str = "low") -> None:
    columnas = [
        "gravedad",
        "descripcion",
        "categoria",
        "regla",
        "archivo",
        "linea",
        "lugar",
        "commit",
        "autor",
        "fecha",
        "huella",
        "detector",
    ]

    def volcar(destino: TextIO, *, terminador: Optional[str] = None) -> None:
        kwargs = {"lineterminator": terminador} if terminador is not None else {}
        escritor = csv.DictWriter(destino, fieldnames=columnas, **kwargs)
        escritor.writeheader()
        for hallazgo in informe.hallazgos:
            if ORDEN[hallazgo.gravedad] >= ORDEN[umbral]:
                fila = {**_publico(hallazgo), "descripcion": hallazgo.descripcion}
                escritor.writerow({clave: _sanitizar_celda_csv(valor) for clave, valor in fila.items()})

    if str(ruta) == "-":
        buffer = io.StringIO()
        volcar(buffer, terminador="\n")
        sys.stdout.write(buffer.getvalue())
    else:
        # utf-8-sig para que Excel en Windows muestre bien los acentos.
        with _destino_informe(ruta).open("x", newline="", encoding="utf-8-sig") as archivo:
            volcar(archivo)


def _manifiesto_fixtures(archivo: Path) -> Dict[str, str]:
    """Solo datos sintéticos de los dos perfiles. La lista de confianza la aporta el operador."""
    with archivo.open("rb") as flujo:
        raw = flujo.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        raise ValueError("Manifiesto de fixtures demasiado grande.")
    mapa = json.loads(raw.decode("utf-8"))
    if not isinstance(mapa, dict) or not mapa:
        raise ValueError("Manifiesto de fixtures inválido.")
    for ruta, digest in mapa.items():
        if (not re.fullmatch(r"tests/fixtures/(?:saas_)?security_synthetic/[\w.-]+", ruta)
                or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)):
            raise ValueError("Se requiere una ruta de fixture sintético y su SHA-256.")
    return mapa


def instalar_hooks(carpeta: Path, tipo: str) -> None:
    """Única operación que escribe en Git. Solo por solicitud explícita y sin reemplazar hooks."""
    if not es_repo_git(carpeta):
        raise ValueError("Se requiere un repositorio Git local.")
    bare, raiz, prefijo = _contexto_repo_local(carpeta)
    personalizado = subprocess.run(["git", "-C", str(raiz), "config", "--get", "core.hooksPath"],
                                   env=_entorno_git(), capture_output=True)
    if bare or prefijo or personalizado.returncode != 1:
        raise ValueError("Usa la raíz de un checkout con hooks predeterminados.")
    # _argumentos_git_local fuerza core.hooksPath al dispositivo nulo durante el análisis.
    directorio = raiz / ".git" / "hooks"
    if not (raiz / ".git").is_dir() or (raiz / ".git").is_symlink() or directorio.is_symlink():
        raise ValueError("Directorio de hooks no compatible.")
    comando = " ".join(shlex.quote(p) for p in (Path(sys.executable).as_posix(), "-I", Path(__file__).resolve().as_posix()))
    programas = {
        "pre-commit": "exec " + comando + " . --staged\n",
        "pre-push": (
            'head=$(git rev-parse --verify HEAD) || exit 3\n'
            'enviar=0\n'
            'while read -r origen sha destino anterior; do\n'
            '  [ "$origen" = "(delete)" ] && continue\n'
            '  [ "$sha" = "$head" ] || { echo "Sanigit requiere subir el HEAD revisado." >&2; exit 3; }\n'
            '  enviar=1\n'
            'done\n'
            '[ "$enviar" = 1 ] || exit 0\n'
            'exec ' + comando + ' .\n'
        ),
    }
    nombres = list(programas) if tipo == "ambos" else [tipo]
    directorio.mkdir(exist_ok=True)
    for nombre in nombres:
        if os.path.lexists(directorio / nombre):
            raise FileExistsError("Ya existe un hook. Se conserva sin cambios.")
    for nombre in nombres:
        ruta = directorio / nombre
        with ruta.open("x", encoding="utf-8", newline="\n") as salida:
            salida.write("#!/bin/sh\nset -eu\n" + programas[nombre])
            if hasattr(os, "fchmod"):
                os.fchmod(salida.fileno(), 0o755)



def _parser() -> argparse.ArgumentParser:
    for flujo in (sys.stdout, sys.stderr):
        if hasattr(flujo, "reconfigure"):
            flujo.reconfigure(errors="replace")
    parser = argparse.ArgumentParser(
        prog="sanigit", allow_abbrev=False,
        description="Audita un repositorio de git (carpeta local o URL) en busca de secretos y archivos sensibles, "
        "en la versión actual y en todo el historial. Nunca muestra el valor de un secreto.",
    )
    parser.add_argument("objetivo", help="Carpeta local (por ejemplo . o C:\\ruta\\repo) o URL de git.")
    parser.add_argument("--solo-actual", action="store_true", help="No revisa el historial, solo la versión actual.")
    parser.add_argument(
        "--staged",
        action="store_true",
        help="Audita solo el contenido del índice (git add), útil en hooks pre-commit. Requiere un repositorio "
        "git con índice; detecta secretos staged aunque ya no estén en disco.",
    )
    parser.add_argument(
        "--umbral",
        default="low",
        choices=GRAVEDADES,
        help="Gravedad mínima que se muestra, se exporta y hace salir con código 1 (por defecto low).",
    )
    parser.add_argument("--json", type=Path, help="Crea un JSON nuevo respetando --umbral (usa '-' para stdout).")
    parser.add_argument(
        "--csv", type=Path, help="Crea un CSV nuevo para Excel respetando --umbral (usa '-' para stdout)."
    )
    parser.add_argument(
        "--max-mb",
        type=float,
        default=MAX_MB_POR_DEFECTO,
        help=f"Tamaño máximo de archivo que se lee por dentro (por defecto {MAX_MB_POR_DEFECTO} MB).",
    )
    parser.add_argument(
        "--excluir",
        action="append",
        default=[],
        metavar="PATRON",
        help="Ignora hallazgos en rutas que cumplan el patrón, por ejemplo 'tests/*'. Se puede repetir.",
    )
    parser.add_argument(
        "--fallar-si-omitidos",
        action="store_true",
        help="(Ya es el comportamiento por defecto; se conserva por compatibilidad.) Devuelve código 1 si algún "
        "archivo quedó sin revisar por dentro por superar --max-mb.",
    )
    parser.add_argument(
        "--permitir-omitidos",
        action="store_true",
        help="No falla (código 0) por archivos sin revisar por dentro por superar --max-mb; solo los reporta. "
        "Úsalo a conciencia: rellenar un archivo por encima de --max-mb evita el escaneo de su contenido.",
    )
    parser.add_argument(
        "--sin-huella",
        action="store_true",
        help="No incluye la huella (PBKDF2-HMAC-SHA256 truncado con sal por ejecución) de cada secreto en la salida "
        "(más privacidad; impide correlacionar el mismo secreto entre varias ubicaciones).",
    )
    parser.add_argument(
        "--baseline",
        type=Path,
        metavar="ARCHIVO.json",
        help="Omite los hallazgos ya registrados en este baseline (creado con --escribir-baseline). "
        "Solo cuentan los nuevos para el código de salida.",
    )
    parser.add_argument(
        "--escribir-baseline",
        type=Path,
        metavar="ARCHIVO.json",
        help="Guarda los hallazgos reportados como baseline: huellas estables con sal aleatoria, sin valores de secretos.",
    )
    parser.add_argument("--instalar-hooks", choices=("pre-commit", "pre-push", "ambos"),
                        help="Instala hooks en la raíz local sin reemplazar los existentes. No ejecuta una auditoría.")
    parser.add_argument("--fixtures-verificados", type=Path, help="Mapa externo de rutas sintéticas y SHA-256.")
    parser.add_argument("--version", action="version", version="sanigit " + VERSION)
    return parser


def _configurar_consola_utf8() -> None:
    """Garantiza salida UTF-8 en tuberías estructuradas (--json - / --csv -) en Windows sin -X utf8."""
    for flujo in (sys.stdout, sys.stderr):
        reconfigurar = getattr(flujo, "reconfigure", None)
        codificacion = (getattr(flujo, "encoding", None) or "").lower().replace("_", "-")
        if callable(reconfigurar) and codificacion not in ("utf-8", "utf8"):
            try:
                reconfigurar(encoding="utf-8", errors="backslashreplace")
            except (OSError, ValueError):
                pass


def main(argv: Optional[List[str]] = None) -> int:
    try:
        args = _parser().parse_args(argv)
    except SystemExit as salida:
        return SALIDA_LIMPIA if salida.code in (0, None) else SALIDA_USO
    return ejecutar_auditoria(args)


def ejecutar_auditoria(args: argparse.Namespace) -> int:
    if args.instalar_hooks:
        if (es_url(args.objetivo) or args.json or args.csv or args.excluir or args.baseline or args.escribir_baseline
                or args.staged or args.solo_actual or args.fixtures_verificados or args.umbral != "low"
                or args.fallar_si_omitidos or args.permitir_omitidos or args.sin_huella or args.max_mb != MAX_MB_POR_DEFECTO):
            return SALIDA_USO
        try:
            instalar_hooks(Path(args.objetivo).resolve(), args.instalar_hooks)
            return SALIDA_LIMPIA
        except (ValueError, OSError, FallaGit, RuntimeError) as error:
            print(_escapar_control(str(error)), file=sys.stderr)
            return SALIDA_FALLA
    if args.fallar_si_omitidos and args.permitir_omitidos:
        print("--fallar-si-omitidos y --permitir-omitidos son incompatibles.", file=sys.stderr)
        return SALIDA_USO
    if args.json and args.csv and str(args.json) == "-" and str(args.csv) == "-":
        print("No se puede usar '-' simultáneamente en --json y --csv.", file=sys.stderr)
        return SALIDA_USO
    sal, ids = None, None
    if args.baseline is not None:
        try:
            sal, ids = cargar_baseline(args.baseline)
        except ValueError as error:
            print(error, file=sys.stderr)
            return SALIDA_USO
    if args.escribir_baseline is not None and sal is None:
        sal = os.urandom(16).hex()
    try:
        destinos = [_destino_informe(r) for r in (args.json, args.csv, args.escribir_baseline) if r and str(r) != "-"]
    except (OSError, RuntimeError) as error:
        return _error_informe(error)
    if len(set(destinos)) != len(destinos):
        print("--json y --csv requieren archivos distintos.", file=sys.stderr)
        return SALIDA_USO
    try:
        informe = auditar(
            args.objetivo,
            historial=not args.solo_actual,
            max_mb=args.max_mb,
            excluir=args.excluir,
            umbral=args.umbral,
            staged=args.staged,
            sin_huella=args.sin_huella,
            fixtures=_manifiesto_fixtures(args.fixtures_verificados) if args.fixtures_verificados else None,
            ids_baseline=ids,
            sal=sal,
        )
    except ValueError as error:
        print(_escapar_control(str(error)), file=sys.stderr)
        return SALIDA_USO
    except FallaGit as error:
        print(_escapar_control(str(error)), file=sys.stderr)
        return SALIDA_FALLA
    except (OSError, OverflowError) as error:
        print(f"Error de sistema o numérico: {_escapar_control(str(error))}", file=sys.stderr)
        return SALIDA_FALLA
    salida_a_stdout = (args.json is not None and str(args.json) == "-") or (
        args.csv is not None and str(args.csv) == "-"
    )
    if salida_a_stdout:
        _configurar_consola_utf8()
    destino_humano = sys.stderr if salida_a_stdout else sys.stdout
    imprimir(informe, args.umbral, archivo=destino_humano)
    if informe.suprimidos:
        print(
            f"Suprimidas {informe.suprimidos} ocurrencia(s) por marca o fixture verificado (no cuentan para el código de salida).",
            file=destino_humano,
        )
    if args.baseline is not None:
        print(
            f"Ignorados por baseline: {informe.ignorados_baseline} hallazgo(s) ya registrados en "
            f"{_escapar_control(str(args.baseline))}.",
            file=destino_humano,
        )
    try:
        if args.json:
            escribir_json(informe, args.json, args.umbral)
            if str(args.json) != "-":
                print("Informe JSON: " + _escapar_control(str(args.json)), file=destino_humano)
        if args.csv:
            escribir_csv(informe, args.csv, args.umbral)
            if str(args.csv) != "-":
                print("Hallazgos CSV: " + _escapar_control(str(args.csv)), file=destino_humano)
        if args.escribir_baseline:
            escribir_baseline(informe, args.escribir_baseline, sal)
            print(
                f"Baseline escrita: {_escapar_control(str(args.escribir_baseline))} "
                f"({len(informe.entradas_baseline)} entrada(s))",
                file=destino_humano,
            )
    except (OSError, RuntimeError) as error:
        return _error_informe(error)
    hay = informe._paquete_incompleto or any(ORDEN[h.gravedad] >= ORDEN[args.umbral] for h in informe.hallazgos)
    if informe.omitidos_grandes:
        lista = ", ".join(_escapar_control(r) for r in informe.omitidos_grandes[:5])
        if args.permitir_omitidos:
            print(
                f"Aviso: {len(informe.omitidos_grandes)} archivo(s) sin revisar por dentro por superar --max-mb "
                f"(permitido con --permitir-omitidos): {lista}",
                file=destino_humano,
            )
        else:
            print(
                f"No se pudo revisar por dentro {len(informe.omitidos_grandes)} archivo(s) que superan --max-mb: "
                f"{lista}. Sube --max-mb o usa --permitir-omitidos para no fallar por esto.",
                file=destino_humano,
            )
            hay = True
    return SALIDA_HALLAZGOS if hay else SALIDA_LIMPIA


if __name__ == "__main__":
    sys.exit(main())
