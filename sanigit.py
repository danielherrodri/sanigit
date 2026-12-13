#!/usr/bin/env python3
r"""Sanigit · auditoría y saneamiento reversible de un repositorio desde la consola.

Revisa un repositorio de git (una carpeta local o una URL) y busca:

- archivos que no deberían estar versionados (.env, llaves, bases de datos, perfiles de navegador...);
- secretos dentro del contenido (llaves privadas, tokens de GitHub, OpenAI, Anthropic, Stripe, Slack,
  AWS, Google, contraseñas en cadenas de conexión y asignaciones del tipo PASSWORD=...);
- y lo mismo en HEAD y en todo el historial, no solo en los archivos actuales en disco.

La auditoría nunca imprime ni guarda el valor de un secreto. Solo dice dónde está y qué es.
Lo único que muestra de cada secreto es una huella corta (HMAC-SHA256 con una clave aleatoria de cada
ejecución) para reconocer el mismo secreto repetido en varios lugares dentro de un mismo informe.

Auditar y previsualizar solo requieren Python estándar (3.8 o más) y ``git``.
Aplicar y deshacer requieren ``cryptography`` para el respaldo cifrado externo.
No envía nada a internet: la única conexión es el ``git clone`` cuando le das una URL.

Ejemplos:
    python sanigit.py C:\ruta\a\mi-repo
    python sanigit.py https://github.com/organizacion/repo.git --json informe.json
    python sanigit.py . --solo-actual --umbral high
    python sanigit.py carpeta --csv hallazgos.csv
    python sanigit.py . --excluir "tests/*" --excluir "*/fixtures/*"
    python sanigit.py . --sanear
    python sanigit.py . --sanear --aplicar ../cambios.sgit --probar python -B -m unittest
    python sanigit.py . --deshacer ../cambios.sgit

Códigos de salida: 0 sin hallazgos desde el umbral, 1 con hallazgos (o archivos sin revisar por --max-mb),
2 error de uso, 3 falla de git o de sistema.
"""

from __future__ import annotations

import argparse
import ast
import base64
import csv
import getpass
import hashlib
import hmac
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
import warnings
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from fnmatch import fnmatchcase
from pathlib import Path
from typing import BinaryIO, Dict, Iterator, List, Optional, Set, TextIO, Tuple, Union

VERSION = "1.1.0.dev0"
SALIDA_LIMPIA, SALIDA_HALLAZGOS, SALIDA_USO, SALIDA_FALLA = 0, 1, 2, 3
GRAVEDADES = ("low", "medium", "high", "critical")
ORDEN = {nombre: posicion for posicion, nombre in enumerate(GRAVEDADES)}
NOMBRE_GRAVEDAD = {"critical": "CRÍTICA", "high": "ALTA", "medium": "MEDIA", "low": "BAJA"}
MAX_MB_POR_DEFECTO = 5
# dist/ y build/ NO se omiten: ahí terminan los bundles de frontend con secretos incrustados.
CARPETAS_OMITIDAS = {".git", "node_modules", ".venv", "venv", ".tox", ".mypy_cache"}

# ---------------------------------------------------------------------------
# Reglas de contenido (Sanigit)
# ---------------------------------------------------------------------------

GENERICA = "generic_secret_assignment"
PALABRAS = rb"(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|CRYPTO_?KEY|PRIVATE_?KEY|ACCESS_?KEY)"
SUFIJOS_NO_SECRETO = (
    rb"(?:ERROR|MSG|MESSAGE|LABEL|TITLE|HINT|HELP|PLACEHOLDER|PROMPT|REGEX|PATTERN|POLICY|"
    rb"DESC|DESCRIPTION|HEADER|URL|URI|PATH|FILE|DIR|TIMEOUT|TTL|LEN|LENGTH|COUNT|ENABLED|DISABLED|MODE)"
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
    rb"\$\{[^}\r\n]+\}|\$\([^)\r\n]+\)|\{\{[^}\r\n]+\}\}|"
    rb"^\$(?:[A-Z_][A-Z0-9_]*|[a-z_][a-z0-9_]*)$|^%[A-Za-z_]\w*%$|^\{(?:env|file):[^{}]+\}$|"
    rb"^\{[A-Za-z_][\w.]*\}$|"
    rb"^(?:os\.environ|process\.env|ENV|env|environ)\[[^\]\r\n]+\]$|"
    rb"^[A-Za-z_][\w.]*\(\s*(?:(?:[\"'][^\"'\r\n]*[\"']|[A-Za-z_][\w.]*)"
    rb"(?:\s*,\s*(?:[\"'][^\"'\r\n]*[\"']|[A-Za-z_][\w.]*|\d+))*)?\s*\)$|"
    rb"^[A-Za-z][A-Za-z0-9+.-]*://[^@]*$|^(?:\./|~/)"
)
ACCESO_ATRIBUTO = re.compile(rb"^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+$")
ACCESO_PREFIJO_COMUN = re.compile(rb"(?i)^(?:self|this|cls|process|import|os|sys|env|config|settings|app|req|ctx)\.")
PASSPHRASE_SEPARADORES = re.compile(rb"^[A-Za-z]+(?:[-_.][A-Za-z]+){2,}$")
SUFIJOS_CONFIG = (".properties", ".yml", ".yaml", ".ini", ".conf", ".cfg", ".env", ".toml", ".json", ".jsonc", ".xml")
FRONT_PUBLICAS = (
    rb"(?:ANON_?KEY|PUBLISHABLE_?KEY|PUBLIC_?KEY|PUBLIC_?(?:API_?KEY|TOKEN)|SITE_?KEY|FIREBASE_API_?KEY|"
    rb"CLIENT_?ID|MEASUREMENT_?ID|POSTHOG|SENTRY_?DSN)"
)
FRONT_SUFIJOS_PUBLICOS = (
    rb"(?:MODEL|URI|ENDPOINT|HOST|REGION|VERSION|ENABLED|DISABLED|FLAG|TIMEOUT|TTL|LENGTH|HEADER|PATH|MODE)"
)
FRONT_SECRETA = (
    rb"(?:VITE|NEXT_PUBLIC|EXPO_PUBLIC|NUXT_PUBLIC|PUBLIC)_"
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


REGLAS_CONTENIDO: Tuple[ReglaContenido, ...] = (
    ReglaContenido(
        "private-key-header",
        "private_key",
        "critical",
        re.compile(rb"-----BEGIN (?:[A-Z0-9]+ ){0,3}PRIVATE KEY(?: BLOCK)?-----"),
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
    ),
    ReglaContenido(
        "anthropic-key",
        "anthropic_key",
        "critical",
        re.compile(rb"(?<![A-Za-z0-9_-])sk-ant-(?:api|admin|sid)\d{2}-[A-Za-z0-9_-]{40,200}(?![A-Za-z0-9_-])"),
        binario=True,
    ),
    ReglaContenido(
        "stripe-secret-key",
        "stripe_key",
        "critical",
        re.compile(rb"(?<![A-Za-z0-9_])(?:sk|rk)_live_[0-9A-Za-z]{24,120}(?![A-Za-z0-9_])"),
        binario=True,
    ),
    ReglaContenido(
        "supabase-access-token",
        "supabase_key",
        "critical",
        re.compile(rb"(?<![A-Za-z0-9_])sbp_[a-f0-9]{40}(?![A-Za-z0-9_])"),
        binario=True,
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
    ),
    ReglaContenido(
        "google-api-key",
        "google_api_key",
        "critical",
        re.compile(rb"(?<![A-Za-z0-9_-])AIzaSy[A-Za-z0-9_-]{30,}"),
        binario=True,
    ),
    ReglaContenido(
        "google-oauth-secret",
        "google_oauth_secret",
        "critical",
        re.compile(rb"(?<![A-Za-z0-9_-])GOCSPX-[A-Za-z0-9_-]{20,}"),
        binario=True,
    ),
    ReglaContenido(
        "jfrog-artifactory",
        "jfrog_artifactory",
        "critical",
        re.compile(rb"(?<![A-Za-z0-9])AKCp[A-Za-z0-9]{20,}"),
        binario=True,
    ),
    ReglaContenido(
        "telegram-bot-token",
        "telegram_token",
        "critical",
        re.compile(rb"(?<![0-9A-Za-z_-])\d{8,10}:AA[A-Za-z0-9_-]{33}(?![A-Za-z0-9_-])"),
        binario=True,
    ),
    ReglaContenido(
        "huggingface-token",
        "huggingface_token",
        "critical",
        re.compile(rb"(?<![A-Za-z0-9_])hf_[A-Za-z0-9]{34,120}(?![A-Za-z0-9_])"),
        binario=True,
    ),
    ReglaContenido(
        "sendgrid-key",
        "sendgrid_key",
        "critical",
        re.compile(rb"(?<![A-Za-z0-9_.-])SG\.[A-Za-z0-9_-]{16,64}\.[A-Za-z0-9_-]{32,128}(?![A-Za-z0-9_-])"),
        binario=True,
    ),
    ReglaContenido(
        "npm-token",
        "npm_token",
        "critical",
        re.compile(rb"(?<![A-Za-z0-9_])npm_[A-Za-z0-9]{36}(?![A-Za-z0-9_])"),
        binario=True,
    ),
    ReglaContenido(
        "pypi-token",
        "pypi_token",
        "critical",
        re.compile(rb"(?<![A-Za-z0-9_-])pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}(?![A-Za-z0-9_-])"),
        binario=True,
    ),
    ReglaContenido(
        "groq-key",
        "groq_key",
        "critical",
        re.compile(rb"(?<![A-Za-z0-9_])gsk_[A-Za-z0-9]{48,120}(?![A-Za-z0-9_])"),
        binario=True,
    ),
    ReglaContenido(
        "polar-token",
        "polar_token",
        "critical",
        re.compile(rb"(?<![A-Za-z0-9_])polar_(?:oat|pat|sk)_[A-Za-z0-9_]{20,120}(?![A-Za-z0-9_])"),
        binario=True,
    ),
    ReglaContenido(
        "connection-password",
        "database_credential",
        "critical",
        re.compile(rb"(?i)(?:" + ESQUEMA_BD + rb"|" + ARTIFACTORY + rb")" + USERINFO),
        entropia=0.0,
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
        re.compile(rb"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
        binario=True,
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
    if MARCADOR.match(valor) or REFERENCIA.search(valor):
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


def _normalizar_unicode(datos: bytes) -> bytes:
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


def es_binario(datos: bytes) -> bool:
    return b"\0" in datos[:8000]


# Clave aleatoria por ejecución: la huella es estable dentro de un mismo informe, pero no se puede
# confirmar por diccionario (no es un SHA-256 sin sal) ni correlacionar entre corridas distintas.
_CLAVE_HUELLA = os.urandom(32)


def huella(valor: bytes) -> str:
    """HMAC-SHA256 truncado con clave por ejecución: reconoce el mismo secreto en varios lugares sin revelarlo."""
    return hmac.new(_CLAVE_HUELLA, valor, hashlib.sha256).hexdigest()[:12]


def _coincidencias(datos: bytes, ruta: str) -> Iterator[Tuple[ReglaContenido, int, int, int]]:
    """Offsets sobre bytes normalizados, antes de agrupar repeticiones en el informe."""
    binario = es_binario(datos)
    config = es_config(ruta)
    for regla in REGLAS_CONTENIDO:
        if (binario and not regla.binario) or (regla.solo_config and not config):
            continue
        for coincidencia in regla.patron.finditer(datos):
            if regla.id == "assignment-quoted" and _clave_con_sufijo_no_secreto(coincidencia):
                continue
            grupo = _grupo_valor(coincidencia)
            if regla.entropia is not None:
                if not grupo or not parece_aleatorio(coincidencia.group(grupo), regla.entropia):
                    continue
            yield regla, coincidencia.start(), *coincidencia.span(grupo)


def escanear_contenido(datos: bytes, ruta: str = "") -> List[Dict]:
    """Busca secretos en un contenido. Devuelve línea, categoría, gravedad, regla y huella; nunca el valor."""
    datos = _normalizar_unicode(datos)
    binario = es_binario(datos)
    encontrados: Dict[Tuple[int, str, str], Dict] = {}
    for regla, inicio, desde, hasta in _coincidencias(datos, ruta):
        huella_secreto = huella(datos[desde:hasta])
        clave = (inicio, regla.categoria, huella_secreto)
        previo = encontrados.get(clave)
        if previo is None or ORDEN[regla.gravedad] > ORDEN[previo["gravedad"]]:
            encontrados[clave] = {"regla": regla.id, "gravedad": regla.gravedad, "huella": huella_secreto}
    filas: Dict[Tuple[Optional[int], str, str], Dict] = {}
    linea, posicion = 1, 0
    for (inicio, categoria, huella_secreto), datos_regla in sorted(encontrados.items()):
        linea += datos.count(b"\n", posicion, inicio)
        posicion = inicio
        linea_hallazgo = None if binario else linea
        clave_fila = (linea_hallazgo, categoria, huella_secreto)
        previo = filas.get(clave_fila)
        if previo is None or ORDEN[datos_regla["gravedad"]] > ORDEN[previo["gravedad"]]:
            filas[clave_fila] = {"linea": linea_hallazgo, "categoria": categoria, **datos_regla}
    # En una misma línea, una categoría concreta describe mejor que la genérica, y service_account_key cubre private_key.
    lineas_concretas = {lin for (lin, cat, _) in filas if cat != GENERICA}
    lineas_cuenta_servicio = {lin for (lin, cat, _) in filas if cat == "service_account_key"}
    resultado: List[Dict] = []
    for (lin, cat, _), fila in filas.items():
        if cat == GENERICA and lin in lineas_concretas:
            continue
        if cat == "private_key" and lin is not None and lin in lineas_cuenta_servicio:
            continue
        resultado.append(fila)
    return resultado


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
    _solo_en_head: bool = field(default=False, init=False, repr=False, compare=False)

    @property
    def descripcion(self) -> str:
        return DESCRIPCION_CATEGORIA.get(self.categoria, self.categoria)

    def como_dict(self) -> Dict:
        fila = asdict(self)
        del fila["_solo_en_head"]
        fila["descripcion"] = self.descripcion
        return fila


@dataclass
class Informe:
    objetivo: str
    generado: str
    hallazgos: List[Hallazgo] = field(default_factory=list)
    archivos_revisados: int = 0
    versiones_historial: int = 0
    omitidos_grandes: List[str] = field(default_factory=list)
    avisos: List[str] = field(default_factory=list)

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
            "hallazgos": [h.como_dict() for h in self.hallazgos],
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
    "SANIGIT_FRASE",
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_EXTERNAL_DIFF",
    "GIT_PAGER",
    "GIT_SSH_COMMAND",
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
    return bool(datos) and datos[:4] == b"PK\x03\x04"


def _hallazgos_de_ruta(
    ruta: str, lugar: str, commit: Optional[str] = None, datos: Optional[bytes] = None
) -> List[Hallazgo]:
    hallazgos = []
    for f in clasificar_ruta(ruta):
        # Un «.key» que es un ZIP es una presentación de Keynote, no una llave privada.
        if f["regla"] == "key-suffix" and ruta.casefold().endswith(".key") and _es_paquete_zip(datos):
            continue
        hallazgos.append(
            Hallazgo(f["gravedad"], f["categoria"], f["regla"], ruta, lugar=lugar, commit=commit, detector="ruta")
        )
    return hallazgos


def _hallazgos_de_contenido(datos: bytes, ruta: str, lugar: str, commit: Optional[str] = None) -> List[Hallazgo]:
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
        )
        for f in escanear_contenido(datos, ruta)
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


def _rutas_locales(carpeta: Path, usar_git: bool) -> List[str]:
    if usar_git:
        salida = _git(carpeta, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
        return sorted({_ruta_bytes_a_texto(r) for r in salida.split(b"\0") if r})
    return sorted(_archivos_de_carpeta(carpeta))


def auditar_carpeta(
    carpeta: Path,
    informe: Informe,
    max_bytes: int,
    patrones_excluir: Tuple[str, ...] = (),
    usar_git: bool = False,
    hashes_por_ruta: Optional[Dict[str, Set[str]]] = None,
) -> Tuple[Set[str], Set[str]]:
    """Revisa los archivos de hoy en disco y devuelve (rutas_revisadas, hashes_blobs_revisados)."""
    rutas_fs = _rutas_locales(carpeta, usar_git)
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
        informe.hallazgos.extend(_hallazgos_de_ruta(ruta, "actual", datos=datos))
        informe.hallazgos.extend(_hallazgos_de_contenido(datos, ruta, "actual"))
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

    def revisar_ruta_head(ruta: str, datos: Optional[bytes]) -> None:
        for h in _hallazgos_de_ruta(ruta, "actual", commit="HEAD", datos=datos):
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
            revisar_ruta_head(ruta, datos)
            if ruta in rutas_borradas_disco:
                informe.archivos_revisados += 1
            for hallazgo in _hallazgos_de_contenido(datos, ruta, "actual", commit="HEAD"):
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
            informe.hallazgos.extend(_hallazgos_de_ruta(ruta, lugar, commit, datos))
            informe.hallazgos.extend(_hallazgos_de_contenido(datos, ruta, lugar, commit))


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

    def revisar_ruta_historica(ruta: str, objeto: str, datos: Optional[bytes]) -> None:
        if ruta in rutas_vistas or ruta not in indice.primer_commit_ruta:
            return
        for h in _hallazgos_de_ruta(ruta, "historial", datos=datos):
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
            revisar_ruta_historica(ruta, objeto, datos)
            for hallazgo in _hallazgos_de_contenido(datos, ruta, "historial"):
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
            commit_info = indice.primer_commit_blob_ruta.get((objeto, hallazgo.archivo))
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
) -> Informe:
    """Audita una carpeta local o una URL de git. Es la función principal para usar desde otro script."""
    if umbral not in ORDEN:
        raise ValueError(f"Umbral desconocido: {umbral}. Usa uno de {', '.join(GRAVEDADES)}.")
    if not math.isfinite(max_mb * 1024 * 1024) or max_mb <= 0:
        raise ValueError("El tamaño máximo (--max-mb) debe ser mayor que 0.")

    informe = Informe(
        objetivo=ocultar_credenciales_url(objetivo),
        generado=datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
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

    orden_minimo = ORDEN[umbral]
    informe.hallazgos = [
        h
        for h in informe.hallazgos
        if ORDEN[h.gravedad] >= orden_minimo and not _ruta_excluida(h.archivo, patrones_excluir)
    ]
    informe.hallazgos.sort(key=lambda h: (-ORDEN[h.gravedad], h.lugar != "actual", h.archivo, h.linea or 0))
    if sin_huella:
        for h in informe.hallazgos:
            h.huella = None
    return informe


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
                fila = hallazgo.como_dict()
                escritor.writerow({clave: _sanitizar_celda_csv(valor) for clave, valor in fila.items()})

    if str(ruta) == "-":
        buffer = io.StringIO()
        volcar(buffer, terminador="\n")
        sys.stdout.write(buffer.getvalue())
    else:
        # utf-8-sig para que Excel en Windows muestre bien los acentos.
        with _destino_informe(ruta).open("x", newline="", encoding="utf-8-sig") as archivo:
            volcar(archivo)


# ---------------------------------------------------------------------------
# Saneamiento reversible. El plan solo contiene archivos de disco.
# ---------------------------------------------------------------------------


class _RevisionManual(Exception):
    """No hay una transformación inequívoca para este archivo."""


@dataclass
class _Cambio:
    ruta: str
    modo: int
    antes: Optional[bytes] = field(repr=False)
    despues: Optional[bytes] = field(repr=False)
    fecha_antes: Optional[int] = None
    fecha_despues: Optional[int] = None

    def inverso(self) -> _Cambio:
        return _Cambio(self.ruta, self.modo, self.despues, self.antes, self.fecha_despues, self.fecha_antes)


def _tramos(datos: bytes, ruta: str, umbral: str) -> List[Tuple[int, int]]:
    """Une detectores del mismo literal sin extender una edición a sus delimitadores."""
    candidatos = sorted(
        (i, -j, regla.id)
        for regla, _, i, j in _coincidencias(datos, ruta)
        if ORDEN[regla.gravedad] >= ORDEN[umbral]
    )
    tramos: List[Tuple[int, int]] = []
    for inicio, negativo, regla in candidatos:
        fin = -negativo
        if regla == "connection-password" and re.compile(rb"""@[^/?#\s"'<>]*@""").match(datos, fin):
            raise _RevisionManual("URI con delimitadores ambiguos")
        if regla == "frontend-bundle-secret-ref":
            raise _RevisionManual("referencia de frontend")
        if tramos and inicio < tramos[-1][1]:
            if fin > tramos[-1][1]:
                raise _RevisionManual("coincidencias cruzadas")
            # Una asignación puede englobar una URI. Conservar el host, usuario y base.
            if regla == "private-key-header" and b"-----END " not in datos[fin:tramos[-1][1]]:
                raise _RevisionManual("clave privada incompleta")
            if regla == "connection-password":
                tramos[-1] = (inicio, fin)
            continue
        if regla == "private-key-header":
            raise _RevisionManual("clave privada sin límites verificados")
        tramos.append((inicio, fin))
    return tramos


def _sustituir(datos: bytes, cambios: List[Tuple[int, int, bytes]]) -> bytes:
    partes = []
    cursor = 0
    for inicio, fin, nuevo in cambios:
        partes.extend((datos[cursor:inicio], nuevo))
        cursor = fin
    partes.append(datos[cursor:])
    return b"".join(partes)


def _sanear_python(datos: bytes, tramos: List[Tuple[int, int]]) -> Tuple[bytes, List[str]]:
    """Solo asignaciones simples de módulo. AST usa offsets de columna en bytes UTF-8."""
    if re.search(rb"coding[:=]\s*[-\w.]+", b"\n".join(datos.split(b"\n", 2)[:2])):
        raise _RevisionManual("codificación declarada en Python")
    arbol = ast.parse(datos)
    inicios = [0] + [m.end() for m in re.finditer(b"\n", datos)]
    cambios = []
    usados = 0
    variables = []
    sufijo = max((len(m[1]) + 1 for m in re.finditer(rb"_sanigit_os(_*)", datos)), default=0)
    alias = "_sanigit_os" + "_" * sufijo
    for nodo in arbol.body:
        if usados == len(tramos):
            break
        if not isinstance(nodo, ast.Assign) or len(nodo.targets) != 1:
            continue
        destino, valor = nodo.targets[0], nodo.value
        if not isinstance(destino, ast.Name) or not isinstance(valor, ast.Constant):
            continue
        if not isinstance(valor.value, str) or not re.fullmatch(r"[a-zA-Z_]\w*", destino.id, re.ASCII):
            continue
        i = inicios[valor.lineno - 1] + valor.col_offset
        j = inicios[valor.end_lineno - 1] + valor.end_col_offset
        if (i + 1, j - 1) != tramos[usados] or datos[i:i + 1] not in (b"'", b'"'):
            continue
        if valor.value.encode() != datos[i + 1:j - 1] or nodo.col_offset != 0:
            continue
        if not cambios:
            salto = b"\r\n" if b"\r\n" in datos else b"\n"
            pos = inicios[nodo.lineno - 1]
            cambios.append((pos, pos, b"import os as " + alias.encode() + salto))
        if (destino.id.upper() == "SANIGIT_FRASE" or destino.id in variables
                or any(_coincidencias(destino.id.encode(), ""))):
            raise _RevisionManual("nombre de variable reservado, sensible o repetido")
        variables.append(destino.id)
        cambios.append((i, j, f'{alias}.environ["{destino.id}"]'.encode()))
        usados += 1
    if usados != len(tramos):
        raise _RevisionManual("se necesita revisar la expresión Python")
    resultado = _sustituir(datos, cambios)
    compile(resultado, "<sanigit>", "exec")
    return resultado, variables


_CADENA_JSON = re.compile(rb'"(?:[^"\\]|\\.)*"')
_SIGUE_DOS_PUNTOS = re.compile(rb"\s*:")
_LINEA_CONFIG = re.compile(
    rb"""[ \t]*(?:export[ \t]+)?[\w.-]+[ \t]*[=:][ \t]*"""
    rb"""(?:"(?P<dq>[^"\\\r\n]*)"|'(?P<sq>[^'\\\r\n]*)'|(?P<uq>[a-zA-Z0-9_./@:+%?=&~-]+))"""
    rb"""(?:[ \t]+#[^\r\n]*)?[ \t]*\r?"""
)


def _valores_editables(datos: bytes, ruta: str) -> Iterator[Tuple[int, int]]:
    if ruta.lower().endswith(".json"):
        json.loads(datos)
        for m in _CADENA_JSON.finditer(datos):
            if not _SIGUE_DOS_PUNTOS.match(datos, m.end()):
                yield m.start() + 1, m.end() - 1
    elif es_config(ruta) and not ruta.lower().endswith((".xml", ".jsonc")):
        offset = 0
        for linea in datos.split(b"\n"):
            m = _LINEA_CONFIG.fullmatch(linea)
            if m and not (ruta.lower().endswith(".toml") and m.group("uq") is not None):
                i, j = m.span(_grupo_valor(m))
                yield offset + i, offset + j
            offset += len(linea) + 1
    elif ruta.lower().endswith((".txt", ".md")):
        yield 0, len(datos)


def _sanear_texto(datos: bytes, ruta: str, tramos: List[Tuple[int, int]]) -> bytes:
    valores = _valores_editables(datos, ruta)
    inicio = fin = -1
    cambios = []
    for i, j in tramos:
        while fin < j:
            inicio, fin = next(valores, (-1, -1))
            if inicio < 0:
                raise _RevisionManual("formato o literal no compatible")
        if i < inicio or (i > inicio and datos[i - 1:i] == b"\\"):
            raise _RevisionManual("literal ambiguo")
        if (i, j) != (inicio, fin) and not ruta.lower().endswith((".txt", ".md")):
            if not (datos[i - 1:i] == b":" and datos[j:j + 1] == b"@" and b"://" in datos[inicio:i]):
                raise _RevisionManual("valor compuesto")
        cambios.append((i, j, b"REDACTED"))
    resultado = _sustituir(datos, cambios)
    if ruta.lower().endswith(".json"):
        json.loads(resultado)
    return resultado


def _proponer(original: bytes, ruta: str, umbral: str) -> Tuple[Optional[bytes], List[str]]:
    datos = _normalizar_unicode(original)
    tramos = _tramos(datos, ruta, umbral)
    if not tramos:
        return None, []
    bom = b"\xef\xbb\xbf" if original.startswith(b"\xef\xbb\xbf") else b""
    if original != bom + datos or b"\0" in datos or b"\r" in datos.replace(b"\r\n", b""):
        raise _RevisionManual("binario o codificación no compatible")
    variables = []
    try:
        datos.decode("utf-8")
        if ruta.lower().endswith(".py"):
            with warnings.catch_warnings():
                warnings.simplefilter("error")
                resultado, variables = _sanear_python(datos, tramos)
        else:
            resultado = _sanear_texto(datos, ruta, tramos)
    except (SyntaxError, ValueError, RecursionError, OverflowError, Warning):
        raise _RevisionManual("sintaxis o codificación no verificable") from None
    if any(ORDEN[r.gravedad] >= ORDEN[umbral] for r, *_ in _coincidencias(resultado, ruta)):
        raise _RevisionManual("persisten coincidencias después del cambio propuesto")
    return bom + resultado, variables


class _FallaSaneamiento(Exception):
    pass


def _es_enlace(estado: os.stat_result) -> bool:
    return stat.S_ISLNK(estado.st_mode) or bool(getattr(estado, "st_file_attributes", 0) & 0x400)


def _archivo_local(raiz: Path, ruta: str) -> Path:
    relativa = Path(ruta)
    if (not relativa.parts or relativa.anchor or relativa.as_posix() != ruta or "\\" in ruta
            or any(p in ("", ".", "..") or p.rstrip(" .").casefold() == ".git" or ":" in p
                   for p in relativa.parts)):
        raise _FallaSaneamiento("Ruta no válida para el saneamiento.")
    carpeta = raiz
    for parte in relativa.parts[:-1]:
        carpeta /= parte
        estado = carpeta.lstat()
        if _es_enlace(estado) or not stat.S_ISDIR(estado.st_mode) or os.path.lexists(carpeta / ".git"):
            raise _FallaSaneamiento("Hay un enlace o un repositorio anidado en la ruta.")
    if raiz.resolve(strict=True) != raiz or carpeta.resolve(strict=True) != carpeta:
        raise _FallaSaneamiento("Cambió la carpeta de destino.")
    return raiz / relativa


def _estado_local(archivo: Path) -> Optional[os.stat_result]:
    try:
        estado = archivo.lstat()
    except FileNotFoundError:
        return None
    if (_es_enlace(estado) or not stat.S_ISREG(estado.st_mode) or estado.st_nlink != 1
            or stat.S_IMODE(estado.st_mode) & ~0o777):
        raise _FallaSaneamiento("Archivo especial, enlace o permisos especiales.")
    return estado


def _comprobar(raiz: Path, cambio: _Cambio) -> Path:
    archivo = _archivo_local(raiz, cambio.ruta)
    estado = _estado_local(archivo)
    if estado is None:
        if cambio.antes is None:
            return archivo
    elif (stat.S_IMODE(estado.st_mode) == cambio.modo and cambio.antes is not None
          and (cambio.fecha_antes is None or estado.st_mtime_ns == cambio.fecha_antes)
          and estado.st_size == len(cambio.antes) and archivo.read_bytes() == cambio.antes):
        return archivo
    raise _FallaSaneamiento("Cambio externo detectado en " + cambio.ruta)


def _escribir_cambio(raiz: Path, cambio: _Cambio) -> None:
    archivo = _comprobar(raiz, cambio)
    if cambio.despues is None:
        archivo.unlink()
        return
    fd, nombre = tempfile.mkstemp(dir=archivo.parent, prefix=".sanigit-")
    temporal = Path(nombre)
    try:
        with os.fdopen(fd, "wb") as flujo:
            flujo.write(cambio.despues)
            flujo.flush()
            os.fsync(flujo.fileno())
        temporal.chmod(cambio.modo)
        if cambio.fecha_despues is not None:
            os.utime(temporal, ns=(temporal.stat().st_atime_ns, cambio.fecha_despues))
        _comprobar(raiz, cambio)
        if cambio.antes is None:
            os.link(temporal, archivo)  # Creación exclusiva, sin reemplazar una alta concurrente.
        else:
            os.replace(temporal, archivo)
    finally:
        temporal.unlink(missing_ok=True)


def _probar_proyecto(raiz: Path, comando: List[str]) -> None:
    """Solo el comando explícito del usuario. Su salida puede contener secretos."""
    entorno = os.environ.copy()
    entorno.pop("SANIGIT_FRASE", None)
    entorno["PYTHONDONTWRITEBYTECODE"] = "1"
    try:
        prueba = subprocess.run(
            comando, cwd=raiz, env=entorno, shell=False, timeout=300,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    except subprocess.TimeoutExpired:
        raise _FallaSaneamiento("Las pruebas superaron los 300 segundos.") from None
    except (OSError, ValueError):
        raise _FallaSaneamiento("No se pudo iniciar el comando de pruebas.") from None
    if prueba.returncode:
        raise _FallaSaneamiento(f"Fallaron las pruebas del proyecto (salida {prueba.returncode}).")


def _ejecutar_lote(raiz: Path, cambios: List[_Cambio], probar: Optional[List[str]] = None) -> None:
    for cambio in cambios:
        _comprobar(raiz, cambio)
    inversos = []
    try:
        for c in cambios:
            inversos.append(c.inverso())
            _escribir_cambio(raiz, c)
        if probar:
            print("Verificando el proyecto con los cambios...", flush=True)
            _probar_proyecto(raiz, probar)
        for inverso in inversos:
            _comprobar(raiz, inverso)
    except (Exception, KeyboardInterrupt) as error:
        for inverso in reversed(inversos):
            try:
                _escribir_cambio(raiz, inverso)
            except (OSError, _FallaSaneamiento):
                # Puede que la escritura no haya ocurrido. Verificar cada original al final.
                continue
        conflictos = []
        for c in cambios:
            try:
                _comprobar(raiz, c)
            except (OSError, _FallaSaneamiento):
                conflictos.append(c.ruta)
        causa = str(error) if isinstance(error, _FallaSaneamiento) else "Operación interrumpida."
        if conflictos:
            raise _FallaSaneamiento(causa + " Reversión incompleta. Conserva el respaldo y revisa "
                                    + ", ".join(conflictos)) from error
        raise _FallaSaneamiento(causa + " Se revirtieron los cambios del lote.") from error


# Las primitivas se cargan solo al aplicar y deshacer. Nunca se pasa una contraseña por argv.
_CABECERA = b"SANIGIT\x01"
_FORMATO = struct.Struct("8s16s12s")  # Versión, sal, nonce


def _cifrado(sal: bytes, crear: bool):
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    except ImportError:
        raise _FallaSaneamiento("Instala el extra sanigit[saneamiento] para aplicar o deshacer.") from None
    frase = os.environ.get("SANIGIT_FRASE")
    if frase is None:
        if not sys.stdin.isatty():
            raise _FallaSaneamiento("Usa una terminal interactiva o define SANIGIT_FRASE.")
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("error", getpass.GetPassWarning)
                frase = getpass.getpass("Frase del respaldo: ")
                if crear and frase != getpass.getpass("Repite la frase: "):
                    raise _FallaSaneamiento("Las frases no coinciden.")
        except getpass.GetPassWarning:
            raise _FallaSaneamiento("Esta terminal no permite ocultar la frase.") from None
    if len(frase) < 12:
        raise _FallaSaneamiento("Usa una frase de al menos 12 caracteres.")
    clave = Scrypt(salt=sal, length=32, n=2**17, r=8, p=1).derive(frase.encode("utf-8"))
    return AESGCM(clave)


def _digest(datos: Optional[bytes]) -> Optional[str]:
    return hashlib.sha256(datos).hexdigest() if datos is not None else None


def _guardar_respaldo(raiz: Path, ruta: Path, cambios: List[_Cambio]) -> None:
    destino = _destino_informe(ruta.expanduser())
    if raiz in destino.parents or es_repo_git(destino.parent):
        raise _FallaSaneamiento("El respaldo debe ir fuera de la carpeta y de todo repositorio Git.")
    filas = [
        [c.ruta, c.modo, c.fecha_antes, base64.b64encode(c.antes).decode("ascii"), _digest(c.despues)]
        for c in cambios
    ]
    datos = json.dumps([str(raiz), filas], separators=(",", ":")).encode("ascii")
    sal, nonce = os.urandom(16), os.urandom(12)
    cifrado = _cifrado(sal, crear=True)
    cabecera = _FORMATO.pack(_CABECERA, sal, nonce)
    contenido = cabecera + cifrado.encrypt(nonce, datos, cabecera)
    with open(destino, "xb", opener=lambda p, f: os.open(p, f, 0o600)) as flujo:
        flujo.write(contenido)
        flujo.flush()
        os.fsync(flujo.fileno())
    if destino.read_bytes() != contenido or cifrado.decrypt(nonce, contenido[_FORMATO.size:], cabecera) != datos:
        raise _FallaSaneamiento("No pude verificar el respaldo. No se aplicó el plan.")


def _leer_respaldo(raiz: Path, ruta: Path) -> List[_Cambio]:
    ruta = ruta.expanduser()
    if _estado_local(ruta) is None:
        raise _FallaSaneamiento("No se encontró el respaldo.")
    contenido = ruta.read_bytes()
    if len(contenido) < _FORMATO.size + 16 or not contenido.startswith(_CABECERA):
        raise _FallaSaneamiento("Formato de respaldo inválido.")
    cabecera = contenido[:_FORMATO.size]
    _, sal, nonce = _FORMATO.unpack(cabecera)
    cifrado = _cifrado(sal, crear=False)
    from cryptography.exceptions import InvalidTag
    try:
        datos = cifrado.decrypt(nonce, contenido[_FORMATO.size:], cabecera)
        origen, filas = json.loads(datos)
        if origen != str(raiz):
            raise _FallaSaneamiento("El respaldo corresponde a otra carpeta.")
        cambios = []
        vistos: Set[Path] = set()
        for nombre, modo, fecha, codificado, esperado in filas:
            archivo = _archivo_local(raiz, nombre)
            if archivo in vistos or not isinstance(modo, int) or modo & ~0o777 or not isinstance(fecha, int):
                raise _FallaSaneamiento("Entrada de respaldo inválida.")
            vistos.add(archivo)
            original = base64.b64decode(codificado, validate=True)
            estado = _estado_local(archivo)
            actual = archivo.read_bytes() if estado is not None else None
            if actual == original and stat.S_IMODE(estado.st_mode) == modo and estado.st_mtime_ns == fecha:
                continue  # Recuperación de una ejecución interrumpida o repetida.
            if _digest(actual) != esperado or (estado and stat.S_IMODE(estado.st_mode) != modo):
                raise _FallaSaneamiento("No se sobrescribirá una edición posterior en " + nombre)
            cambios.append(_Cambio(nombre, modo, actual, original, estado.st_mtime_ns if estado else None, fecha))
        return cambios
    except (InvalidTag, ValueError, TypeError, RecursionError):
        raise _FallaSaneamiento("Frase incorrecta o respaldo dañado. No se modificó el proyecto.") from None


def _planear_saneamiento(raiz: Path, con_git: bool, args: argparse.Namespace) -> Tuple[List[_Cambio], int]:
    patrones = _normalizar_exclusiones(args.excluir)
    limite = int(args.max_mb * 1024 * 1024)
    retiros = set(args.retirar)
    cambios = []
    pendientes = 0
    for ruta in _rutas_locales(raiz, con_git):
        if _ruta_excluida(ruta, patrones) or ruta == ".git":
            continue
        visible = _escapar_control(_ruta_visible(ruta))
        try:
            try:
                archivo = _archivo_local(raiz, ruta)
            except (FileNotFoundError, NotADirectoryError):
                if con_git:
                    continue
                raise
            estado = _estado_local(archivo)
            if estado is None and con_git:
                continue  # Borrado local o checkout parcial.
            if estado is None:
                raise _FallaSaneamiento("El archivo desapareció.")
            if estado.st_size > limite:
                if any(ORDEN[h.gravedad] >= ORDEN[args.umbral] for h in _hallazgos_de_ruta(ruta, "actual")):
                    retiros.discard(ruta)
                    print(f"Ruta sensible · {visible} · aumenta --max-mb antes de retirarla")
                raise _RevisionManual("supera --max-mb")
            datos = archivo.read_bytes()
            if len(datos) != estado.st_size:
                raise _FallaSaneamiento("Cambió el tamaño durante la lectura.")
            alertas = [h for h in _hallazgos_de_ruta(ruta, "actual", datos=datos)
                       if ORDEN[h.gravedad] >= ORDEN[args.umbral]]
            if ruta in retiros and alertas:
                retiros.remove(ruta)
                resultado = None
                accion = "Retirar del disco"
            else:
                if alertas:
                    print(f"Ruta sensible · {visible} · usa --retirar solo si puedes prescindir del archivo")
                    pendientes += 1
                resultado, variables = _proponer(datos, ruta, args.umbral)
                if resultado is None:
                    continue
                accion = "Redactar"
                if variables:
                    faltan = [v for v in variables if not os.environ.get(v)]
                    accion = "Usar entorno (" + ", ".join(variables) + ")"
                    if faltan:
                        aviso = "configura primero " + ", ".join(faltan)
                        if args.aplicar:
                            raise _RevisionManual(aviso)
                        accion += " · " + aviso
            if not estado.st_mode & stat.S_IWUSR:
                raise _RevisionManual("archivo de solo lectura")
            cambios.append(_Cambio(ruta, stat.S_IMODE(estado.st_mode), datos, resultado, estado.st_mtime_ns))
            print(f"{accion} · {visible}")
        except (_RevisionManual, _FallaSaneamiento) as error:
            pendientes += 1
            print(f"Revisar · {visible} · {_escapar_control(str(error))}")
    if retiros:
        raise ValueError("Cada --retirar requiere una ruta sensible exacta del plan, sin exclusiones.")
    return cambios, pendientes


def _saneamiento(args: argparse.Namespace) -> int:
    if args.staged or es_url(args.objetivo) or args.json or args.csv or args.permitir_omitidos:
        raise ValueError("El saneamiento requiere disco local sin --staged, exportaciones ni --permitir-omitidos.")
    if not math.isfinite(args.max_mb * 1024 * 1024) or args.max_mb <= 0:
        raise ValueError("--max-mb debe ser un número positivo y finito.")
    if not args.sanear and (args.aplicar or args.retirar):
        raise ValueError("--aplicar y --retirar requieren --sanear.")
    if args.probar is not None and (not args.probar or not args.aplicar):
        raise ValueError("--probar requiere --sanear --aplicar y un comando de pruebas al final.")
    if args.deshacer and (args.excluir or args.umbral != "low" or args.max_mb != MAX_MB_POR_DEFECTO):
        raise ValueError("--deshacer restaura el lote completo y no admite filtros.")
    raiz = Path(args.objetivo).expanduser().resolve()
    if not raiz.is_dir() or any(p.casefold() == ".git" for p in raiz.parts):
        raise ValueError("Se requiere una carpeta de trabajo local.")
    con_git = es_repo_git(raiz)
    if con_git and _git(raiz, "rev-parse", "--is-inside-work-tree").strip() != b"true":
        raise ValueError("No se pueden sanear metadatos Git ni repositorios bare.")
    if args.deshacer:
        cambios = _leer_respaldo(raiz, args.deshacer)
        _ejecutar_lote(raiz, cambios)
        print(f"Archivos restaurados y verificados: {len(cambios)}. El contenido original puede incluir secretos.")
        return SALIDA_LIMPIA

    print("Saneamiento local · el índice, HEAD y el historial quedan fuera del plan.")
    cambios, pendientes = _planear_saneamiento(raiz, con_git, args)
    if not args.aplicar:
        print(f"Vista previa · {len(cambios)} cambio(s) · {pendientes} aviso(s) · sin escrituras.")
        return SALIDA_HALLAZGOS if cambios or pendientes else SALIDA_LIMPIA
    if cambios:
        if args.probar:
            print("Comprobando las pruebas antes de modificar el proyecto...", flush=True)
            _probar_proyecto(raiz, args.probar)
        _guardar_respaldo(raiz, args.aplicar, cambios)
        _ejecutar_lote(raiz, cambios, args.probar)
        if args.probar:
            print("Las pruebas del proyecto pasaron antes y después del saneamiento.")
        else:
            print("No se ejecutaron pruebas del proyecto. Usa --probar para comprobar y revertir si fallan.")
        print("Para deshacer usa --deshacer con el mismo respaldo.")
    print(f"Cambios verificados en disco: {len(cambios)} · avisos pendientes: {pendientes}.")
    return SALIDA_HALLAZGOS if pendientes else SALIDA_LIMPIA


def main(argv: Optional[List[str]] = None) -> int:
    for flujo in (sys.stdout, sys.stderr):
        if hasattr(flujo, "reconfigure"):
            flujo.reconfigure(errors="replace")
    parser = argparse.ArgumentParser(
        prog="sanigit",
        allow_abbrev=False,
        description="Audita un repositorio de git (carpeta local o URL) en busca de secretos y archivos sensibles, "
        "en la versión actual y en todo el historial. Nunca muestra el valor de un secreto.",
    )
    parser.add_argument("objetivo", help="Carpeta local (por ejemplo . o C:\\ruta\\repo) o URL de git.")
    modo = parser.add_mutually_exclusive_group()
    modo.add_argument("--sanear", action="store_true", help="Previsualiza el saneamiento local sin escribir.")
    modo.add_argument("--deshacer", type=Path, metavar="RESPALDO",
                      help="Restaura un lote cifrado si no hay cambios posteriores.")
    parser.add_argument("--aplicar", type=Path, metavar="RESPALDO",
                        help="Aplica --sanear tras crear un respaldo cifrado nuevo fuera del proyecto.")
    parser.add_argument("--retirar", action="append", default=[], metavar="RUTA",
                        help="Incluye en --sanear el retiro de un archivo sensible por ruta exacta (repetible).")
    parser.add_argument("--probar", nargs=argparse.REMAINDER, metavar="COMANDO",
                        help="Al final de --sanear --aplicar, ejecuta un comando de confianza antes y después. "
                             "Si falla después, revierte el lote.")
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
        help="No incluye la huella (HMAC-SHA256 truncado con clave por ejecución) de cada secreto en la salida "
        "(más privacidad; impide correlacionar el mismo secreto entre varias ubicaciones).",
    )
    parser.add_argument("--version", action="version", version="sanigit " + VERSION)
    try:
        args = parser.parse_args(argv)
    except SystemExit as salida:
        return SALIDA_LIMPIA if salida.code in (0, None) else SALIDA_USO
    if args.sanear or args.deshacer or args.aplicar or args.retirar or args.probar is not None:
        try:
            return _saneamiento(args)
        except ValueError as error:
            print(_escapar_control(str(error)), file=sys.stderr)
            return SALIDA_USO
        except (_FallaSaneamiento, FallaGit) as error:
            print(_escapar_control(str(error)), file=sys.stderr)
        except (OSError, RuntimeError, OverflowError, EOFError, KeyboardInterrupt):
            print("No se pudo completar el saneamiento. Comprueba el respaldo, las rutas y permisos.", file=sys.stderr)
        return SALIDA_FALLA
    if args.fallar_si_omitidos and args.permitir_omitidos:
        print("--fallar-si-omitidos y --permitir-omitidos son incompatibles.", file=sys.stderr)
        return SALIDA_USO
    if args.json and args.csv and str(args.json) == "-" and str(args.csv) == "-":
        print("No se puede usar '-' simultáneamente en --json y --csv.", file=sys.stderr)
        return SALIDA_USO
    try:
        destinos = [_destino_informe(r) for r in (args.json, args.csv) if r and str(r) != "-"]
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
    destino_humano = sys.stderr if salida_a_stdout else sys.stdout
    imprimir(informe, args.umbral, archivo=destino_humano)
    try:
        if args.json:
            escribir_json(informe, args.json, args.umbral)
            if str(args.json) != "-":
                print("Informe JSON: " + _escapar_control(str(args.json)), file=destino_humano)
        if args.csv:
            escribir_csv(informe, args.csv, args.umbral)
            if str(args.csv) != "-":
                print("Hallazgos CSV: " + _escapar_control(str(args.csv)), file=destino_humano)
    except (OSError, RuntimeError) as error:
        return _error_informe(error)
    hay = any(ORDEN[h.gravedad] >= ORDEN[args.umbral] for h in informe.hallazgos)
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
