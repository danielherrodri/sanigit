# Exportación compatible con Harden v1

Sanigit 1.0.4 y 1.1.0 conservan su archivo único y su CLI. El normalizador vive en Lacre.
Para una auditoría estática completa, ejecutar en un checkout limpio y fijar el SHA completo antes y después.
Guardar la salida fuera del proyecto y usar un destino nuevo. Por ejemplo, en Bash con las rutas ya definidas,

```bash
sha=$(git -C "$repo" rev-parse HEAD) || exit 3
rc=0
python3 sanigit.py "$repo" --json "$salida" --sin-huella || rc=$?
[ "$rc" -le 1 ] || exit "$rc"
[ "$sha" = "$(git -C "$repo" rev-parse HEAD)" ] || exit 3
python3 "$lacre/scripts/harden_evidence.py" sanigit "$salida" --commit "$sha" --exit-code "$rc"
```

No rebajar el umbral ni usar exclusiones, `--solo-actual` o `--staged` al declarar una auditoría completa.
El JSON original no acredita esas opciones ni el SHA. El ejecutor que captura la salida debe comprobarlos.
Sanigit funciona con Python 3.8+. El normalizador externo de Lacre usa Python 3.11+.

| Sanigit | Harden |
| --- | --- |
| `herramienta` | `engine` y `engine_version` |
| `hallazgos[].regla`, `gravedad` | `rule_id`, `severity` |
| `detector`, `lugar` | `category` y `source` |
| `archivo`, `linea`, `commit` | `location` seudonimizada |
| `suprimidos` más `ignorados_baseline` | `suppressed` |
| `omitidos_por_tamano`, `avisos` | Motivos de cobertura parcial |
| `resumen` | Contraste con las filas por gravedad |

Harden trata las excepciones pendientes como cobertura incompleta. Esto no cambia los códigos de salida de Sanigit.
No se comparte el JSON original, que puede contener rutas o metadatos personales.
