# Política de Seguridad (Security Policy)

## Versiones soportadas

| Versión | Soporte de seguridad |
| :---: | --- |
| `1.0.x` | Soportada activamente |
| `< 1.0.0` | Sin soporte |

## Reporte privado de vulnerabilidades

**Por favor, no abras un Issue público para reportar vulnerabilidades de seguridad** (por ejemplo: evasión de aislamiento en subprocesos `git`, inyección de comandos/fórmulas, fuga de secretos en claro o denegación de servicio por expresiones regulares / *ReDoS*).

Utiliza el canal confidencial integrado de GitHub (**Private Vulnerability Reporting**):

- **Reportar en privado:** <https://github.com/danielherrodri/sanigit/security/advisories/new>

### Qué incluir en el reporte

1. Versión exacta afectada (`sanigit --version`) y sistema operativo / versión de Python y Git.
2. Prueba de concepto (PoC) mínima reproducible con **secretos sintéticos** (nunca credenciales reales).
3. Impacto técnico esperado y, opcionalmente, propuesta de mitigación.

Recibirás acuse de recibo en un plazo objetivo de **48 horas** y coordinaremos el parche y la publicación del *Security Advisory* antes de cualquier divulgación pública.

## Verificación de integridad de releases

Cada release oficial adjunta `SHA256SUMS.txt` y atestaciones criptográficas **SLSA Build Provenance** de GitHub Actions:

```bash
# 1. Verificar checksum SHA-256
grep "  sanigit.py$" SHA256SUMS.txt | sha256sum -c -

# 2. Verificar origen criptográfico del artefacto con GitHub CLI
gh attestation verify sanigit.py --owner danielherrodri
```
