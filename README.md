# secret-leak-detector

Detector de secretos para la terminal: revisa tu código **antes de subirlo** y avisa si encuentra API keys, tokens, claves privadas o contraseñas escritas a mano. Escrito en Python, solo con la librería estándar.

## Qué detecta

| Regla | Ejemplo de formato |
|---|---|
| `github-token` | tokens `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_` |
| `github-fine-grained-pat` | tokens `github_pat_...` |
| `aws-access-key-id` / `aws-secret-access-key` | claves de acceso de AWS |
| `openai-api-key` | claves `sk-...` |
| `slack-token` | tokens `xoxb-`, `xoxp-`, ... |
| `google-api-key` | claves `AIza...` |
| `stripe-secret-key` | claves `sk_live_...` |
| `private-key` | bloques `BEGIN ... PRIVATE KEY` |
| `url-credentials` | `protocolo://usuario:<clave>@host` |
| `generic-secret` | `password = "..."`, `api_key: '...'`, etc. con alta entropía |

Características:

- Los valores encontrados se muestran **enmascarados** (`AKIA********3456`), para que el informe no filtre el secreto.
- Ignora placeholders (`TU_PASSWORD`, `${TOKEN}`, `example`, `changeme`...) y valores de baja entropía.
- Salta carpetas como `.git`, `node_modules`, `venv`, archivos binarios y archivos de más de 1 MiB.
- Código de salida `1` si hay hallazgos: sirve como hook `pre-commit` o paso de CI.
- Salida en texto o JSON.

## Instalación

Requiere Python 3.8 o superior. No tiene dependencias.

```bash
git clone https://github.com/h1p4/secret-leak-detector.git
cd secret-leak-detector
python secret_leak_detector.py --help
```

## Uso

```bash
# Revisar la carpeta actual
python secret_leak_detector.py

# Revisar carpetas o archivos concretos
python secret_leak_detector.py src/ config.py

# Solo lo que está en el stage de git (ideal antes de commitear)
python secret_leak_detector.py --staged

# Excluir rutas (se puede repetir)
python secret_leak_detector.py . --exclude "tests/*" --exclude "*.lock"

# Informe JSON para CI
python secret_leak_detector.py . --format json

# Ver las reglas disponibles
python secret_leak_detector.py --list-rules
```

Ejemplo de salida:

```
src/settings.py:12: [high] AWS access key ID (aws-access-key-id) -> AKIA********3456
src/db.py:4: [medium] Credentials embedded in URL (url-credentials) -> ********

2 posible(s) secreto(s) en 18 archivo(s) revisado(s).
```

Códigos de salida: `0` sin hallazgos, `1` con hallazgos, `2` error (ruta inexistente, no es un repo git...).

### Como hook pre-commit

Dentro de la raíz de tu repositorio:

```bash
python /ruta/a/secret_leak_detector.py --install-hook
```

Crea `.git/hooks/pre-commit` (no sobrescribe uno existente). A partir de ahí, cada `git commit` revisa los archivos en stage y se bloquea si encuentra algo.

### Falsos positivos

Añade el comentario `secret-scan: ignore` en la línea para que no se reporte:

```python
EXAMPLE_KEY = "valor-de-prueba-123456"  # secret-scan: ignore
```

## Tests

```bash
python -m unittest -v
```

Los tests usan solo directorios temporales y los secretos de prueba se construyen en tiempo de ejecución (no hay credenciales en el código).

## Limitaciones

Es una herramienta heurística: puede tener falsos positivos y no sustituye a soluciones completas como el *secret scanning* de GitHub. Si un secreto ya se subió, **revócalo**: borrarlo del código no basta.

## Licencia

MIT. Ver [LICENSE](LICENSE).
