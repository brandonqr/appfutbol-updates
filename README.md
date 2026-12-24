# appfutbol-updates

Rutina diaria (GitHub Actions, 06:00 UTC) que sondea los proveedores y publica `manifest.json`.
Solo Python 3 (stdlib) y `openssl`.

El repositorio es público: la configuración de sondeo (claves, IV, `lora`, tokens y
constantes de los codecs) **no** está aquí. Vive en el secreto `PROVIDER_PROBE_CONFIG_JSON`.

## Uso

```sh
python3 -m unittest discover -s . -v
python3 update_manifest.py --local-config <sports-sources.json> --output manifest.json
python3 update_manifest.py --validate-only manifest.json
```

## Crear o renovar el secreto

Las constantes de los codecs se leen de los fuentes Java de la app (`--java-src`; por defecto
`../ui/src/com/rblive/redesign` respecto al fichero de `--local-config`).

```sh
python3 update_manifest.py --local-config <sports-sources.json> --export-probe-config /ruta/fuera/del/repo/probe.json
gh secret set PROVIDER_PROBE_CONFIG_JSON -R brandonqr/appfutbol-updates < /ruta/fuera/del/repo/probe.json
rm /ruta/fuera/del/repo/probe.json
```

## Publicar una versión de la app

`app_update` se conserva entre ejecuciones. Se cambia con `--version-code`, `--version-name`,
`--min-version-code`, `--force`/`--no-force`, `--apk-url`, `--apk-sha256` y `--changelog`.

## Comportamiento

- Fuente sin eventos vigentes, con error HTTP o sin decodificar: `enabled: false` y `reason`.
- Si ningún proveedor alternativo responde y ya hay un manifiesto válido, falla sin
  sobrescribirlo (`--allow-empty` lo permite).
- Antes de escribir se comprueba que no haya campos ni valores privados.
- `reason` refleja lo visto desde el runner (nube), que puede diferir de la red del usuario.
