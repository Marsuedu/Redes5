# Proyecto: Escáner de Puertos TCP/UDP (CLI)

Nivel: Media

Este proyecto proporciona un escáner de puertos TCP y UDP por línea de comandos (CLI) con concurrencia, validación de entradas, timeouts configurables y exportación de resultados a JSON/CSV.

ADVERTENCIA LEGAL Y DE SEGURIDAD
- Escanee únicamente hosts/servidores sobre los que tenga autorización explícita.
- El escaneo de puertos puede activar alertas de seguridad, bloquear su IP o violar políticas/leyes si se realiza sin permiso.
- Este programa genera tráfico TCP/UDP. En redes con políticas estrictas, solicite aprobación previa y coordine ventanas de mantenimiento.

Características
- Host objetivo (DNS o IP) configurable.
- Rango de puertos configurable: rangos (20-1024), listas (22,80,443) o combinaciones (20-25,53,123).
- Protocolos: TCP, UDP o ambos.
- Concurrencia con ThreadPoolExecutor para acelerar el escaneo.
- Timeouts por puerto configurables.
- UDP: clasificación best-effort (open, closed, open|filtered) con explicación de limitaciones.
- Modo verbose y exportación a JSON/CSV.
- Manejo de errores y validación de entradas.

Requisitos
- Python 3.9 o superior.
- No requiere dependencias externas (solo librerías estándar).

Estructura de carpetas
- `src/` código fuente
- `tests/` pruebas/ejemplos automatizados simples
- `examples/` comandos y salidas de ejemplo
- `results.json` y/o `results.csv` archivo(s) de resultados de ejemplo

Instalación y ejecución
1) Clonar o copiar la carpeta del proyecto.
2) Ejecutar desde la raíz del proyecto:

Ejemplos de uso
- Escanear localhost en puertos 1-1024 (ambos protocolos):
  ```bash
  python -m src.port_scanner --host 127.0.0.1 --ports 1-1024 --protocol both --timeout 0.5 --workers 200 --verbose --out-json results.json --out-csv results.csv
  ```
- Escanear puertos específicos por lista:
  ```bash
  python -m src.port_scanner --host localhost --ports 22,80,443 --protocol tcp --timeout 1
  ```
- Escanear un puerto UDP conocido (DNS 53):
  ```bash
  python -m src.port_scanner --host 8.8.8.8 --ports 53 --protocol udp --timeout 1
  ```
- Manejo de errores (rango mal formado):
  ```bash
  python -m src.port_scanner --host 127.0.0.1 --ports 1000-500
  ```

Parámetros principales (CLI)
- `--host` Host objetivo (IP o nombre DNS). Obligatorio.
- `--ports` Puertos a escanear. Obligatorio. Ej: `20-1024`, `22,80,443`, `20-25,53,123`.
- `--protocol` `tcp`, `udp` o `both` (predeterminado: `both`).
- `--timeout` Timeout por puerto en segundos (predeterminado: 1.0).
- `--workers` Número de hilos concurrentes (predeterminado: 200).
- `--verbose` Modo detallado de progreso por stderr.
- `--out-json` Ruta de salida JSON.
- `--out-csv` Ruta de salida CSV.

Detalles técnicos
- TCP: Se utiliza `socket.connect_ex` con timeout para determinar si un puerto está `open` (conexión exitosa) o `closed` (rechazado, timeout u otros errores).
- UDP: Se envía un datagrama vacío y se espera respuesta:
  - Respuesta UDP recibida: `open`.
  - ICMP Port Unreachable (según SO puede verse como `ConnectionRefusedError`/`ConnectionResetError`): `closed`.
  - Sin respuesta (timeout): `open|filtered` (el puerto podría estar abierto pero el servicio no responde a la sonda o un firewall filtra el tráfico).
- Concurrencia: `concurrent.futures.ThreadPoolExecutor` con workers configurables.

Limitaciones conocidas
- UDP: Identificar estados con precisión es difícil sin raw sockets y privilegios elevados. Este escáner clasifica de forma conservadora como `open|filtered` ante ausencia de respuesta.
- Firewalls/NAT pueden alterar resultados (paquetes perdidos, rate limiting de ICMP, etc.).
- En algunos sistemas, detectar ICMP requiere permisos adicionales; los errores pueden no reflejarse de manera consistente.

Salida de resultados
- Consola: resumen de puertos abiertos por protocolo.
- JSON: detalla cada puerto con `protocol`, `port`, `state`, `reason` y metadatos (fecha, host, protocolo).
- CSV: columnas `protocol,port,state,reason`.

Pruebas simples incluidas
- `tests/test_scans.py` ejecuta escaneos de ejemplo y valida que el programa corre y produce salida sin excepciones para:
  - localhost 1-1024
  - 127.0.0.1 puerto 22 (si está abierto)
  - UDP 53 (DNS) sobre 127.0.0.1 (clasificación e interpretación)
  - Rango mal formado (debe producir error claro)

Riesgos y mitigaciones
- Tráfico: El escaneo genera paquetes TCP/UDP. Use `--timeout` y `--workers` moderados para no sobrecargar la red o gatillar IDS/IPS.
- Legalidad: Limítese a hosts con autorización.
- Registro: Guarde resultados en JSON/CSV para trazabilidad.

Créditos y licencia
- Autor: Proyecto educativo para prácticas de redes.
- Licencia: MIT (personalizable por el docente).
