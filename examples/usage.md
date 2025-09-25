# Ejemplos de uso del escáner de puertos

A continuación, algunos comandos prácticos. Ejecútelos desde la raíz del proyecto.

- TCP y UDP en localhost (1-1024), exportando resultados y modo verbose:
```powershell
python -m src.port_scanner --host 127.0.0.1 --ports 1-1024 --protocol both --timeout 0.5 --workers 200 --verbose --out-json results.json --out-csv results.csv
```

- Solo TCP en puertos 22,80,443:
```powershell
python -m src.port_scanner --host localhost --ports 22,80,443 --protocol tcp --timeout 1
```

- Solo UDP en puerto 53 (DNS):
```powershell
python -m src.port_scanner --host 127.0.0.1 --ports 53 --protocol udp --timeout 1
```

- Ejemplo de error por rango mal formado:
```powershell
python -m src.port_scanner --host 127.0.0.1 --ports 1000-500
```
