# auth-log-audit

Script en Python para auditar los accesos SSH de un servidor Linux a partir de `/var/log/auth.log`.

Detecta:

- **Fuerza bruta**: IPs que superan un umbral de contraseñas fallidas.
- **Enumeración de usuarios**: intentos con usuarios que no existen.
- **Posible intrusión**: una IP que supera el umbral y después **inicia sesión** correctamente.

Genera un informe por terminal, opcionalmente un JSON para el SOC y las reglas de bloqueo para UFW o iptables. Las reglas **solo se imprimen**, no se aplican: las revisa el administrador.

Solo usa la biblioteca estándar de Python 3.10+.

## Uso

```bash
sudo python3 auth_audit.py -f /var/log/auth.log
python3 auth_audit.py -f ejemplo_auth.log --threshold 5 --json informe.json --block ufw

# Logs rotados y comprimidos
zcat /var/log/auth.log.*.gz | python3 auth_audit.py -f -
```

| Opción | Descripción |
|---|---|
| `-f`, `--file` | Ruta del log, o `-` para leer de la entrada estándar |
| `-t`, `--threshold` | Fallos por IP a partir de los que se alerta (por defecto 5) |
| `--json RUTA` | Guarda el informe completo en JSON |
| `--block ufw\|iptables` | Imprime reglas de bloqueo para las IPs sospechosas (IPv4 e IPv6) |

Código de salida: `0` sin alertas, `1` con alertas y `2` si hay un error de lectura. Así se puede usar desde `cron` o desde un sistema de monitorización.

## Ejemplo

Con el log de prueba incluido (`ejemplo_auth.log`):

```
$ python3 auth_audit.py -f ejemplo_auth.log --block ufw
Líneas leídas: 75  ·  eventos sshd: 74  ·  IPs distintas: 4  ·  fallos totales: 65

IP                                        FALLOS  USUARIOS MÁS PROBADOS
--------------------------------------------------------------------------------
203.0.113.45                                  47  root (47)
2001:db8::bad                                  9  deploy (9)
198.51.100.7                                   6  admin (1), oracle (1), test (1)

[ALERT] IP 203.0.113.45 excedió el límite (47 intentos fallidos)
[ALERT] IP 2001:db8::bad excedió el límite (9 intentos fallidos)
[ALERT] IP 198.51.100.7 excedió el límite (6 intentos fallidos)
[CRITICAL] 2001:db8::bad superó el umbral y después inició sesión: deploy (password, Dec  8 03:12:56)

# Reglas propuestas (revisar antes de aplicar):
sudo ufw deny from 203.0.113.45 to any port 22 proto tcp
sudo ufw deny from 2001:db8::bad to any port 22 proto tcp
sudo ufw deny from 198.51.100.7 to any port 22 proto tcp
```

Las IPs del ejemplo son de los rangos reservados para documentación (RFC 5737 y RFC 3849).

## Formatos soportados

- Cabecera syslog clásica: `Dec  8 03:10:01 host sshd[123]: …`
- Cabecera ISO 8601 de rsyslog moderno: `2026-12-08T03:10:01.123+01:00 host sshd[123]: …`
- Mensajes `Failed password/publickey`, `Invalid user` y `Accepted password/publickey`. También se reconoce el proceso `sshd-session` de OpenSSH 9.8 o superior.

## Tests

```bash
python3 -m unittest -v test_auth_audit
```
