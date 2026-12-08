# Análisis de tráfico y vulnerabilidades de red

Laboratorio con Wireshark, Nmap y Metasploitable 2 en una red aislada. El objetivo es demostrar qué se expone cuando los servicios usan protocolos sin cifrar (FTP, Telnet, HTTP) y documentar cómo mitigarlo.

> ⚠️ Metasploitable es una máquina vulnerable a propósito. Úsala solo en una red interna aislada (host-only o red NAT interna), nunca conectada a Internet.

## Topología

| Máquina | Rol | Red |
|---|---|---|
| Kali Linux | Atacante / analista (Wireshark, Nmap) | 192.168.56.0/24 (host-only) |
| Metasploitable 2 | Objetivo con servicios legacy | 192.168.56.0/24 (host-only) |

## 1. Reconocimiento con Nmap

```bash
nmap -sn 192.168.56.0/24                                     # descubrimiento de hosts
sudo nmap -sS -sV -O -p- 192.168.56.101 -oN nmap_full.txt    # puertos, versiones y sistema operativo
nmap --script ftp-anon,ftp-vsftpd-backdoor -p21 192.168.56.101
nmap --script http-enum -p80 192.168.56.101
```

## 2. Captura del tráfico

```bash
sudo tshark -i eth1 -f "host 192.168.56.101" -w lab.pcap
```

Mientras se captura, se genera tráfico desde Kali: login FTP, sesión Telnet y acceso HTTP con autenticación.

## 3. Análisis

Filtros de Wireshark utilizados:

| Objetivo | Filtro |
|---|---|
| Credenciales FTP | `ftp.request.command == "USER" \|\| ftp.request.command == "PASS"` |
| Telnet | `telnet` y después *Follow → TCP Stream* |
| HTTP Basic | `http.authorization` |
| Handshake TCP | `tcp.flags.syn == 1` |
| Resolución ARP / DNS | `arp \|\| dns` |

El script [`ftp_creds.sh`](ftp_creds.sh) automatiza la extracción con `tshark`:

```bash
./ftp_creds.sh lab.pcap
```

## 4. Hallazgos y mitigación

| Servicio | Riesgo | Severidad | Mitigación |
|---|---|---|---|
| FTP (21) | Credenciales y datos en claro | Alta | Deshabilitar y migrar a SFTP o FTPS |
| Telnet (23) | Sesión completa legible | Crítica | Deshabilitar y usar SSH con clave pública |
| HTTP (80) | Autenticación Basic en Base64 | Alta | Forzar HTTPS (TLS) y HSTS |
| Red plana | Cualquier host ve el tráfico | Media | Segmentar con VLANs y ACLs |

## Evidencias

<!-- Añade aquí tus capturas de pantalla de Wireshark y la salida de nmap (nmap_full.txt). -->
