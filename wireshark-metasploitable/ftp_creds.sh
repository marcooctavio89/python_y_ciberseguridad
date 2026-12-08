#!/usr/bin/env bash
# Extrae de una captura las credenciales que viajan en claro por FTP, Telnet y HTTP Basic.
# Uso: ./ftp_creds.sh captura.pcap
set -euo pipefail
pcap="${1:?Uso: $0 captura.pcap}"

echo "== FTP (USER / PASS)"
tshark -r "$pcap" -Y 'ftp.request.command == "USER" || ftp.request.command == "PASS"' \
  -T fields -e frame.time_relative -e ip.src -e ip.dst -e ftp.request.command -e ftp.request.arg

echo; echo "== HTTP Basic Auth"
tshark -r "$pcap" -Y 'http.authorization' -T fields -e ip.src -e http.host -e http.authbasic

echo; echo "== Sesiones Telnet (flujos TCP/23)"
tshark -r "$pcap" -q -z conv,tcp -Y 'tcp.port == 23'
