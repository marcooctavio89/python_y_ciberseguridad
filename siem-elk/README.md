# SIEM centralizado con la pila ELK

Recogida y análisis centralizado de eventos de seguridad: Elasticsearch 8 (un solo nodo) y Kibana en Ubuntu Server, Winlogbeat en los equipos Windows y rsyslog para los servidores Linux.

## Arquitectura

```
Windows (Winlogbeat) ─┐
                      ├──► Elasticsearch 8, nodo único (TLS) ──► Kibana (dashboards y alertas)
Linux (rsyslog) ──────┘
```

## 1. Elasticsearch y Kibana en Ubuntu Server

```bash
wget -qO - https://artifacts.elastic.co/GPG-KEY-elasticsearch | sudo gpg --dearmor -o /usr/share/keyrings/elastic.gpg
echo "deb [signed-by=/usr/share/keyrings/elastic.gpg] https://artifacts.elastic.co/packages/8.x/apt stable main" \
  | sudo tee /etc/apt/sources.list.d/elastic-8.x.list
sudo apt update && sudo apt install elasticsearch kibana
# Nodo único: en /etc/elasticsearch/elasticsearch.yml
#   discovery.type: single-node
#   (y comentar la línea cluster.initial_master_nodes que crea el instalador)
sudo systemctl enable --now elasticsearch
# Elasticsearch 8 genera TLS y la contraseña de 'elastic' durante la instalación.
sudo /usr/share/elasticsearch/bin/elasticsearch-create-enrollment-token -s kibana
sudo systemctl enable --now kibana

curl --cacert /etc/elasticsearch/certs/http_ca.crt -u elastic https://localhost:9200/_cluster/health?pretty
```

Con un solo nodo las réplicas no se pueden asignar y el clúster se queda en `yellow`. Para que pase a `green` hay que poner las réplicas a 0 en los índices de los Beats:

```bash
curl --cacert /etc/elasticsearch/certs/http_ca.crt -u elastic -X PUT \
  "https://localhost:9200/_index_template/sin-replicas" -H 'Content-Type: application/json' -d '{
  "index_patterns": ["winlogbeat-*", "filebeat-*"],
  "priority": 1,
  "template": { "settings": { "number_of_replicas": 0 } }
}'
```

## 2. Winlogbeat en los clientes Windows

Configuración en [`winlogbeat.yml`](winlogbeat.yml):

```powershell
.\install-service-winlogbeat.ps1
.\winlogbeat.exe test config -c .\winlogbeat.yml
.\winlogbeat.exe setup -e        # carga plantillas y dashboards en Kibana
Start-Service winlogbeat
```

Eventos recogidos:

| ID | Significado |
|---|---|
| 4624 / 4625 | Inicio de sesión correcto / fallido |
| 4672 | Inicio de sesión con privilegios especiales |
| 4720 / 4728 / 4732 | Usuario creado / añadido a un grupo privilegiado |
| 4740 | Cuenta bloqueada |

## 3. Consultas KQL en Kibana

```
event.code : "4625"                                        # todos los fallos de login
event.code : "4625" and source.ip : *                      # fallos con IP de origen (mapa por geo)
event.code : ("4728" or "4732") and group.name : "Admins. del dominio"
event.code : "4672" and not user.name : ("SYSTEM" or "LOCAL SERVICE")
```

## 4. Reglas de alerta

- Más de 10 eventos `4625` desde la misma IP en 5 minutos → posible fuerza bruta.
- Cualquier `4728` o `4732` en un grupo privilegiado → escalada de privilegios.
- Un `4624` de tipo 10 (RDP) fuera del horario laboral.

## Evidencias

<!-- Añade aquí capturas de los dashboards de Kibana y de las alertas disparadas. -->
