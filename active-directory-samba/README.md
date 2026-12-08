# Infraestructura Active Directory y Samba AD

Despliegue de un dominio corporativo con Windows Server, un segundo controlador de dominio con Samba 4 en Linux, GPOs de seguridad y gestión de los roles FSMO.

## Topología

| Equipo | Sistema | Rol |
|---|---|---|
| DC01 | Windows Server 2022 | DC principal, DNS y roles FSMO |
| DC02 | Ubuntu Server + Samba 4 | DC secundario (réplica) |
| CLI-W | Windows 10/11 | Cliente del dominio |
| CLI-L | Ubuntu Desktop | Cliente Linux (SSSD, Kerberos) |

## 1. Dominio en Windows Server

```powershell
Install-WindowsFeature AD-Domain-Services, DNS -IncludeManagementTools
Install-ADDSForest -DomainName "empresa.local" -DomainNetbiosName "EMPRESA" -InstallDns
```

## 2. Samba 4 como DC adicional

```bash
sudo apt install samba winbind krb5-user smbclient
sudo systemctl disable --now smbd nmbd winbind
sudo mv /etc/samba/smb.conf /etc/samba/smb.conf.orig
sudo samba-tool domain join empresa.local DC -U "EMPRESA\Administrador" --dns-backend=SAMBA_INTERNAL
sudo systemctl unmask samba-ad-dc && sudo systemctl enable --now samba-ad-dc

samba-tool drs showrepl            # comprobar la replicación con DC01
samba-tool fsmo show               # ver quién tiene cada rol
```

## 3. GPOs de seguridad

| GPO | Configuración |
|---|---|
| Contraseñas | Longitud mínima de 12, complejidad, historial de 24 y bloqueo tras 5 intentos |
| Bloqueo USB | *Configuración del equipo → Plantillas administrativas → Sistema → Acceso de almacenamiento extraíble* |
| Restricción de software | AppLocker: solo `Program Files` y `Windows` para los usuarios estándar |
| Auditoría | Inicio de sesión, cambios de cuenta y uso de privilegios (eventos 4624, 4625 y 4672) |

## 4. Cliente Linux en el dominio

```bash
sudo apt install realmd sssd sssd-tools adcli krb5-user
sudo realm join -U Administrador empresa.local
kinit usuario@EMPRESA.LOCAL && klist
```

## 5. Comprobaciones

[`ad_checks.ps1`](ad_checks.ps1) muestra los DCs, los roles FSMO, el estado de la replicación, la política de contraseñas y las GPOs.

## Evidencias

<!-- Añade aquí capturas de la consola de GPO, de la salida de ad_checks.ps1 y de samba-tool drs showrepl. -->
