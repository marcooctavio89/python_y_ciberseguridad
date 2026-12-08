# Comprobaciones de salud del dominio. Ejecutar en un DC con el módulo ActiveDirectory.

Import-Module ActiveDirectory

"== Controladores de dominio"
Get-ADDomainController -Filter * |
  Select-Object Name, Site, IPv4Address, IsGlobalCatalog, OperationMasterRoles | Format-Table -AutoSize

"== Roles FSMO"
$forest = Get-ADForest; $domain = Get-ADDomain
[pscustomobject]@{
  SchemaMaster         = $forest.SchemaMaster
  DomainNamingMaster   = $forest.DomainNamingMaster
  PDCEmulator          = $domain.PDCEmulator
  RIDMaster            = $domain.RIDMaster
  InfrastructureMaster = $domain.InfrastructureMaster
} | Format-List

"== Replicación"
repadmin /replsummary

"== Política de contraseñas del dominio"
Get-ADDefaultDomainPasswordPolicy

"== GPOs y dónde están vinculadas"
Get-GPO -All | Sort-Object DisplayName | Select-Object DisplayName, GpoStatus, ModificationTime

# Transferir un rol (ejemplo, PDC Emulator a DC02):
# Move-ADDirectoryServerOperationMasterRole -Identity DC02 -OperationMasterRole PDCEmulator
