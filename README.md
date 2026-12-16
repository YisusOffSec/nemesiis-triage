# nemesiis-triage

**Triaje defensivo de NemesIIS / IIS2Bleed — y de lo que pasa después en tu Active Directory.**

> Parchear NemesIIS no te salva si ya te explotaron.
>
> El RCE se ejecuta bajo la identidad del *application pool*. Si ese pool corre como cuenta de dominio —y en la mayoría de las instalaciones que auditamos, corre así— el atacante ya tiene una credencial válida de tu Active Directory.
>
> **El parche cierra la puerta. No revoca la llave que ya se llevaron.**

Este script responde las tres preguntas que un escáner de vulnerabilidades no responde.

---

## Qué hace

| # | Pregunta | Qué revisa |
|---|---|---|
| 1 | ¿Estoy en el radio de impacto? | IIS instalado, versión de .NET Framework, runtime CLR de cada application pool |
| 2 | ¿Estoy parcheado? | Versión de archivo de `System.Web.dll` y de `http.sys` contra una baseline que vos definís |
| 3 | **¿Qué pasa en mi dominio si me explotan?** | Identidad de cada app pool, y si es cuenta de dominio: grupos privilegiados, `adminCount`, SPNs, delegación no restringida, antigüedad de la contraseña |
| 4 | ¿Están los prerrequisitos de IIS2Bleed? | HTTP/2 y HTTP/3, nombres cortos 8.3, `machineKey` explícito en `web.config` |

Salida: hallazgos priorizados por severidad en consola, más CSV opcional.

## Lo que NO hace

- **No explota nada.** No hay código ofensivo en este repositorio.
- **No modifica nada.** Solo lectura: registro, `applicationHost.config`, versiones de archivo y consultas LDAP de lectura.
- **No registra secretos.** Si encuentra un `machineKey` explícito, reporta su ruta y la longitud de la clave, nunca su valor.
- **No adivina el estado de parche.** Si no configuraste la baseline, dice *no verificado*. Preferimos un "no sé" honesto a un falso "estás seguro".

## Requisitos

- Windows PowerShell 5.1+ **o PowerShell 7** — corre también en **Linux / Kali** (ver más abajo).
- Para auditar equipos remotos: WinRM habilitado y credenciales de administrador local en los destinos.
- Para el enriquecimiento con Active Directory: acceso de lectura al directorio. **No requiere RSAT** ni que el equipo esté unido al dominio — usa **LDAP** directamente (`System.DirectoryServices.Protocols`), portable entre Windows y Linux.

### Ejecutando desde fuera del dominio

Este es el caso normal de una auditoría externa: el analista trabaja desde su propia máquina, que no está unida al dominio del cliente. Para eso están `-DomainCredential` y `-DomainController`:

| Parámetro | Para qué |
|---|---|
| `-Credential` | Conexiones remotas por WinRM a los servidores auditados |
| `-DomainCredential` | Consultas LDAP a Active Directory |
| `-DomainController` | FQDN del dominio o de un DC concreto. Si se omite, se deduce del usuario de `-DomainCredential` (`svc@corp.local` → `corp.local`, `CORP\svc` → `CORP`) |

Suelen ser la misma credencial, pero no tienen por qué serlo: podés auditar los servidores con una cuenta de administrador local y leer el directorio con otra de solo lectura.

El script hace una consulta de prueba al arrancar y te dice de inmediato si llegó al directorio o no, en vez de devolver decenas de hallazgos que digan "no se pudo resolver en AD" sin explicar por qué. Si no llega, el triaje continúa igual, pero sin la parte de radio de impacto en el dominio.

### Ejecutando desde Kali / Linux

El script corre en **PowerShell 7** (`pwsh`) sobre Linux. El enriquecimiento de Active Directory usa LDAP (`System.DirectoryServices.Protocols`), que es multiplataforma, así que la parte de **radio de impacto en el dominio** funciona igual desde Kali.

Dos matices propios de Linux:

- **Indicá el dominio con `-DomainController`** (FQDN del dominio o un DC): un equipo Linux no está unido a ningún dominio, así que no se puede deducir del entorno.
- **La recolección de cada host (registro, IIS, CIM) es de Windows.** Desde Kali se audita a los servidores Windows de forma remota; el cliente WinRM desde Linux es limitado, así que para la recolección usá **PowerShell Remoting por SSH** o un salto Windows. El descubrimiento y el enriquecimiento de AD sí corren 100% desde Kali.

```bash
# En Kali — descubrir servidores del dominio y medir el radio de impacto en AD
pwsh ./Invoke-NemesIISTriage.ps1 -DiscoverFromAD \
    -DomainController dc01.corp.local \
    -DomainCredential (Get-Credential CORP\\svc_audit)
```

Si el bind LDAP falla por autenticación desde Linux, suele ser por Kerberos/GSSAPI: tené un ticket válido (`kinit`) o apuntá a LDAPS en el DC.

## Uso

```powershell
# Equipo local
.\Invoke-NemesIISTriage.ps1

# Equipos específicos, con CSV
.\Invoke-NemesIISTriage.ps1 -ComputerName WEB01,WEB02 -CsvPath .\triaje.csv

# Descubrir todos los servidores del dominio y auditarlos
.\Invoke-NemesIISTriage.ps1 -DiscoverFromAD -CsvPath .\triaje.csv

# Sin tocar Active Directory
.\Invoke-NemesIISTriage.ps1 -ComputerName WEB01 -SkipADLookup

# Con credenciales alternativas para WinRM
.\Invoke-NemesIISTriage.ps1 -ComputerName WEB01 -Credential (Get-Credential)

# Desde una máquina FUERA del dominio: misma credencial para WinRM y para LDAP
$cred = Get-Credential CORP\svc_audit
.\Invoke-NemesIISTriage.ps1 -DiscoverFromAD -Credential $cred -DomainCredential $cred

# Apuntando a un controlador de dominio concreto
.\Invoke-NemesIISTriage.ps1 -ComputerName WEB01 `
    -Credential $cred `
    -DomainCredential $cred `
    -DomainController DC01.corp.local
```

Si tu política de ejecución bloquea el script:

```powershell
powershell -ExecutionPolicy Bypass -File .\Invoke-NemesIISTriage.ps1
```

## ⚠️ Configurá la baseline antes de usarlo en serio

Abrí `Invoke-NemesIISTriage.ps1` y completá este bloque con las versiones del **aviso oficial de Microsoft** para tu versión de Windows Server y de .NET Framework:

```powershell
$PatchBaseline = @{
    'SystemWeb_v4' = $null    # ej. '4.8.9300.0'
    'SystemWeb_v2' = $null    # ej. '2.0.50727.9999'
    'HttpSys'      = $null    # ej. '10.0.20348.9999'
}
```

Mientras estén en `$null`, el script reporta las versiones observadas y marca el control como **NO VERIFICADO**. Es deliberado: los identificadores CVE y los números de KB varían entre fuentes secundarias, y no queremos que este script te diga que estás parcheado cuando no lo verificamos.

Cómo obtener los valores:

1. Abrí el aviso de Microsoft para el CVE correspondiente.
2. Ubicá el KB que aplica a **tu** versión de Windows Server y de .NET Framework.
3. Tomá la versión de archivo de `System.Web.dll` (NemesIIS) y de `http.sys` (IIS2Bleed).

## Cómo leer los hallazgos

| Severidad | Qué significa |
|---|---|
| **CRITICA** | Binario por debajo de la baseline, o un app pool cuya identidad lleva directo a privilegios de dominio (grupo privilegiado, `adminCount=1`, delegación no restringida, `LocalSystem`) |
| **ALTA** | App pool corriendo como cuenta de dominio o `NetworkService`; `machineKey` explícito |
| **MEDIA** | Estado de parche no verificado; prerrequisitos de IIS2Bleed presentes; cuenta local sin aislar |
| **BAJA** | Configuración correcta que igual conviene conocer (por ejemplo, una gMSA) |
| **INFO** | Fuera de alcance, o errores de conectividad |

## Si encontrás un app pool con cuenta de dominio

El orden importa:

1. **Parchear** — detiene la explotación nueva.
2. **Rotar la contraseña de esa cuenta de servicio** — el parche no revoca una credencial ya robada.
3. **Revisar sus SPNs** — si tiene, además era kerberoasteable antes de todo esto.
4. **Quitarle privilegios excedentes** — un app pool web casi nunca necesita estar en un grupo administrativo.
5. **Buscar autenticaciones anómalas de esa cuenta** en los eventos 4624 / 4648 de los últimos 30 días.
6. **Migrar a gMSA** — contraseña gestionada y rotada por el dominio, sin intervención manual.

## Pruebas

```powershell
.\tests\Test-Analysis.ps1
```

21 pruebas: la lógica de severidad con equipos sintéticos (cuentas de dominio, locales, UPN, `LocalSystem`, gMSA, prerrequisitos de IIS2Bleed, errores de recolección) y la resolución de la ruta LDAP. No necesita IIS ni un dominio.

## Alcance y limitaciones conocidas

- La detección de ASP.NET clásico se basa en `managedRuntimeVersion` del app pool. Una aplicación .NET Core alojada detrás de un pool marcado como `v4.0` se reportará como en alcance, aunque no lo esté.
- Deshabilitar la creación de nombres cortos 8.3 **no elimina** los que ya existen en el volumen. El script reporta la configuración, no el estado real del sistema de archivos.
- La resolución de grupos privilegiados usa coincidencia por nombre (inglés y español). Un dominio con grupos renombrados puede requerir ajustar `$PrivilegedGroupPatterns`.
- `-DiscoverFromAD` devuelve todos los servidores Windows habilitados del dominio, no solo los que tienen IIS. Los que no lo tengan se reportan como fuera de alcance.

## Uso responsable

Herramienta de auditoría defensiva. Usala únicamente sobre infraestructura propia o con autorización escrita del titular.

## Licencia

MIT. Ver [LICENSE](LICENSE).

---

Desarrollado por **CobaltHawk** · Seguridad ofensiva y defensiva · Bolivia
