<#
.SYNOPSIS
    Triaje defensivo de exposicion a NemesIIS / IIS2Bleed y de su impacto sobre Active Directory.

.DESCRIPTION
    Inventaria servidores IIS y responde tres preguntas que un escaner de vulnerabilidades
    no responde:

      1. Esta este servidor en el radio de impacto? (IIS + ASP.NET clasico sobre .NET Framework)
      2. Estan los prerrequisitos de IIS2Bleed? (HTTP/2-3, nombres cortos 8.3, machineKey explicito)
      3. Y lo mas importante: que pasa en el dominio si lo explotan?
         El RCE se ejecuta bajo la identidad del application pool. Si esa identidad es una
         cuenta de dominio, el atacante obtiene una credencial valida de Active Directory.
         El parche cierra la puerta; no revoca la llave que ya se llevaron.

    SOLO LECTURA. No explota nada, no modifica configuracion, no escribe en los equipos
    auditados. Pensado para correrse con credenciales de administrador en un parque propio.

.PARAMETER ComputerName
    Equipos a auditar. Si se omite, audita el equipo local.

.PARAMETER DiscoverFromAD
    Busca en Active Directory servidores candidatos y los agrega a la lista.

.PARAMETER SkipADLookup
    No consulta Active Directory para enriquecer las identidades de los application pools.

.PARAMETER CsvPath
    Ruta del CSV de salida con los hallazgos.

.PARAMETER Credential
    Credenciales para las conexiones remotas (WinRM).

.PARAMETER DomainCredential
    Credenciales para las consultas a Active Directory. Necesario cuando el equipo
    desde el que se ejecuta NO esta unido al dominio, o cuando el usuario actual no
    tiene permiso de lectura en el directorio. Si se omite, se usa el contexto actual.

.PARAMETER DomainController
    Controlador de dominio o nombre DNS del dominio contra el que consultar
    (por ejemplo DC01.corp.local o corp.local). Si se omite y se dio -DomainCredential,
    se deduce del nombre de usuario de esa credencial.

.EXAMPLE
    .\Invoke-NemesIISTriage.ps1

.EXAMPLE
    .\Invoke-NemesIISTriage.ps1 -ComputerName WEB01,WEB02 -CsvPath .\triaje.csv

.EXAMPLE
    .\Invoke-NemesIISTriage.ps1 -DiscoverFromAD -CsvPath .\triaje.csv

.EXAMPLE
    # Desde una maquina fuera del dominio, con credenciales de dominio
    $cred = Get-Credential CORP\svc_audit
    .\Invoke-NemesIISTriage.ps1 -DiscoverFromAD -Credential $cred -DomainCredential $cred

.NOTES
    Autor   : CobaltHawk
    Version : 1.1.0
    Licencia: MIT
    Requiere: Windows PowerShell 5.1+ o PowerShell 7 (incluido Linux / Kali).
              El enriquecimiento de Active Directory usa LDAP (System.DirectoryServices.Protocols),
              portable a Linux: desde Kali, usar -DomainController y -DomainCredential.
              La recoleccion de un host se ejecuta en el propio host Windows; para equipos
              remotos, WinRM habilitado (desde Linux, remoting por SSH o un salto Windows).

    ANTES DE USAR EN PRODUCCION: completar la tabla $PatchBaseline con las versiones
    publicadas por Microsoft en su aviso oficial. Ver README.
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName,
    [switch]$DiscoverFromAD,
    [switch]$SkipADLookup,
    [string]$CsvPath,
    [System.Management.Automation.PSCredential]$Credential,
    [System.Management.Automation.PSCredential]$DomainCredential,
    [string]$DomainController
)

$ErrorActionPreference = 'Stop'

# --- Deteccion de plataforma (el script corre tambien en PowerShell 7 sobre Linux/Kali) ---
# En Windows PowerShell 5.1 la variable automatica $IsWindows no existe; ahi siempre es Windows.
$script:IsWindowsHost = if ($PSVersionTable.PSEdition -eq 'Core') { [bool]$IsWindows } else { $true }

function Get-LocalHostName {
    if ($env:COMPUTERNAME) { return $env:COMPUTERNAME }
    try { return [System.Net.Dns]::GetHostName() } catch { return 'localhost' }
}

#region ----------------------------- BASELINE DE PARCHES -----------------------------
# Version MINIMA SEGURA de cada binario, segun el aviso oficial de Microsoft.
#
#   >>> ESTE ES EL UNICO BLOQUE QUE DEBES COMPLETAR A MANO. <<<
#
# Mientras los valores sean $null el script NO afirma que un equipo este parcheado o sin
# parchear: reporta la version observada y marca el control como NO VERIFICADO. Es
# deliberado: preferimos un "no se" honesto a un falso "estas seguro".
#
# Como obtener la version correcta:
#   1. Abrir el aviso de Microsoft para el CVE correspondiente.
#   2. Ubicar el KB que aplica a TU version de Windows Server y de .NET Framework.
#   3. Tomar la version de archivo de System.Web.dll (NemesIIS) y de http.sys (IIS2Bleed).
#
$PatchBaseline = @{
    # NemesIIS - RCE pre-autenticacion en IIS / ASP.NET (.NET Framework)
    # Archivo: %WINDIR%\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll
    'SystemWeb_v4' = $null    # ej. '4.8.9300.0'
    # Archivo: %WINDIR%\Microsoft.NET\Framework64\v2.0.50727\System.Web.dll
    'SystemWeb_v2' = $null    # ej. '2.0.50727.9999'

    # IIS2Bleed - fuga de memoria en HTTP.sys
    # Archivo: %WINDIR%\System32\drivers\http.sys
    'HttpSys'      = $null    # ej. '10.0.20348.9999'
}
#endregion

#region ----------------------------- RECOLECCION (host) ------------------------------
# Este scriptblock se ejecuta en cada equipo auditado (local o remoto). Devuelve datos
# crudos; toda la interpretacion y el scoring ocurren en el equipo que orquesta.
$CollectScript = {

    function Get-FileVersionSafe {
        param([string]$Path)
        try {
            if (Test-Path -LiteralPath $Path) {
                return (Get-Item -LiteralPath $Path).VersionInfo.FileVersion
            }
        } catch { }
        return $null
    }

    function Expand-IISPath {
        param([string]$Path)
        if ([string]::IsNullOrWhiteSpace($Path)) { return $null }
        try { return [Environment]::ExpandEnvironmentVariables($Path) } catch { return $Path }
    }

    $result = [ordered]@{
        ComputerName   = $env:COMPUTERNAME
        Collected      = (Get-Date)
        CollectError   = $null
        OSCaption      = $null
        OSVersion      = $null
        IISInstalled   = $false
        IISVersion     = $null
        NetFx35        = $false
        NetFx4Release  = $null
        NetFx4Version  = $null
        SystemWebV4    = $null
        SystemWebV2    = $null
        HttpSysVersion = $null
        Http2Tls       = $null
        Http2Cleartext = $null
        Http3          = $null
        ShortName83    = $null
        AppPools       = @()
        Sites          = @()
        MachineKeys    = @()
    }

    try {
        $os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
        if ($os) {
            $result.OSCaption = $os.Caption
            $result.OSVersion = $os.Version
        }

        # --- IIS presente? ---
        $inetStp = 'HKLM:\SOFTWARE\Microsoft\InetStp'
        if (Test-Path $inetStp) {
            $stp = Get-ItemProperty -Path $inetStp -ErrorAction SilentlyContinue
            if ($stp -and ($stp.PSObject.Properties.Name -contains 'MajorVersion')) {
                $result.IISInstalled = $true
                $minor = 0
                if ($stp.PSObject.Properties.Name -contains 'MinorVersion') { $minor = $stp.MinorVersion }
                $result.IISVersion = "$($stp.MajorVersion).$minor"
            }
        }

        # --- .NET Framework instalado ---
        $ndp35 = 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5'
        if (Test-Path $ndp35) {
            $v35 = Get-ItemProperty -Path $ndp35 -ErrorAction SilentlyContinue
            if ($v35 -and ($v35.PSObject.Properties.Name -contains 'Install') -and $v35.Install -eq 1) {
                $result.NetFx35 = $true
            }
        }

        $ndp4 = 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full'
        if (Test-Path $ndp4) {
            $v4 = Get-ItemProperty -Path $ndp4 -ErrorAction SilentlyContinue
            if ($v4 -and ($v4.PSObject.Properties.Name -contains 'Release')) {
                $result.NetFx4Release = $v4.Release
                $map = [ordered]@{
                    533320 = '4.8.1'; 528040 = '4.8';   461808 = '4.7.2'; 461308 = '4.7.1'
                    460798 = '4.7';   394802 = '4.6.2'; 394254 = '4.6.1'; 393295 = '4.6'
                    379893 = '4.5.2'; 378675 = '4.5.1'; 378389 = '4.5'
                }
                foreach ($k in $map.Keys) {
                    if ($v4.Release -ge $k) { $result.NetFx4Version = $map[$k]; break }
                }
            }
        }

        # --- Version de los binarios relevantes ---
        $fwRoot = Join-Path $env:WINDIR 'Microsoft.NET\Framework64'
        if (-not (Test-Path $fwRoot)) { $fwRoot = Join-Path $env:WINDIR 'Microsoft.NET\Framework' }
        $result.SystemWebV4    = Get-FileVersionSafe (Join-Path $fwRoot 'v4.0.30319\System.Web.dll')
        $result.SystemWebV2    = Get-FileVersionSafe (Join-Path $fwRoot 'v2.0.50727\System.Web.dll')
        $result.HttpSysVersion = Get-FileVersionSafe (Join-Path $env:WINDIR 'System32\drivers\http.sys')

        # --- Prerrequisitos de IIS2Bleed: HTTP/2 y HTTP/3 ---
        # Ausencia del valor = habilitado por defecto en Windows Server 2016+.
        $httpParams = 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters'
        $hp = $null
        if (Test-Path $httpParams) { $hp = Get-ItemProperty -Path $httpParams -ErrorAction SilentlyContinue }
        foreach ($pair in @(
            @{ Name = 'EnableHttp2Tls';       Field = 'Http2Tls' },
            @{ Name = 'EnableHttp2Cleartext'; Field = 'Http2Cleartext' },
            @{ Name = 'EnableHttp3';          Field = 'Http3' }
        )) {
            $val = 'DefaultOn'
            if ($hp -and ($hp.PSObject.Properties.Name -contains $pair.Name)) {
                if ($hp.($pair.Name) -eq 0) { $val = 'Disabled' } else { $val = 'Enabled' }
            }
            $result.($pair.Field) = $val
        }

        # --- Prerrequisito de IIS2Bleed: nombres cortos 8.3 ---
        # OJO: deshabilitar la CREACION no elimina los nombres cortos que ya existen.
        try {
            $fsKey = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' -ErrorAction SilentlyContinue
            if ($fsKey -and ($fsKey.PSObject.Properties.Name -contains 'NtfsDisable8dot3NameCreation')) {
                switch ([int]$fsKey.NtfsDisable8dot3NameCreation) {
                    0 { $result.ShortName83 = 'Habilitado en todos los volumenes' }
                    1 { $result.ShortName83 = 'Deshabilitado en todos los volumenes' }
                    2 { $result.ShortName83 = 'Por volumen' }
                    3 { $result.ShortName83 = 'Deshabilitado salvo volumen de sistema' }
                    default { $result.ShortName83 = "Valor $($fsKey.NtfsDisable8dot3NameCreation)" }
                }
            } else {
                $result.ShortName83 = 'Habilitado (valor por defecto)'
            }
        } catch { $result.ShortName83 = 'Desconocido' }

        if (-not $result.IISInstalled) { return [pscustomobject]$result }

        # --- applicationHost.config: app pools, sitios, bindings ---
        # Se parsea el XML directamente para no depender del modulo WebAdministration.
        $ahc = Join-Path $env:WINDIR 'System32\inetsrv\config\applicationHost.config'
        if (Test-Path -LiteralPath $ahc) {
            [xml]$cfg = Get-Content -LiteralPath $ahc -Raw -Encoding UTF8

            $pools = @()
            foreach ($p in $cfg.SelectNodes('/configuration/system.applicationHost/applicationPools/add')) {
                $identityType = 'ApplicationPoolIdentity'
                $userName     = $null
                $pm = $p.SelectSingleNode('processModel')
                if ($pm) {
                    if ($pm.HasAttribute('identityType')) { $identityType = $pm.GetAttribute('identityType') }
                    if ($pm.HasAttribute('userName'))     { $userName     = $pm.GetAttribute('userName') }
                }
                $runtime = ''
                if ($p.HasAttribute('managedRuntimeVersion')) { $runtime = $p.GetAttribute('managedRuntimeVersion') }

                $pools += [pscustomobject]@{
                    Name           = $p.GetAttribute('name')
                    RuntimeVersion = $runtime
                    IdentityType   = $identityType
                    UserName       = $userName
                }
            }
            $result.AppPools = $pools

            $sites = @()
            foreach ($s in $cfg.SelectNodes('/configuration/system.applicationHost/sites/site')) {
                $bindings = @()
                foreach ($b in $s.SelectNodes('bindings/binding')) {
                    $bindings += ('{0}://{1}' -f $b.GetAttribute('protocol'), $b.GetAttribute('bindingInformation'))
                }
                foreach ($app in $s.SelectNodes('application')) {
                    $vdir = $app.SelectSingleNode('virtualDirectory')
                    $phys = $null
                    if ($vdir -and $vdir.HasAttribute('physicalPath')) {
                        $phys = Expand-IISPath $vdir.GetAttribute('physicalPath')
                    }
                    $appPool = ''
                    if ($app.HasAttribute('applicationPool')) { $appPool = $app.GetAttribute('applicationPool') }

                    $sites += [pscustomobject]@{
                        SiteName     = $s.GetAttribute('name')
                        Path         = $app.GetAttribute('path')
                        AppPool      = $appPool
                        PhysicalPath = $phys
                        Bindings     = ($bindings -join ', ')
                    }
                }
            }
            $result.Sites = $sites

            # --- machineKey explicito (prerrequisito de la cadena IIS2Bleed -> RCE) ---
            $keys = @()
            $candidates = @()
            foreach ($site in $sites) {
                if ($site.PhysicalPath) { $candidates += (Join-Path $site.PhysicalPath 'web.config') }
            }
            $candidates += (Join-Path $fwRoot 'v4.0.30319\Config\web.config')
            $candidates += (Join-Path $fwRoot 'v2.0.50727\Config\web.config')

            foreach ($cand in ($candidates | Select-Object -Unique)) {
                try {
                    if (-not (Test-Path -LiteralPath $cand)) { continue }
                    [xml]$wc = Get-Content -LiteralPath $cand -Raw -ErrorAction Stop
                    $mk = $wc.SelectSingleNode('//machineKey')
                    if (-not $mk) { continue }
                    $vk = ''
                    $dk = ''
                    if ($mk.HasAttribute('validationKey')) { $vk = $mk.GetAttribute('validationKey') }
                    if ($mk.HasAttribute('decryptionKey')) { $dk = $mk.GetAttribute('decryptionKey') }
                    $explicit = ($vk -and $vk -notmatch 'AutoGenerate') -or ($dk -and $dk -notmatch 'AutoGenerate')
                    if ($explicit) {
                        # No se registra el valor de la clave, solo su existencia y longitud.
                        $keys += [pscustomobject]@{
                            Path             = $cand
                            ValidationLength = $vk.Length
                            DecryptionLength = $dk.Length
                        }
                    }
                } catch { }
            }
            $result.MachineKeys = $keys
        }
    }
    catch {
        $result.CollectError = $_.Exception.Message
    }

    return [pscustomobject]$result
}
#endregion

#region ----------------------------- ENRIQUECIMIENTO AD ------------------------------
# Resuelve la identidad de un application pool contra Active Directory via ADSI
# (no requiere RSAT ni el modulo ActiveDirectory).
#
# El equipo que ejecuta esto NO necesita estar unido al dominio: con -DomainCredential
# se hace bind explicito al directorio. Ese es el caso de uso real de una auditoria
# externa, donde el analista trabaja desde su propia maquina.

$script:AdCredential = $DomainCredential
$script:AdServer     = $DomainController

$PrivilegedGroupPatterns = @(
    'Domain Admins', 'Administradores del dominio', 'Admins\. del dominio',
    'Enterprise Admins', 'Administradores de empresas',
    'Schema Admins', 'Administradores de esquema',
    'Administrators', 'Administradores',
    'Account Operators', 'Operadores de cuentas',
    'Backup Operators', 'Operadores de copia',
    'Server Operators', 'Operadores de servidores',
    'Print Operators', 'Operadores de impresion',
    'DnsAdmins'
)

# --- Construccion del binding LDAP --------------------------------------------------

function Get-AdLdapPath {
    <#
      Decide contra que ruta LDAP hacer el bind. Funcion pura y sin efectos, para
      poder probarla sin un dominio detras.

      Prioridad:
        1. -DomainController explicito.
        2. El dominio deducido del nombre de usuario de la credencial
           (user@corp.local -> corp.local ; CORP\user -> CORP).
        3. 'LDAP://' a secas, que resuelve al dominio del equipo actual y solo
           funciona si el equipo esta unido a uno.
    #>
    param([string]$Server, [string]$UserName)

    if ($Server) { return "LDAP://$Server" }
    if ($UserName) {
        if ($UserName -match '@')  { return 'LDAP://' + $UserName.Split('@')[-1] }
        if ($UserName -match '\\') { return 'LDAP://' + $UserName.Split('\')[0] }
    }
    return 'LDAP://'
}

# System.DirectoryServices.Protocols (LDAP) funciona en Windows PowerShell 5.1 y en
# PowerShell 7 sobre Linux/Kali, a diferencia de ADSI (System.DirectoryServices), que
# es solo Windows. Esto es lo que permite auditar el dominio desde la maquina del analista.
try { Add-Type -AssemblyName System.DirectoryServices.Protocols -ErrorAction Stop } catch { }

$script:AdConn      = $null
$script:AdConnError = $null

function New-AdConnection {
    <#
      Crea una conexion LDAP multiplataforma y resuelve el baseDN desde RootDSE.
      Reutiliza Get-AdLdapPath para decidir el servidor (de ahi se quita el prefijo LDAP://).
    #>
    $userName = $null
    if ($script:AdCredential) { $userName = $script:AdCredential.UserName }
    $server = (Get-AdLdapPath -Server $script:AdServer -UserName $userName) -replace '^LDAP://', ''
    if (-not $server) {
        # Sin servidor explicito: en un equipo Windows unido al dominio se deduce del entorno.
        $server = $env:USERDNSDOMAIN
    }
    if (-not $server) {
        throw 'No se pudo determinar un servidor LDAP. Desde Linux/Kali o un equipo fuera del dominio, usa -DomainController (FQDN del dominio o un DC) junto con -DomainCredential.'
    }

    $id = New-Object System.DirectoryServices.Protocols.LdapDirectoryIdentifier($server)
    if ($script:AdCredential) {
        $net  = $script:AdCredential.GetNetworkCredential()
        $cred = New-Object System.Net.NetworkCredential($net.UserName, $net.Password, $net.Domain)
        $conn = New-Object System.DirectoryServices.Protocols.LdapConnection($id, $cred)
    } else {
        $conn = New-Object System.DirectoryServices.Protocols.LdapConnection($id)
    }
    $conn.AuthType = [System.DirectoryServices.Protocols.AuthType]::Negotiate
    $conn.SessionOptions.ProtocolVersion = 3
    try { $conn.Timeout = [TimeSpan]::FromSeconds(30) } catch { }
    $conn.Bind()

    # baseDN desde RootDSE.
    $rootReq = New-Object System.DirectoryServices.Protocols.SearchRequest(
        $null, '(objectClass=*)', [System.DirectoryServices.Protocols.SearchScope]::Base, @('defaultNamingContext'))
    $rootResp = $conn.SendRequest($rootReq)
    $baseDN = $null
    if ($rootResp.Entries.Count -gt 0 -and $rootResp.Entries[0].Attributes.Contains('defaultNamingContext')) {
        $baseDN = [string]$rootResp.Entries[0].Attributes['defaultNamingContext'][0]
    }

    return [pscustomobject]@{ Connection = $conn; BaseDN = $baseDN; Server = $server }
}

function Connect-Ad {
    # Devuelve la conexion cacheada o la crea. $null si falla (motivo en $script:AdConnError).
    if ($script:AdConn) { return $script:AdConn }
    try { $script:AdConn = New-AdConnection; return $script:AdConn }
    catch { $script:AdConnError = $_.Exception.Message; return $null }
}

function Invoke-AdSearch {
    param([string]$Filter, [string[]]$Properties, [int]$PageSize = 500)
    $conn = Connect-Ad
    if (-not $conn) { return @() }
    $results = @()
    $req = New-Object System.DirectoryServices.Protocols.SearchRequest(
        $conn.BaseDN, $Filter, [System.DirectoryServices.Protocols.SearchScope]::Subtree, $Properties)
    $page = New-Object System.DirectoryServices.Protocols.PageResultRequestControl($PageSize)
    $null = $req.Controls.Add($page)
    while ($true) {
        $resp = $conn.Connection.SendRequest($req)
        foreach ($e in $resp.Entries) { $results += $e }
        $prc = $resp.Controls | Where-Object { $_ -is [System.DirectoryServices.Protocols.PageResultResponseControl] } | Select-Object -First 1
        if (-not $prc -or $prc.Cookie.Length -eq 0) { break }
        $page.Cookie = $prc.Cookie
    }
    return $results
}

function Test-AdConnectivity {
    <#
      Fuerza el bind y obtiene el baseDN. Sirve para fallar con un mensaje claro al
      principio, en vez de devolver decenas de hallazgos que digan "no se pudo
      resolver en AD" sin explicar por que.
    #>
    $conn = Connect-Ad
    if ($conn -and $conn.BaseDN) {
        return [pscustomobject]@{ Ok = $true; Detail = $conn.BaseDN }
    }
    if ($conn) {
        return [pscustomobject]@{ Ok = $false; Detail = 'Conexion establecida pero RootDSE no devolvio defaultNamingContext.' }
    }
    return [pscustomobject]@{ Ok = $false; Detail = $script:AdConnError }
}

function Get-AdIdentityFacts {
    param([string]$Account)

    $facts = [ordered]@{
        Account            = $Account
        Resolved           = $false
        IsGmsa             = $false
        DistinguishedName  = $null
        SpnCount           = 0
        AdminCount         = $false
        PrivilegedGroups   = @()
        UnconstrainedDeleg = $false
        PasswordAgeDays    = $null
        Error              = $null
    }

    try {
        $sam = $Account
        if ($sam -match '\\') { $sam = $sam.Split('\')[-1] }
        if ($sam -match '@')  { $sam = $sam.Split('@')[0] }
        $samEsc = $sam -replace '([\\()*])', '\$1'

        $entries = Invoke-AdSearch -PageSize 1 `
            -Filter "(&(objectClass=user)(sAMAccountName=$samEsc))" `
            -Properties @(
                'distinguishedname','memberof','serviceprincipalname','admincount',
                'useraccountcontrol','pwdlastset','objectclass'
            )
        if ($entries.Count -eq 0) { return [pscustomobject]$facts }

        $e = $entries[0]
        $a = $e.Attributes
        $facts.Resolved          = $true
        $facts.DistinguishedName = $e.DistinguishedName

        $classes = if ($a.Contains('objectclass')) { @($a['objectclass'].GetValues([string])) } else { @() }
        $facts.IsGmsa = ($classes -contains 'msDS-GroupManagedServiceAccount')

        if ($a.Contains('serviceprincipalname')) {
            $facts.SpnCount = $a['serviceprincipalname'].Count
        }
        if ($a.Contains('admincount')) {
            $facts.AdminCount = ([int][string]$a['admincount'][0] -eq 1)
        }
        if ($a.Contains('useraccountcontrol')) {
            $uac = [int][string]$a['useraccountcontrol'][0]
            # TRUSTED_FOR_DELEGATION = 0x80000
            $facts.UnconstrainedDeleg = (($uac -band 0x80000) -ne 0)
        }
        if ($a.Contains('pwdlastset')) {
            try {
                $pwdSet = [DateTime]::FromFileTimeUtc([Int64][string]$a['pwdlastset'][0])
                if ($pwdSet.Year -gt 1601) {
                    $facts.PasswordAgeDays = [int]((Get-Date).ToUniversalTime() - $pwdSet).TotalDays
                }
            } catch { }
        }
        if ($a.Contains('memberof')) {
            $priv = @()
            foreach ($dn in $a['memberof'].GetValues([string])) {
                foreach ($pat in $PrivilegedGroupPatterns) {
                    if ($dn -match "CN=$pat,") {
                        $priv += (([string]$dn).Split(',')[0] -replace '^CN=', '')
                        break
                    }
                }
            }
            $facts.PrivilegedGroups = @($priv | Select-Object -Unique)
        }
    }
    catch {
        $facts.Error = $_.Exception.Message
    }

    return [pscustomobject]$facts
}

function Get-IISServersFromAD {
    $servers = @()
    try {
        $entries = Invoke-AdSearch -PageSize 500 `
            -Filter '(&(objectCategory=computer)(operatingSystem=*Server*)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))' `
            -Properties @('dnshostname','name')
        foreach ($r in $entries) {
            $name = $null
            if ($r.Attributes.Contains('dnshostname')) { $name = [string]$r.Attributes['dnshostname'][0] }
            elseif ($r.Attributes.Contains('name'))    { $name = [string]$r.Attributes['name'][0] }
            if ($name) { $servers += $name }
        }
    }
    catch {
        Write-Warning "No se pudo consultar Active Directory: $($_.Exception.Message)"
    }
    return @($servers | Select-Object -Unique)
}
#endregion

#region ----------------------------- ANALISIS Y SCORING ------------------------------
function Test-PatchState {
    param([string]$Observed, [string]$Minimum)
    if (-not $Observed) { return 'NoAplica' }
    if (-not $Minimum)  { return 'NoVerificado' }
    try {
        $o = [version]($Observed -replace '[^0-9\.].*$', '')
        $m = [version]($Minimum  -replace '[^0-9\.].*$', '')
        if ($o -ge $m) { return 'Parcheado' } else { return 'VULNERABLE' }
    } catch { return 'NoVerificado' }
}

function New-Finding {
    param([string]$Computer, [string]$Severity, [string]$Control, [string]$Detail, [string]$Action)
    [pscustomobject]@{
        Equipo    = $Computer
        Severidad = $Severity
        Control   = $Control
        Detalle   = $Detail
        Accion    = $Action
    }
}

function Invoke-Analysis {
    param($Data, [hashtable]$Baseline, [switch]$NoAD)

    $findings = @()
    $c = $Data.ComputerName

    if ($Data.CollectError) {
        return ,(New-Finding $c 'Info' 'Recoleccion' "Error durante la recoleccion: $($Data.CollectError)" 'Revisar permisos y conectividad.')
    }
    if (-not $Data.IISInstalled) {
        return ,(New-Finding $c 'Info' 'Alcance' 'IIS no esta instalado. Fuera del radio de impacto.' 'Ninguna.')
    }

    # --- 1. Estado de parche ---
    foreach ($s in @(
        @{ State = (Test-PatchState $Data.SystemWebV4 $Baseline['SystemWeb_v4']); Label = 'System.Web.dll (.NET 4.x)'; Ver = $Data.SystemWebV4;    Cve = 'NemesIIS' },
        @{ State = (Test-PatchState $Data.SystemWebV2 $Baseline['SystemWeb_v2']); Label = 'System.Web.dll (.NET 2.0)'; Ver = $Data.SystemWebV2;    Cve = 'NemesIIS' },
        @{ State = (Test-PatchState $Data.HttpSysVersion $Baseline['HttpSys']);   Label = 'http.sys';                   Ver = $Data.HttpSysVersion; Cve = 'IIS2Bleed' }
    )) {
        if ($s.State -eq 'VULNERABLE') {
            $findings += New-Finding $c 'Critica' "Parche $($s.Cve)" `
                "$($s.Label) en version $($s.Ver), por debajo de la minima segura." `
                'Aplicar la actualizacion de Microsoft de inmediato.'
        }
        elseif ($s.State -eq 'NoVerificado') {
            $findings += New-Finding $c 'Media' "Parche $($s.Cve)" `
                "$($s.Label) en version $($s.Ver). Baseline no configurada: estado NO verificado." `
                'Completar $PatchBaseline con la version del aviso oficial de Microsoft.'
        }
    }

    # --- 2. Radio de impacto: app pools de ASP.NET clasico ---
    $classicPools = @($Data.AppPools | Where-Object { $_.RuntimeVersion -match '^v[24]\.' })
    if ($classicPools.Count -eq 0) {
        $findings += New-Finding $c 'Info' 'Alcance' `
            'Ningun application pool usa .NET Framework clasico (todos sin codigo administrado o en .NET Core).' `
            'Exposicion a NemesIIS reducida. Verificar igualmente el parche de http.sys.'
    }

    # --- 3. Impacto en Active Directory: el punto critico ---
    foreach ($pool in $classicPools) {
        $sitesOn  = @($Data.Sites | Where-Object { $_.AppPool -eq $pool.Name })
        $bindings = (@($sitesOn | ForEach-Object { $_.Bindings }) | Select-Object -Unique) -join ' | '
        $ctx = "Pool '$($pool.Name)' (runtime $($pool.RuntimeVersion))"
        if ($bindings) { $ctx += " | bindings: $bindings" }

        if ($pool.IdentityType -eq 'SpecificUser' -and $pool.UserName) {
            $acct = $pool.UserName

            # Distinguir cuenta de dominio de cuenta local. Un prefijo igual al nombre del
            # equipo (TESTWEB\iisuser), '.', o una autoridad conocida, es LOCAL, no dominio.
            $prefix = $null
            if ($acct -match '\\') { $prefix = $acct.Split('\')[0] }
            $localAuthorities = @('NT AUTHORITY', 'IIS APPPOOL', 'BUILTIN', 'NT SERVICE', '.', 'LOCALHOST', $c)
            $isLocalPrefix = ($prefix -and ($localAuthorities -contains $prefix))
            $isDomain = ($acct -match '@') -or ($prefix -and -not $isLocalPrefix)

            if (-not $isDomain) {
                $findings += New-Finding $c 'Media' 'Identidad del app pool' `
                    "$ctx corre como cuenta local o sin dominio explicito ('$acct')." `
                    'Preferir ApplicationPoolIdentity o una gMSA. Confirmar que no sea una cuenta de dominio sin prefijo.'
                continue
            }

            if ($NoAD) {
                $findings += New-Finding $c 'Alta' 'Identidad del app pool' `
                    "$ctx corre como cuenta de DOMINIO '$acct'. Consulta a AD omitida." `
                    'Un RCE en este pool entrega esta credencial de dominio. Rotarla y evaluar privilegios.'
                continue
            }

            $ad = Get-AdIdentityFacts -Account $acct

            if ($ad.IsGmsa) {
                $findings += New-Finding $c 'Baja' 'Identidad del app pool' `
                    "$ctx corre como gMSA '$acct'. Contrasena gestionada y rotada por el dominio." `
                    'Configuracion adecuada. Igual aplicar el parche.'
                continue
            }

            $sev    = 'Alta'
            $extras = @()
            if ($ad.PrivilegedGroups.Count -gt 0) {
                $sev = 'Critica'
                $extras += "miembro de grupos privilegiados: $($ad.PrivilegedGroups -join ', ')"
            }
            if ($ad.AdminCount) {
                $sev = 'Critica'
                $extras += 'adminCount=1 (es o fue cuenta privilegiada)'
            }
            if ($ad.UnconstrainedDeleg) {
                $sev = 'Critica'
                $extras += 'delegacion no restringida habilitada'
            }
            if ($ad.SpnCount -gt 0) {
                $extras += "$($ad.SpnCount) SPN registrados (kerberoasteable)"
            }
            if ($null -ne $ad.PasswordAgeDays) {
                $extras += "contrasena sin rotar hace $($ad.PasswordAgeDays) dias"
            }
            if (-not $ad.Resolved) { $extras += 'no se pudo resolver en AD' }

            $detail = "$ctx corre como cuenta de DOMINIO '$acct'"
            if ($extras.Count -gt 0) { $detail += '. ' + ($extras -join '; ') + '.' } else { $detail += '.' }

            $findings += New-Finding $c $sev 'Identidad del app pool -> AD' $detail `
                'Rotar la credencial AHORA (el parche no la revoca), quitar privilegios excedentes y migrar a gMSA.'
        }
        elseif ($pool.IdentityType -eq 'LocalSystem') {
            $findings += New-Finding $c 'Critica' 'Identidad del app pool' `
                "$ctx corre como LocalSystem. Un RCE equivale a SYSTEM y a la identidad del equipo en el dominio." `
                'Cambiar a ApplicationPoolIdentity o gMSA con el minimo privilegio.'
        }
        elseif ($pool.IdentityType -eq 'NetworkService') {
            $findings += New-Finding $c 'Alta' 'Identidad del app pool' `
                "$ctx corre como NetworkService: se autentica en la red como la cuenta de equipo." `
                'Cambiar a ApplicationPoolIdentity o gMSA.'
        }
        else {
            $findings += New-Finding $c 'Info' 'Identidad del app pool' `
                "$ctx usa $($pool.IdentityType)." `
                'Identidad aislada. Correcto.'
        }
    }

    # --- 4. Prerrequisitos de IIS2Bleed ---
    $h2 = @()
    if ($Data.Http2Tls       -ne 'Disabled') { $h2 += "HTTP/2 TLS=$($Data.Http2Tls)" }
    if ($Data.Http2Cleartext -ne 'Disabled') { $h2 += "HTTP/2 cleartext=$($Data.Http2Cleartext)" }
    if ($Data.Http3          -ne 'Disabled') { $h2 += "HTTP/3=$($Data.Http3)" }
    $shortNamesOn = ($Data.ShortName83 -notmatch 'Deshabilitado en todos')

    if ($h2.Count -gt 0 -and $shortNamesOn) {
        $findings += New-Finding $c 'Media' 'Prerrequisitos IIS2Bleed' `
            ('Presentes: ' + ($h2 -join ', ') + "; nombres cortos 8.3: $($Data.ShortName83).") `
            'Parchear http.sys. Deshabilitar 8.3 NO elimina los nombres cortos ya creados.'
    }

    foreach ($mk in $Data.MachineKeys) {
        $findings += New-Finding $c 'Alta' 'machineKey explicito' `
            "machineKey fijo en $($mk.Path) (validationKey $($mk.ValidationLength) chars)." `
            'Si la clave se filtro, rotarla. Es el eslabon que convierte la fuga de memoria en ejecucion de codigo.'
    }

    return $findings
}
#endregion

#region ----------------------------- ORQUESTACION ------------------------------------
Write-Host ''
Write-Host '  CobaltHawk | Triaje NemesIIS / IIS2Bleed' -ForegroundColor Cyan
Write-Host '  Solo lectura. No explota ni modifica nada.' -ForegroundColor DarkGray
Write-Host ''

# --- Verificacion temprana del acceso al directorio ---
# Mejor fallar aca con un mensaje claro que devolver 40 hallazgos que digan
# "no se pudo resolver en AD" sin explicar el motivo.
if ($DiscoverFromAD -or -not $SkipADLookup) {
    $adCheck = Test-AdConnectivity
    if ($adCheck.Ok) {
        $via = 'con el contexto del usuario actual'
        if ($DomainCredential) { $via = "como $($DomainCredential.UserName)" }
        Write-Host "  [+] Active Directory accesible $via" -ForegroundColor Green
        Write-Host "      $($adCheck.Detail)" -ForegroundColor DarkGray
    }
    else {
        Write-Host '  [!] No se pudo consultar Active Directory.' -ForegroundColor Yellow
        Write-Host "      $($adCheck.Detail)" -ForegroundColor DarkGray
        if (-not $DomainCredential) {
            Write-Host '      Si este equipo no esta unido al dominio, usa -DomainCredential' -ForegroundColor DarkGray
            Write-Host '      y, si hace falta, -DomainController con el FQDN del dominio o un DC.' -ForegroundColor DarkGray
        }
        Write-Host '      El triaje continua, pero sin el radio de impacto en el dominio.' -ForegroundColor DarkGray
        $SkipADLookup = $true
    }
    Write-Host ''
}

$targets = @()
if ($ComputerName) { $targets += $ComputerName }
if ($DiscoverFromAD) {
    Write-Host '  [*] Buscando servidores en Active Directory...' -ForegroundColor Yellow
    $discovered = Get-IISServersFromAD
    Write-Host "  [+] $($discovered.Count) servidores encontrados." -ForegroundColor Green
    $targets += $discovered
}
if ($targets.Count -eq 0) { $targets = @(Get-LocalHostName) }
$targets = @($targets | Select-Object -Unique)
$localName = Get-LocalHostName

if ($null -eq $PatchBaseline['SystemWeb_v4'] -and $null -eq $PatchBaseline['HttpSys']) {
    Write-Host '  [!] $PatchBaseline sin configurar: el estado de parche se reportara como NO VERIFICADO.' -ForegroundColor Yellow
    Write-Host '      Completa las versiones desde el aviso oficial de Microsoft (ver README).' -ForegroundColor DarkGray
    Write-Host ''
}

$allFindings = @()
$i = 0
foreach ($t in $targets) {
    $i++
    Write-Progress -Activity 'Triaje NemesIIS' -Status $t -PercentComplete (($i / $targets.Count) * 100)

    $data = $null
    try {
        if ($t -eq $localName -or $t -eq 'localhost' -or $t -eq '.') {
            if (-not $script:IsWindowsHost) {
                $allFindings += New-Finding $t 'Info' 'Alcance' `
                    'La recoleccion local requiere Windows (registro, IIS, CIM). Desde Linux/Kali usa -ComputerName para auditar hosts Windows remotos, o -DiscoverFromAD para el radio de impacto en el dominio.' `
                    'Ejecutar la recoleccion en un host Windows o via remoting.'
                continue
            }
            $data = & $CollectScript
        }
        else {
            $icmArgs = @{ ComputerName = $t; ScriptBlock = $CollectScript; ErrorAction = 'Stop' }
            if ($Credential) { $icmArgs['Credential'] = $Credential }
            $data = Invoke-Command @icmArgs
        }
    }
    catch {
        $allFindings += New-Finding $t 'Info' 'Conectividad' "No se pudo auditar: $($_.Exception.Message)" 'Verificar WinRM y permisos.'
        continue
    }

    $allFindings += Invoke-Analysis -Data $data -Baseline $PatchBaseline -NoAD:$SkipADLookup
}
Write-Progress -Activity 'Triaje NemesIIS' -Completed

# --- Salida ---
$order  = @{ 'Critica' = 0; 'Alta' = 1; 'Media' = 2; 'Baja' = 3; 'Info' = 4 }
$sorted = @($allFindings | Sort-Object @{ Expression = { $order[$_.Severidad] } }, Equipo)

Write-Host ''
foreach ($f in $sorted) {
    $color = switch ($f.Severidad) {
        'Critica' { 'Red' }
        'Alta'    { 'Magenta' }
        'Media'   { 'Yellow' }
        'Baja'    { 'Green' }
        default   { 'DarkGray' }
    }
    Write-Host ('  [{0}] ' -f $f.Severidad.ToUpper().PadRight(7)) -ForegroundColor $color -NoNewline
    Write-Host ('{0} | {1}' -f $f.Equipo, $f.Control) -ForegroundColor White
    Write-Host ('            {0}' -f $f.Detalle) -ForegroundColor Gray
    Write-Host ('            -> {0}' -f $f.Accion) -ForegroundColor DarkCyan
    Write-Host ''
}

Write-Host '  Resumen:' -ForegroundColor Cyan
foreach ($g in ($sorted | Group-Object Severidad | Sort-Object @{ Expression = { $order[$_.Name] } })) {
    Write-Host ('    {0,-8} {1}' -f $g.Name, $g.Count)
}
Write-Host ('    Equipos auditados: {0}' -f $targets.Count)
Write-Host ''

if ($CsvPath) {
    $sorted | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8
    Write-Host "  [+] CSV exportado a $CsvPath" -ForegroundColor Green
    Write-Host ''
}

$sorted
#endregion
