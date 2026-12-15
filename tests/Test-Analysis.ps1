<#
.SYNOPSIS
    Pruebas de la logica de analisis de Invoke-NemesIISTriage.ps1 con datos sinteticos.

.DESCRIPTION
    El script principal ejecuta su orquestacion al cargarse, asi que estas pruebas extraen
    sus funciones del AST y las evaluan en aislamiento. Se alimentan equipos ficticios que
    cubren los casos que no se pueden reproducir en un equipo sin IIS.

    Uso:  .\tests\Test-Analysis.ps1
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

$scriptPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'Invoke-NemesIISTriage.ps1'
if (-not (Test-Path -LiteralPath $scriptPath)) {
    throw "No se encontro el script principal en $scriptPath"
}

# --- Extraer las funciones del script principal sin ejecutar su orquestacion ---
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$errors)
if ($errors -and $errors.Count -gt 0) {
    throw "El script principal tiene $($errors.Count) errores de sintaxis."
}

$wanted = @('Test-PatchState', 'New-Finding', 'Invoke-Analysis', 'Get-AdLdapPath')
$funcs  = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)
foreach ($f in $funcs) {
    if ($wanted -contains $f.Name) {
        . ([scriptblock]::Create($f.Extent.Text))
    }
}
foreach ($w in $wanted) {
    if (-not (Get-Command $w -ErrorAction SilentlyContinue)) { throw "No se pudo cargar la funcion $w" }
}

# --- Utilidades de prueba ---
$script:Pass = 0
$script:Fail = 0

function Assert-Finding {
    param(
        [string]$Name,
        [object[]]$Findings,
        [string]$ControlMatch,
        [string]$ExpectedSeverity
    )
    $hit = @($Findings | Where-Object { $_.Control -match $ControlMatch -and $_.Severidad -eq $ExpectedSeverity })
    if ($hit.Count -gt 0) {
        $script:Pass++
        Write-Host "  [OK]   $Name" -ForegroundColor Green
    } else {
        $script:Fail++
        Write-Host "  [FAIL] $Name" -ForegroundColor Red
        Write-Host "         esperaba Control~'$ControlMatch' con severidad '$ExpectedSeverity'" -ForegroundColor DarkGray
        Write-Host "         obtuvo: $(($Findings | ForEach-Object { "$($_.Severidad)/$($_.Control)" }) -join ' ; ')" -ForegroundColor DarkGray
    }
}

function Assert-NoFinding {
    param([string]$Name, [object[]]$Findings, [string]$ControlMatch, [string]$Severity)
    $hit = @($Findings | Where-Object { $_.Control -match $ControlMatch -and $_.Severidad -eq $Severity })
    if ($hit.Count -eq 0) {
        $script:Pass++
        Write-Host "  [OK]   $Name" -ForegroundColor Green
    } else {
        $script:Fail++
        Write-Host "  [FAIL] $Name (aparecio un hallazgo que no debia)" -ForegroundColor Red
    }
}

function New-FakeHost {
    param(
        [string]$Name = 'TESTWEB',
        [bool]$IIS = $true,
        [object[]]$Pools = @(),
        [object[]]$Sites = @(),
        [object[]]$MachineKeys = @(),
        [string]$SystemWebV4 = '4.8.4770.0',
        [string]$HttpSys = '10.0.20348.1000',
        [string]$Http2Tls = 'DefaultOn',
        [string]$ShortName83 = 'Habilitado (valor por defecto)'
    )
    [pscustomobject]@{
        ComputerName   = $Name
        CollectError   = $null
        IISInstalled   = $IIS
        SystemWebV4    = $SystemWebV4
        SystemWebV2    = $null
        HttpSysVersion = $HttpSys
        Http2Tls       = $Http2Tls
        Http2Cleartext = 'Disabled'
        Http3          = 'Disabled'
        ShortName83    = $ShortName83
        AppPools       = $Pools
        Sites          = $Sites
        MachineKeys    = $MachineKeys
    }
}

function New-FakePool {
    param([string]$Name, [string]$Runtime = 'v4.0', [string]$IdentityType = 'ApplicationPoolIdentity', [string]$UserName = $null)
    [pscustomobject]@{
        Name = $Name; RuntimeVersion = $Runtime; IdentityType = $IdentityType; UserName = $UserName
    }
}

$emptyBaseline = @{ 'SystemWeb_v4' = $null; 'SystemWeb_v2' = $null; 'HttpSys' = $null }
$realBaseline  = @{ 'SystemWeb_v4' = '4.8.9300.0'; 'SystemWeb_v2' = $null; 'HttpSys' = '10.0.20348.9999' }

Write-Host ''
Write-Host '  Pruebas de Invoke-Analysis' -ForegroundColor Cyan
Write-Host ''

# --- 1. Equipo sin IIS ---
$f = @(Invoke-Analysis -Data (New-FakeHost -Name 'NOIIS' -IIS $false) -Baseline $emptyBaseline -NoAD)
Assert-Finding 'Sin IIS -> fuera de alcance' $f 'Alcance' 'Info'

# --- 2. Baseline sin configurar -> NO VERIFICADO, nunca "Parcheado" silencioso ---
$f = @(Invoke-Analysis -Data (New-FakeHost) -Baseline $emptyBaseline -NoAD)
Assert-Finding 'Baseline vacia -> parche no verificado' $f 'Parche NemesIIS' 'Media'

# --- 3. Version por debajo de la baseline -> Critica ---
$f = @(Invoke-Analysis -Data (New-FakeHost -SystemWebV4 '4.8.4770.0') -Baseline $realBaseline -NoAD)
Assert-Finding 'System.Web.dll desactualizado -> critica' $f 'Parche NemesIIS' 'Critica'
Assert-Finding 'http.sys desactualizado -> critica'       $f 'Parche IIS2Bleed' 'Critica'

# --- 4. Version igual o superior -> sin hallazgo de parche ---
$f = @(Invoke-Analysis -Data (New-FakeHost -SystemWebV4 '4.8.9300.0' -HttpSys '10.0.20348.9999') -Baseline $realBaseline -NoAD)
Assert-NoFinding 'System.Web.dll parcheado -> sin hallazgo' $f 'Parche NemesIIS' 'Critica'

# --- 5. App pool clasico con cuenta de DOMINIO -> Alta (sin consulta a AD) ---
$pools = @(New-FakePool -Name 'AppCorp' -Runtime 'v4.0' -IdentityType 'SpecificUser' -UserName 'CONTOSO\svc_web')
$sites = @([pscustomobject]@{ SiteName='Corp'; Path='/'; AppPool='AppCorp'; PhysicalPath='C:\inetpub\corp'; Bindings='http://*:80:' })
$f = @(Invoke-Analysis -Data (New-FakeHost -Pools $pools -Sites $sites) -Baseline $emptyBaseline -NoAD)
Assert-Finding 'Pool con cuenta de dominio -> alta' $f 'Identidad del app pool' 'Alta'

# --- 6. App pool como LocalSystem -> Critica ---
$pools = @(New-FakePool -Name 'Legacy' -Runtime 'v2.0' -IdentityType 'LocalSystem')
$f = @(Invoke-Analysis -Data (New-FakeHost -Pools $pools) -Baseline $emptyBaseline -NoAD)
Assert-Finding 'Pool como LocalSystem -> critica' $f 'Identidad del app pool' 'Critica'

# --- 7. App pool como NetworkService -> Alta ---
$pools = @(New-FakePool -Name 'Net' -Runtime 'v4.0' -IdentityType 'NetworkService')
$f = @(Invoke-Analysis -Data (New-FakeHost -Pools $pools) -Baseline $emptyBaseline -NoAD)
Assert-Finding 'Pool como NetworkService -> alta' $f 'Identidad del app pool' 'Alta'

# --- 8. Cuenta LOCAL (no de dominio) -> Media, no Alta ---
$pools = @(New-FakePool -Name 'Local' -Runtime 'v4.0' -IdentityType 'SpecificUser' -UserName 'TESTWEB\iisuser')
$f = @(Invoke-Analysis -Data (New-FakeHost -Pools $pools) -Baseline $emptyBaseline -NoAD)
Assert-Finding 'Cuenta local con prefijo de equipo -> media' $f 'Identidad del app pool' 'Media'

# --- 8b. Cuenta local con prefijo '.' -> Media ---
$pools = @(New-FakePool -Name 'Dot' -Runtime 'v4.0' -IdentityType 'SpecificUser' -UserName '.\iisuser')
$f = @(Invoke-Analysis -Data (New-FakeHost -Pools $pools) -Baseline $emptyBaseline -NoAD)
Assert-Finding "Cuenta local con prefijo '.' -> media" $f 'Identidad del app pool' 'Media'

# --- 8c. UPN de dominio sin barra invertida -> Alta ---
$pools = @(New-FakePool -Name 'Upn' -Runtime 'v4.0' -IdentityType 'SpecificUser' -UserName 'svc_web@contoso.local')
$f = @(Invoke-Analysis -Data (New-FakeHost -Pools $pools) -Baseline $emptyBaseline -NoAD)
Assert-Finding 'Cuenta de dominio en formato UPN -> alta' $f 'Identidad del app pool' 'Alta'

# --- 9. Pool sin codigo administrado (.NET Core) -> fuera del radio de NemesIIS ---
$pools = @(New-FakePool -Name 'CoreApp' -Runtime '' -IdentityType 'ApplicationPoolIdentity')
$f = @(Invoke-Analysis -Data (New-FakeHost -Pools $pools) -Baseline $emptyBaseline -NoAD)
Assert-Finding 'Solo pools sin codigo administrado -> alcance reducido' $f 'Alcance' 'Info'

# --- 10. Prerrequisitos de IIS2Bleed presentes -> Media ---
$f = @(Invoke-Analysis -Data (New-FakeHost -Http2Tls 'DefaultOn' -ShortName83 'Habilitado (valor por defecto)') -Baseline $emptyBaseline -NoAD)
Assert-Finding 'Prerrequisitos IIS2Bleed presentes -> media' $f 'Prerrequisitos IIS2Bleed' 'Media'

# --- 11. 8.3 deshabilitado en todos los volumenes -> sin hallazgo de prerrequisitos ---
$f = @(Invoke-Analysis -Data (New-FakeHost -ShortName83 'Deshabilitado en todos los volumenes') -Baseline $emptyBaseline -NoAD)
Assert-NoFinding '8.3 deshabilitado -> sin hallazgo de prerrequisitos' $f 'Prerrequisitos IIS2Bleed' 'Media'

# --- 12. machineKey explicito -> Alta ---
$mk = @([pscustomobject]@{ Path='C:\inetpub\corp\web.config'; ValidationLength=128; DecryptionLength=48 })
$f = @(Invoke-Analysis -Data (New-FakeHost -MachineKeys $mk) -Baseline $emptyBaseline -NoAD)
Assert-Finding 'machineKey explicito -> alta' $f 'machineKey explicito' 'Alta'

# --- 13. Error de recoleccion -> Info, sin excepcion ---
$bad = New-FakeHost
$bad.CollectError = 'Acceso denegado'
$f = @(Invoke-Analysis -Data $bad -Baseline $emptyBaseline -NoAD)
Assert-Finding 'Error de recoleccion -> info' $f 'Recoleccion' 'Info'

# --- Resolucion de la ruta LDAP (equipo fuera del dominio) ---------------------------

function Assert-Equal {
    param([string]$Name, $Expected, $Actual)
    if ($Expected -eq $Actual) {
        $script:Pass++
        Write-Host "  [OK]   $Name" -ForegroundColor Green
    } else {
        $script:Fail++
        Write-Host "  [FAIL] $Name" -ForegroundColor Red
        Write-Host "         esperaba '$Expected', obtuvo '$Actual'" -ForegroundColor DarkGray
    }
}

Write-Host ''
Write-Host '  Pruebas de Get-AdLdapPath' -ForegroundColor Cyan
Write-Host ''

Assert-Equal '-DomainController explicito tiene prioridad' `
    'LDAP://DC01.corp.local' (Get-AdLdapPath -Server 'DC01.corp.local' -UserName 'otro@dominio.tld')

Assert-Equal 'UPN -> dominio deducido' `
    'LDAP://corp.local' (Get-AdLdapPath -Server $null -UserName 'svc_audit@corp.local')

Assert-Equal 'DOMINIO\usuario -> NetBIOS deducido' `
    'LDAP://CORP' (Get-AdLdapPath -Server $null -UserName 'CORP\svc_audit')

Assert-Equal 'Sin servidor ni credencial -> contexto actual' `
    'LDAP://' (Get-AdLdapPath -Server $null -UserName $null)

Assert-Equal 'Usuario sin dominio -> contexto actual' `
    'LDAP://' (Get-AdLdapPath -Server $null -UserName 'svc_audit')

Write-Host ''
Write-Host "  Resultado: $($script:Pass) OK, $($script:Fail) fallidas" -ForegroundColor $(if ($script:Fail -eq 0) { 'Green' } else { 'Red' })
Write-Host ''

if ($script:Fail -gt 0) { exit 1 }
exit 0
