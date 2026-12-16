# Changelog

Todos los cambios relevantes de este proyecto se documentan aquí.
El formato sigue [Keep a Changelog](https://keepachangelog.com/) y el proyecto usa
[Versionado Semántico](https://semver.org/lang/es/).

## [1.1.0] - 2026-12-16

### Añadido
- Soporte multiplataforma: el enriquecimiento de Active Directory corre también en
  **PowerShell 7 sobre Linux / Kali**, no solo en Windows.
- Sección **"Ejecutando desde Kali / Linux"** en el README.
- Detección de plataforma y resolución del nombre de host multiplataforma.

### Cambiado
- Acceso a Active Directory migrado de **ADSI** (`System.DirectoryServices`, solo Windows)
  a **LDAP** (`System.DirectoryServices.Protocols`), portable entre Windows y Linux.
- La recolección local se omite con un mensaje claro en sistemas no Windows (el registro,
  IIS y CIM son de Windows).

### Notas
- Desde Linux hay que indicar `-DomainController` (un host Linux no está unido al dominio).
  La recolección de cada host sigue apuntando a Windows (WinRM/SSH remoto); el
  descubrimiento y el enriquecimiento de AD corren 100% desde Kali.

## [1.0.0] - 2026-12-15

### Añadido
- Versión inicial: triaje de solo lectura de **NemesIIS / IIS2Bleed** centrado en el
  radio de impacto sobre Active Directory.
- Verificación del estado de parche contra una baseline definida por el usuario,
  prerrequisitos de IIS2Bleed y resolución de la identidad de cada application pool contra AD.
- Consulta de Active Directory desde fuera del dominio (`-DomainCredential` / `-DomainController`).
- Diagrama de la cadena de ataque (SVG + PNG).
- Suite de pruebas (21 pruebas) para la lógica de severidad.
