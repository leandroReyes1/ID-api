# Respaldo de la base de datos de DESARROLLO (MySQL en Docker). No es para el VPS (usa backup.sh).
# Uso:  .\scripts\backup.ps1            (con Docker Desktop abierto y `docker compose up -d`)
# Genera backups\auth_central_YYYYMMDD_HHMMSS.sql y conserva los 10 más recientes.
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)

$dir = Join-Path (Get-Location) 'backups'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$file = Join-Path $dir ("auth_central_{0}.sql" -f (Get-Date -Format 'yyyyMMdd_HHmmss'))

# cmd.exe redirige en binario sin alterar la codificación (PowerShell 5 corrompería el volcado)
cmd /c "docker compose exec -T db mysqldump -uroot -proot_password --single-transaction --routines --triggers --no-tablespaces auth_central > `"$file`""
if ($LASTEXITCODE -ne 0) { Remove-Item -ErrorAction SilentlyContinue $file; throw 'mysqldump falló. ¿Está Docker abierto y el contenedor arriba?' }
if (-not (Select-String -Path $file -Pattern 'CREATE TABLE' -Quiet)) { Remove-Item $file; throw 'El respaldo no contiene tablas; se descartó.' }

Get-ChildItem $dir -Filter 'auth_central_*.sql' | Sort-Object LastWriteTime -Descending | Select-Object -Skip 10 | Remove-Item
"OK $file ({0:N1} KB)" -f ((Get-Item $file).Length / 1KB)
