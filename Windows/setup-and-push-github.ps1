#requires -Version 5.1
param(
    [string]$RepoName = 'BradescoScanner',
    [string]$Owner = 'YyBra'
)
$ErrorActionPreference = 'Stop'
$work = Split-Path -Parent $MyInvocation.MyCommand.Path
Push-Location $work
try {
    foreach ($command in @('git', 'gh', 'dotnet')) {
        if (-not (Get-Command $command -ErrorAction SilentlyContinue)) {
            throw "Instale primeiro: $command"
        }
    }
    if (-not (Test-Path 'src\BradescoScanner\BradescoScanner.csproj')) {
        throw "Execute o script dentro da pasta Windows extraida."
    }
    gh auth status
    if ($LASTEXITCODE -ne 0) { throw 'Execute gh auth login e repita.' }
    if (-not (Test-Path '.git')) { git init -b main }
    git add .
    git commit -m 'feat: BradescoScanner Windows Final Edition' 2>$null
    if ($LASTEXITCODE -ne 0) { Write-Host 'Repositorio local sem mudancas novas.' }
    gh repo create "$Owner/$RepoName" --private --source . --remote origin --push
    if ($LASTEXITCODE -ne 0) {
        throw 'Nao foi possivel criar/enviar repositorio; verifique existencia e permissoes.'
    }
    Write-Host 'Repositorio criado e push realizado. Confira a aba Actions.'
}
finally { Pop-Location }
