# Bradesco Scanner — Final Edition

Projetos independentes de auditoria local e consentida.

## Windows (C#/.NET 8 WPF)
- **[Código-fonte do Windows](Windows/README.md)** — login `5653`, visual Dark/Crimson e 12 áreas de análise forense.
- **[Compilar BradescoScanner.exe](.github/workflows/build-windows.yml)** — GitHub Actions Windows x64, .NET 8, executável self-contained single-file.
- Relatórios por categoria: `Documentos/BradescoScanner/auditorias`, JSON/CSV/TXT/HTML + SHA-256.
- **Não** recupera todo arquivo apagado, não comprova cheat automaticamente, não transmite dados.
- Executável final: **Actions → Build BradescoScanner Windows EXE → Artifacts**.

## Android
- `scanner/`: Scanner de uso local e exportação voluntária de JSON.
- `admin/`: Leitor local de relatórios com PIN de interface.
- **[Compilação Android](.github/workflows/build-apks.yml)** — dois APKs gerados no GitHub Actions.
- O fluxo Android não coleta silenciosamente dados nem envia webhook automático.

**Uso somente com autorização do proprietário do dispositivo.** A ausência de registros e o encontro de termos suspeitos exigem interpretação técnica, não julgamento automático.
