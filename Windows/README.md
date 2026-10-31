# BradescoScanner — Final Edition • Windows

Aplicativo WPF para auditoria **voluntária, local e somente leitura** em Windows 10/11 x64.
Não é antivírus, laudo pericial completo ou detector garantido de cheats. Requer UAC administrativo por configuração do projeto.

## O que está implementado
- Login com PIN fixo 5653, comparação de SHA-256 e bloqueio de 30s após 5 falhas. PIN é uma **barreira visual**, não proteção criptográfica.
- Painel Dark/Crimson WPF e menu 00–11, pesquisa, modos rápido/completo e cancelamento.
- Processos de jogos: enumeração, metadados de memória via VirtualQueryEx, pequenas amostras somente de processos-alvo e padrões genéricos. Não há dump de memória.
- Arquivos locais: extensões, assinatura inicial MZ/ZIP, entropia amostral, comandos em scripts, timestamps, metadados e SHA-256.
- BAM, UserAssist ROT13, Prefetch, PCA e indícios relacionados em WER.
- Consulta **metadados** do USN Journal nativo com P/Invoke; comparação do ID e número USN em duas execuções. **Não** faz enumeração de registros USN v2/v3 ou recuperação de exclusões históricas.
- Eventos 1102, 104, 4719, 5007, 7040, 7045 e referências relacionadas, quando canais estão acessíveis.
- Serviços, Prefetch, USBSTOR, macros, DNS filtrado, conexões contadas, drivers relevantes e flags BCD.
- ClientAppSettings.json do Roblox, SHA-256, chaves e comparação de duas leituras com intervalo de 2s. **Não** realiza monitoramento em tempo real contínuo.
- Relatórios locais por categoria em JSON, CSV, TXT e HTML com hashes dos artefatos.

## Limitações importantes
- Logs ausentes não demonstram limpeza; presença de software/strings não prova cheat ou bypass.
- Timestamps não atribuem autoria nem identificam uso durante partida.
- Enumeração de memória, arquivos, logs e registro é parcial e sujeita a permissões/proteções e limites.
- Não implementa process hollowing completo, varredura de threads suspensas, enumeração detalhada do USN nem parsing do Amcache.hve. O scanner **não afirma** realizá-los.
- Não instala, baixa, injeta ou executa ferramentas terceiras; não faz uploads, webhooks ou transmissão automática.
- Teste de build no GitHub não substitui validação em Windows real e eventual reputação SmartScreen.

## Compilação
```powershell
dotnet publish src\BradescoScanner\BradescoScanner.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -o publish
```
Arquivo: `publish\BradescoScanner.exe` (WPF e componentes podem ser extraídos temporariamente durante execução).
Requer **Windows**, SDK .NET 8 e conexão na restauração de dependências.

## GitHub
- No repositório Android existente, o projeto está sob `Windows/`, e o workflow é `.github/workflows/build-windows.yml`.
- Para criar repositório privado independente `YyBra/BradescoScanner`, copie o diretório `Windows` para o PC e execute `setup-and-push-github.ps1`. O script exige Git, GitHub CLI autenticado e .NET. Novo repositório executa `.github/workflows/build-release.yml`.

## Privacidade
Leia o termo da tela de login. Os relatórios incluem caminhos do usuário e eventos locais; revise e compartilhe apenas com consentimento explícito do dono.
