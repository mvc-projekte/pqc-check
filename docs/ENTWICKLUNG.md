# Entwicklung

## Aufbau

| Projekt | Inhalt |
|---|---|
| `src/MVC.PqcCheck.Core` | Prüflogik (nur lesend), Bewertung, Export (Excel, HTML, JSON, CSV), Profile, Demodaten |
| `src/MVC.PqcCheck.App` | WPF-Oberfläche; mit Parametern gestartet läuft dieselbe EXE ohne Oberfläche |
| `tests/MVC.PqcCheck.Tests` | xUnit-Tests (laufen ohne Active Directory) |
| `installer` | MSI mit WiX 5 |

Ziel: .NET 10 (`net10.0-windows`), x64, self-contained, Einzeldatei.

## Lokal bauen

Voraussetzung: .NET 10 SDK.

```
dotnet build MVC.PqcCheck.slnx -c Release
dotnet test tests/MVC.PqcCheck.Tests/MVC.PqcCheck.Tests.csproj -c Release

dotnet publish src/MVC.PqcCheck.App/MVC.PqcCheck.App.csproj -c Release -r win-x64 --self-contained true ^
  -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true ^
  -p:DebugType=none -o artifacts\portable

copy README.md artifacts\portable\ & copy README.de.md artifacts\portable\ & copy LICENSE artifacts\portable\
dotnet build installer\MVC.PqcCheck.Installer.wixproj -c Release -p:AppPublishDir=%CD%\artifacts\portable\ -o artifacts\msi
```

## Build und Release über GitHub

Jeder Push baut und testet auf `windows-latest` (`.github/workflows/build.yml`). Die portable ZIP-Datei und das MSI hängen als Artefakt am Lauf.

Ein Release entsteht durch ein Tag:

```
git tag v0.2.0
git push origin v0.2.0
```

## Signieren

Die Pipeline signiert EXE und MSI automatisch, wenn im Repository unter *Settings → Secrets and variables → Actions* diese Secrets angelegt sind:

| Secret | Inhalt |
|---|---|
| `CODESIGN_PFX_BASE64` | Code-Signing-Zertifikat als PFX, Base64-kodiert |
| `CODESIGN_PFX_PASSWORD` | Kennwort der PFX-Datei |

Ohne diese Secrets wird unsigniert gebaut. Alternativ lokal signieren:

```
signtool sign /f codesign.pfx /p <Kennwort> /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 MVC-PQC-Check.exe
```

Liegt das Zertifikat auf einem Hardware-Token, nur lokal signieren und das Zertifikat **nicht** als Secret hinterlegen.

## Grundsätze

- Alle Prüfungen sind **nur lesend**. Neue Prüfungen dürfen nichts ändern.
- Texte in der Oberfläche und im Bericht in **leichter Sprache**.
- Beispiele und Demodaten nur mit erfundenen Namen (`example.local`).
- Kundenprofile und Berichte gehören nicht ins Repository (`.gitignore`).
