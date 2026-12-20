# env-doctor

Leichtgewichtiger `.env`-Validator & Secret-Scanner ohne externe Python-Abhängigkeiten. Verhindert fehlende Umgebungsvariablen in Produktion und schützt als Git Pre-Commit-Hook vor geleakten Tokens.

## Features
- Vergleicht `.env` gegen `.env.example` (fehlende, leere, doppelte oder Platzhalter-Werte)
- Automatische & explizite Typprüfung (`port`, `url`, `int`, `bool`, `email`, `optional` via `# @type:...`)
- Secret-Scanner für Discord-Webhooks, Bot-Tokens, GitHub PATs, AWS Keys, Stripe Keys & Private Keys
- Ein-Befehl-Installation als Git `pre-commit`-Hook (blockiert zusätzlich gestagte `.env`-Dateien)

## Quick Start
```bash
# Lokale .env gegen .env.example prüfen
python3 env_doctor.py --env .env --example .env.example

# Strenger Modus (undokumentierte Keys = Fehler)
python3 env_doctor.py --strict

# Ordner rekursiv auf Secrets prüfen
python3 env_doctor.py --scan-dir .

# Als Git Pre-Commit-Hook installieren
python3 env_doctor.py --install-hook
```

## Inline-Ignore
Falls eine Testdatei absichtlich einen Beispiel-String enthält, kann die Zeile mit `# env-doctor:ignore` markiert werden.
