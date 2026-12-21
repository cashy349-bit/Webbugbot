# Webbugbot by Venom

Single-URL web bug scanner + exploitation engine.

## Features
- 415+ bug classes with differential analysis
- Recon, fuzzing, and automated exploitation phase
- Custom wordlists (file or URL)
- Multi-URL mode
- Payload mutation (case, encoding, unicode, chunked)
- GraphQL introspection + JWT probes
- OOB collaborator stub
- HTML + JSON reports

## Quick start
See `use.txt` for full from-scratch setup on Termux, Windows, and Mac.

```bash
python3 -m venv venv
source venv/bin/activate   # or venv\Scripts\activate on Windows
pip install -r requirements.txt
python -m webbugbot.main --url https://target.tld
```

## Disclaimer
For authorized testing only. Do not use against systems you do not own or have explicit permission to test.
