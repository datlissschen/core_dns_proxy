# core_dns_proxy
Kleiner DNS-Proxy fürs Heimnetz – Demo des Chain-of-Responsibility-Patterns (Local Zone, Blocklist, Adblock, Cache, Upstream)


## Test
Um die Test laufen zu lassen werden folgende Befehle verwendet:

``uv run pytest``

## Nutzen des Projektes
Führe folgenden Befehl im Terminal aus um den DNS-Proxy zu aktivieren.

``uv run python src/main.py``

Um ihn zu deaktivieren benutze die Kombination ``Strg+C``.

Während des laufens kann dieser zudem manuell getestet werden. Hierbei sollte in ienem separaten Terminal folgender Befehl ``nslookup example.com 127.0.0.1`` eingegeben werden.