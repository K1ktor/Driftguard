# Driftguard

Monitor integralności plików w stylu Tripwire. Driftguard zapisuje „zdjęcie” plików systemowych (hash SHA-256, rozmiar, uprawnienia, właściciel, czas modyfikacji, cele dowiązań), a przy kolejnym sprawdzeniu porównuje stan dysku z tym zdjęciem i alarmuje, gdy coś zostało **zmienione**, **dodane** albo **usunięte**.

- Czysty Python 3.8+, tylko biblioteka standardowa, zero zależności.
- Baza (baseline) jest podpisana kluczem HMAC, więc ktoś, kto podmieni plik, nie ukryje tego po cichu, edytując bazę.
- Alerty: syslog, plik logu, webhook (JSON z polem `text`, np. Slack/Discord/ntfy) i dowolna komenda (dostaje JSON na stdin, np. skrypt wysyłający maila).
- Kody wyjścia nadają się do crona i systemd: `0` brak zmian, `1` wykryto zmiany, `2` błąd, `3` baza naruszona lub brak klucza.

## Instalacja

```bash
git clone https://github.com/K1ktor/driftguard
cd driftguard
sudo pip install .          # albo: pipx install .
# bez instalacji: python3 -m driftguard ...
```

## Szybki start

```bash
sudo mkdir -p /etc/driftguard
sudo cp examples/driftguard.conf /etc/driftguard/driftguard.conf
sudo driftguard genkey        # tworzy /etc/driftguard/key (chmod 600)
sudo driftguard init          # skanuje pliki i zapisuje bazę
sudo driftguard check         # porównuje i alarmuje
```

Przykładowy wynik po zmianie pliku:

```
ALERT: 1 change(s) since the baseline (1 modified, 0 added, 0 removed)
  [MODIFIED] /etc/hosts
      sha256: 6ddf9e4f40a00c9c… -> 4c0b3a831969725d…
      size: 49 -> 56
      mtime: 1797074561 -> 1797074717
```

Bez pliku konfiguracyjnego też działa, wszystko da się podać w opcjach:

```bash
driftguard init  -p /etc -p /usr/bin --db ./baseline.json --key ./key
driftguard check -p /etc -p /usr/bin --db ./baseline.json --key ./key --json
```

## Komendy

| Komenda | Co robi |
|---|---|
| `driftguard genkey` | Tworzy klucz HMAC do podpisywania bazy. |
| `driftguard init` | Pierwszy skan i zapis bazy (`--force` nadpisuje istniejącą). |
| `driftguard check` | Porównanie z bazą, raport i alerty. `--json` daje raport w JSON, `--no-alert` tylko wypisuje, `--update` po raporcie przyjmuje zmiany do bazy. |
| `driftguard update` | Pokazuje zmiany i po potwierdzeniu (lub z `-y`) zapisuje nową bazę. Używaj po aktualizacjach systemu. |

Wspólne opcje: `-c/--config`, `-p/--path` (powtarzalne), `-x/--exclude`, `--db`, `--key` (`--key ''` wyłącza podpis), `-q/--quiet`.

## Konfiguracja

Plik INI, domyślnie `/etc/driftguard/driftguard.conf`. Pełny opisany przykład: [`examples/driftguard.conf`](examples/driftguard.conf).

- `[paths] include / exclude`: co monitorować i co pominąć. Wzorzec pasuje do pełnej ścieżki, prefiksu katalogu albo nazwy pliku (`*.swp`).
- `[database] path / key_file`: gdzie trzymać bazę i klucz.
- `[options] ignore_fields`: pola, których nie porównujemy (np. `mtime, inode`), `one_file_system`.
- `[alerts]`: `syslog`, `log_file`, `webhook`, `command`.

## Uruchamianie cykliczne

systemd (co godzinę):

```bash
sudo cp examples/systemd/driftguard.{service,timer} /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now driftguard.timer
```

albo cron:

```
0 * * * * /usr/local/bin/driftguard check -q
```

## Bezpieczeństwo: o czym pamiętać

- Root na tej maszynie może zmienić wszystko, łącznie z kluczem i samym Driftguardem. Dla mocniejszej ochrony trzymaj kopię bazy i klucza poza serwerem (lub na nośniku tylko do odczytu) i co jakiś czas sprawdzaj nią system.
- Po `apt upgrade` / `dnf update` uruchom `driftguard update`, żeby przyjąć legalne zmiany, zanim zginą wśród nich te podejrzane.
- Usunięcie klucza albo edycja bazy daje alarm „tamper” (kod wyjścia `3`), a nie ciche przejście.

## Testy

```bash
python3 -m unittest discover -s tests -t . -v
```

## Licencja

MIT
