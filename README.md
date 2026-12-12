<p align="center"><img src="docs/logo.png" alt="Driftguard" width="560"></p>

# Driftguard

Monitor integralności plików w stylu Tripwire. Driftguard zapisuje „zdjęcie” plików systemowych (hash SHA-256, rozmiar, uprawnienia, właściciel, czas modyfikacji, cele dowiązań), a przy kolejnym sprawdzeniu porównuje stan dysku z tym zdjęciem i alarmuje, gdy coś zostało **zmienione**, **dodane** albo **usunięte**.

- Czysty Python 3.8+, tylko biblioteka standardowa, zero zależności.
- Baza (baseline) jest podpisana kluczem HMAC, więc ktoś, kto podmieni plik, nie ukryje tego po cichu, edytując bazę.
- Alerty: syslog, plik logu, webhook (JSON z polem `text`, np. Slack/Discord/ntfy) i dowolna komenda (dostaje JSON na stdin, np. skrypt wysyłający maila).
- Kody wyjścia nadają się do crona i systemd: `0` brak zmian, `1` wykryto zmiany, `2` błąd, `3` baza naruszona lub brak klucza.

## Jak to wygląda

Kolorowa konsola z ikonami, czytelnymi wartościami (uprawnienia jako `rwsr-xr-x`, daty, rozmiary w KB), podsumowaniem i ostrzeżeniami o podejrzanych zmianach (nowy bit SUID/SGID, plik zapisywalny dla wszystkich, zmiana właściciela, nowy plik wykonywalny, podmiana pliku na symlink). Kolory włączają się same w terminalu, a w cronie i przy przekierowaniu do pliku są wyłączone (`--color always|never`, `NO_COLOR`).

Symulowany atak: zmieniony `/etc/hosts`, nowy plik w `/usr/bin`, usunięty `/etc/issue` i bit SUID na `/usr/bin/ls`:

![Wykrycie zmian](docs/screenshots/04-atak.png)

Próba ukrycia śladów przez edycję bazy kończy się alarmem „tamper”:

![Wykrycie edycji bazy](docs/screenshots/07-tamper.png)

`driftguard status` pokazuje konfigurację i stan bazy:

![Status](docs/screenshots/02-status.png)

Wszystkie zrzuty (pomoc, instalacja, alerty w logu i webhooku, raport JSON, `update`, testy) są w [`docs/screenshots`](docs/screenshots).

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

Alerty (log, syslog, webhook) mają prosty format tekstowy bez kolorów, łatwy do grepowania:

```
ALERT: 1 change(s) since the baseline (1 modified, 0 added, 0 removed)
  [MODIFIED] /etc/hosts
      sha256: 6ddf9e4f40a00c9c… -> 4c0b3a831969725d…
      size: 49 -> 56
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
| `driftguard status` | Konfiguracja, monitorowane ścieżki, kanały alertów, stan i podpis bazy. |

Wspólne opcje: `-c/--config`, `-p/--path` (powtarzalne), `-x/--exclude`, `--db`, `--key` (`--key ''` wyłącza podpis), `-q/--quiet`, `--color auto|always|never`.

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

155 testów jednostkowych (biblioteka standardowa `unittest`), osobno dla każdego modułu: `config`, `scanner`, `store`, `diff`, `alerts`, `ui` i `cli`. Pokrycie kodu: 97%.

```bash
python3 -m unittest discover -s tests -t . -v
# pokrycie (wymaga: pip install coverage)
python3 -m coverage run --source=driftguard -m unittest discover -s tests -t . && python3 -m coverage report
```

## Licencja

MIT
