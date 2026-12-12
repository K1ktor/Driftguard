<p align="center"><img src="docs/logo.png" alt="Driftguard" width="560"></p>

# Driftguard

Monitor integralności plików w stylu Tripwire. Driftguard zapisuje „zdjęcie” plików systemowych (hash SHA-256, rozmiar, uprawnienia, właściciel, czas modyfikacji, cele dowiązań), a przy kolejnym sprawdzeniu porównuje stan dysku z tym zdjęciem i alarmuje, gdy coś zostało **zmienione**, **dodane** albo **usunięte**.

- Działa na **Linuksie i Windowsie** (10/11, Server 2016+).
- Czysty Python 3.8+, tylko biblioteka standardowa, zero zależności (na Windowsie także bez pywin32).
- Baza (baseline) jest podpisana kluczem HMAC, więc ktoś, kto podmieni plik, nie ukryje tego po cichu, edytując bazę.
- Alerty: syslog, plik logu, webhook (JSON z polem `text`, np. Slack/Discord/ntfy) i dowolna komenda (dostaje JSON na stdin, np. skrypt wysyłający maila).
- Kody wyjścia nadają się do crona, systemd i Harmonogramu zadań: `0` brak zmian, `1` wykryto zmiany, `2` błąd, `3` baza naruszona lub brak klucza.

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

## Windows

Na Windowsie Driftguard zamiast uprawnień POSIX zapisuje to, co ma tam znaczenie: **hash SHA-256, rozmiar, atrybuty (R H S...), właściciela, listę ACL** i czas modyfikacji. Junctiony i symlinki są zapisywane z celem, ale skaner nie wchodzi do środka.

| | Windows |
|---|---|
| Domyślnie monitorowane | `%SystemRoot%\System32` (z `drivers\etc\hosts`), `%SystemRoot%\SysWOW64`, folder Autostartu |
| Pomijane (zmieniają się same) | `System32\config`, `LogFiles`, `winevt`, `spool`, `catroot2`, `*.log`, `*.etl` ... |
| Konfiguracja, baza, klucz, log | `C:\ProgramData\Driftguard\` (dostęp tylko dla Administratorów i SYSTEM) |
| Alerty | **Dziennik zdarzeń** (Application, źródło `Driftguard`, ID 100 = zmiany, 101 = naruszona baza), plik logu, webhook, komenda |
| Uruchamianie cykliczne | **Harmonogram zadań**, co godzinę jako SYSTEM |
| Ostrzeżenia o ryzyku | zmiana ACL, zmiana właściciela, plik ukryty, nowy `.exe/.dll/.ps1/.bat/...` |

Instalacja (PowerShell **jako Administrator**):

```powershell
git clone https://github.com/K1ktor/driftguard
cd driftguard
pip install .
powershell -ExecutionPolicy Bypass -File examples\windows\install-task.ps1
```

Skrypt kopiuje [`examples/windows/driftguard.conf`](examples/windows/driftguard.conf) do `C:\ProgramData\Driftguard`, tworzy klucz i pierwszy baseline, a potem rejestruje zadanie „Driftguard check” (domyślnie co 60 min, `-IntervalMinutes 30` zmienia interwał). Alerty znajdziesz w *Podglądzie zdarzeń → Dzienniki systemu Windows → Aplikacja*. Ręcznie działa tak samo jak na Linuksie: `driftguard check`, `driftguard update`, `driftguard status`. Kolory działają w Windows Terminal, PowerShellu i zwykłym `cmd`. Usunięcie zadania: `examples\windows\uninstall-task.ps1`.

Prawdziwe uruchomienie na Windows (GitHub Actions, `windows-latest`): zmieniony `hosts`, nowy plik w Autostarcie, ukryty plik i zmiana ACL:

![Windows: wykrycie zmian](docs/screenshots/windows/win-04-atak.png)

Alert w Dzienniku zdarzeń:

![Windows: Dziennik zdarzeń](docs/screenshots/windows/win-05-eventlog.png)

Pozostałe zrzuty z Windowsa: [`docs/screenshots/windows`](docs/screenshots/windows).

Pierwszy skan całego System32 może potrwać kilka minut, bo trzeba policzyć hash każdego pliku. Po aktualizacjach Windows (Patch Tuesday) uruchom `driftguard update`.

## Uruchamianie cykliczne (Linux)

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

Testy jednostkowe (biblioteka standardowa `unittest`), osobno dla każdego modułu: `config`, `scanner`, `store`, `diff`, `alerts`, `ui`, `cli`, plus testy integracyjne Windows (`test_windows.py`: właściciel i ACL przez WinAPI, junctiony, długie ścieżki, `attrib`, `icacls`, prawdziwy Dziennik zdarzeń). GitHub Actions uruchamia je na Ubuntu i Windows, a do tego pełne demo na Windowsie: instalacja, atak, Dziennik zdarzeń i Harmonogram zadań.

```bash
python3 -m unittest discover -s tests -t . -v
# pokrycie (wymaga: pip install coverage)
python3 -m coverage run --source=driftguard -m unittest discover -s tests -t . && python3 -m coverage report
```

## Licencja

MIT
