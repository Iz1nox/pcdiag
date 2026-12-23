# pcdiag

Przenośne narzędzie diagnostyczne dla Windows. Sprawdza komputer i mówi po ludzku, co jest nie tak i co z tym zrobić.

- **Dom:** dla zwykłego użytkownika. Duży przycisk „Sprawdź komputer” i proste wyjaśnienia.
- **Service desk:** dla technika i komputerów w domenie AD. Domena, GPO, Kerberos, DC, kanał zabezpieczeń, raport do zgłoszenia.

> **Status:** wczesny etap (M0, szkielet projektu). Program jeszcze niczego nie diagnozuje. Pełna specyfikacja i kamienie milowe: [PLAN.md](PLAN.md).

## Zasady

- Domyślnie **tylko odczyt**. Naprawy są osobne i zawsze wymagają potwierdzenia.
- **Zero telemetrii.** Patrz sekcja [Ruch sieciowy](#ruch-sieciowy).
- Działa **bez uprawnień administratora**. Testy, które ich wymagają, są pomijane z wyjaśnieniem.
- Bez instalacji, bez rejestru. Dane zostają lokalnie.

## Pliki programu

| Plik | Dla kogo |
|---|---|
| `pcdiag.exe` | interfejs graficzny; użytkownik domowy potrzebuje tylko tego pliku |
| `pcdiag-cli.exe` | wiersz poleceń do skryptów, Intune, PsExec, RMM (bez interfejsu graficznego, mniejszy) |

Oba działają samodzielnie. Nie mają płatnego podpisu cyfrowego, więc przy pierwszym uruchomieniu Windows (SmartScreen) może ostrzec; jak wtedy sprawdzić plik, opisuje [CZYTAJ.txt](docs/CZYTAJ.txt). Docelowo: Windows 10 22H2+, Windows 11, opcjonalnie Windows Server 2016+.

Okno rysuje procesor, bez udziału karty graficznej, żeby program działał także z uszkodzonym sterownikiem, przez pulpit zdalny i w maszynie wirtualnej. Kartę włącza `pcdiag.exe --gpu`; gdy to się nie uda, program sam wraca do rysowania procesorem.

## Wiersz poleceń (od M1)

```
pcdiag-cli run [--mode home|desk] [--only gpo,domain] [--json [PLIK]] [--html raport.html] [--redact] [--timeout 10] [--offline]
pcdiag-cli list
pcdiag-cli fix <fix-id> [--yes] [--offline]
```

- `--mode`: domyślnie `desk`, gdy komputer jest w domenie, w innym razie `home`.
- `--only`: identyfikatory testów albo grupy (pierwszy człon identyfikatora, np. `net`), po przecinku.
- `--json`: raport JSON (`schema_version`, wyniki z kluczami tekstów i gotowymi zdaniami po polsku). Bez ścieżki albo z `-` trafia na standardowe wyjście zamiast tekstu dla ludzi.
- `--html raport.html`: raport dla ludzi w jednym pliku, do wysłania mailem albo wydruku. Na górze najważniejsze problemy, niżej wszystkie testy. Nie ma w nim skryptów i niczego nie pobiera z sieci. Zawiera nazwy komputerów i kont oraz adresy. W oknie ten sam raport tworzy przycisk „Raport HTML” na ekranie Raporty. Krótkie podsumowanie do wklejenia w zgłoszenie kopiuje tam przycisk „Kopiuj”, a po skanie także szybka akcja na ekranie Start.
- `--redact`: zastępuje nazwy komputerów, kont, domen, sieci, lokacji i jednostek organizacyjnych oraz adresy, SID-y i numery seryjne zmyślonymi, w raportach i na ekranie. Ta sama nazwa ma w całym raporcie ten sam zamiennik (`PC-DOM-01` to badany komputer). Zostają nazwy zasad (GPO), udziałów, programów i urządzeń: bez nich raport niewiele by mówił, więc przejrzyj go przed wysłaniem poza firmę. W oknie to samo robi ustawienie „Ukrywaj nazwy i adresy”, dla raportów HTML i kopiowanych tekstów.
- `fix`: najpierw pokazuje, co się stanie, i pyta o zgodę. `--yes` pomija pytanie; bez niego i bez okna konsoli (skrypt, zaplanowane zadanie) nic się nie wykona. Nie otwiera okna UAC: naprawy z uwagą `admin` na liście uruchamiaj w konsoli administratora. Po restarcie usługi, synchronizacji zegara i `sfc` sprawdza jeszcze, czy to zadziałało. Ctrl+C przerywa `sfc` i `DISM`; krótkie naprawy zawsze dochodzą do końca. Rejestracja w DNS trwa w tle, więc kod 0 znaczy tam tylko, że Windows ją zaczął.

Kodowanie: w oknie konsoli tekst pokazuje się zawsze poprawnie. Przekierowany (`>`, potok, `$x = ...`) jest kodowany w stronie kodowej konsoli, tak jak w `ipconfig`: na polskim Windows to 852, a Windows PowerShell 5.1 czyta go wtedy bez krzaków. Znaki, których ta strona nie ma, zastępują proste odpowiedniki („” → `"`, `·` → `|`, `…` → `...`, `→` → `->`). Po `chcp 65001` i w PowerShell 7 z UTF-8 tekst idzie w UTF-8. Raport JSON jest zawsze w UTF-8. W Windows PowerShell 5.1 zapisuj go więc do pliku (`--json raport.json`), bo przez potok PowerShell odczyta go w stronie kodowej konsoli i zepsuje polskie litery.

Kody wyjścia `run` (wygrywa pierwszy pasujący warunek):

| Kod | Znaczenie |
|---|---|
| 2 | co najmniej jeden problem (`Fail`) |
| 3 | brak problemów, ale co najmniej jeden test się nie wykonał (`Error`, także timeout): diagnoza niepełna |
| 1 | tylko ostrzeżenia |
| 0 | wszystko OK (testy pominięte się nie liczą) |
| 64 | złe argumenty |
| 70 | błąd wewnętrzny programu |

Kody wyjścia `fix`: 0 = wykonana, 1 = nie udała się albo nie zadziałała, 4 = nic nie uruchomiono (brak zgody, brak uprawnień administratora, naprawa nie na ten komputer) albo została przerwana, 64 = złe argumenty, 70 = błąd wewnętrzny.

## Ruch sieciowy

pcdiag nie wysyła żadnych danych o komputerze ani użytkowniku. Nie sprawdza aktualizacji i niczego nie pobiera. Łączy się z siecią wyłącznie w ramach testów diagnostycznych:

| Dokąd | Czym | Po co | Test |
|---|---|---|---|
| brama domyślna | ICMP (ping) | czy sieć lokalna działa | `net.basics` |
| serwery DNS skonfigurowane na kartach | DNS | czy rozwiązywanie nazw działa; po naprawie „Zarejestruj komputer w DNS” w domenie także, czy serwer zna nazwę tego komputera | `net.basics`, `domain.dns_srv`, sprawdzenie po naprawie |
| `www.msftconnecttest.com` (`/connecttest.txt`) | HTTP, bezpośrednio (bez proxy) | dostęp do internetu, wykrycie portalu logowania; ten sam adres, którego używa sam Windows (NCSI) | `net.basics` |
| `dns.msftncsi.com` | DNS | jak wyżej | `net.basics` |
| serwer czasu ustawiony w Windows (domyślnie `time.windows.com`, w domenie kontrolery domeny) | DNS, jedno zapytanie SNTP (UDP 123) | czy zegar komputera jest dokładny | `time.sync`, także po naprawie „Zsynchronizuj zegar” |
| kontrolery domeny | lokalizator DC (DNS, LDAP UDP), LDAP 389 z logowaniem bieżącego użytkownika i LDAPS 636 bez logowania, SMB (odczyt `SYSVOL` i `NETLOGON`, a w `SYSVOL` plików `gpt.ini` zastosowanych GPO), SNTP (UDP 123), próba połączenia TCP z portami 53, 88, 135, 389, 445, 464, 3268 | testy domenowe; działa także w trybie `--offline`, bo nie wychodzi poza domenę | checki `domain.*`, `gpo.*` |
| Windows Update albo źródło ustawione w zasadach | pobiera sam Windows (`DISM /RestoreHealth`) | naprawa magazynu składników, tylko po potwierdzeniu; wyłączona w trybie `--offline` | naprawa „Napraw magazyn składników (DISM)” |
| serwery z zasad (WSUS, udziały, drukarki, proxy) | zależnie od usługi | czy odpowiadają | `updates.wsus`, `drives.mapped`, `printers.gpo`, `net.proxy` |

Zapytania HTTP mają nagłówek `User-Agent: pcdiag/<wersja>`, bez nazwy komputera i użytkownika.

Tryb offline (`--offline` albo przełącznik w ustawieniach) wyłącza wszystko, co wychodzi poza sieć lokalną i domenę.

Ta tabela opisuje stan docelowy i będzie aktualizowana razem z kodem: każdy nowy cel połączenia musi się w niej znaleźć.

## Dane programu

Okno zapisuje ustawienia (`settings.toml`), 20 ostatnich skanów (`reports\`, pliki JSON i raporty HTML, które z nich zrobisz) i wpis o każdej wykonanej naprawie (`fixes.log`: data, użytkownik, polecenie, wynik) w `%LOCALAPPDATA%\pcdiag`. Gdy obok `pcdiag.exe` leży pusty plik `pcdiag.portable`, dane trafiają do folderu `pcdiag-data` obok programu, na przykład na pendrive. `pcdiag-cli` zapisuje tylko pliki wskazane w `--json` i `--html` oraz, po naprawie, wpis w `fixes.log` konta, na którym działa. Rejestru program nie używa.

Raport zawiera nazwę komputera i konta, adresy i listę programów. Przejrzyj go, zanim wyślesz go komuś spoza firmy.

## Budowanie

Wymagania: Rust 1.95 lub nowszy (stable, toolchain `x86_64-pc-windows-msvc`), Visual Studio Build Tools z komponentem C++ (MSVC) i Windows SDK.

```powershell
cargo build --release
```

Pliki wynikowe: `target\release\pcdiag.exe` i `target\release\pcdiag-cli.exe`.

Pliki do wydania składa jedno polecenie:

```powershell
cargo xtask package
```

W `target\package` powstają oba programy osobno, zip z nimi, instrukcją i licencjami oraz sumy kontrolne `SHA256SUMS.txt`. Polecenie buduje programy od nowa bez ścieżek z komputera, na którym powstają, i przerywa, gdy taka ścieżka albo zależność od `VCRUNTIME140.dll` mimo to się w nich znajdzie.

Przed każdym commitem:

```powershell
cargo fmt --all; cargo clippy --workspace --all-targets --all-features -- -D warnings; cargo test --workspace
```

## Licencje

Kod pcdiag jest dostępny na licencji do wyboru:

- MIT ([LICENSE-MIT](LICENSE-MIT)), albo
- Apache License 2.0 ([LICENSE-APACHE](LICENSE-APACHE)).

Lista bibliotek i teksty ich licencji są na ekranie „O programie”. Po zmianie zależności odśwież je przez `cargo xtask licenses`; pilnuje tego test. Ikonę obu programów rysuje `cargo xtask icon`.

Interfejs graficzny (od M5) korzysta z biblioteki [Slint](https://slint.dev) na licencji **Slint Royalty-free Desktop, Mobile, and Web Applications License 2.0**. Ta licencja wymaga atrybucji; pcdiag spełnia ją widżetem `AboutSlint` na ekranie „O programie”, dostępnym bezpośrednio z bocznego menu. Wybraliśmy ją zamiast GPLv3 Slinta, żeby kod pcdiag mógł zostać na MIT/Apache. Warunki sprawdzone 2026-12-15 i ponownie 2026-12-21 w paczce Slinta 1.19.1 (nadal wersja 2.0 tej licencji).

Ikony interfejsu pochodzą z zestawu [Lucide](https://lucide.dev) (licencja ISC, część ikon z projektu Feather na MIT). Pełny tekst: [`crates/pcdiag-gui/ui/icons/LICENSE`](crates/pcdiag-gui/ui/icons/LICENSE).

Licencje pozostałych zależności będą wypisane na ekranie „O programie” (generowane przy budowie).
