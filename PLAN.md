# pcdiag — narzędzie diagnostyczne dla Windows (Rust)

> Plan projektu dla Claude Code. Realizuj kamieniami milowymi (sekcja 10), po kolei.
> Po każdym kamieniu: `cargo fmt`, `cargo clippy -- -D warnings`, `cargo test`, krótkie podsumowanie zmian.

## 1. Cel

Przenośny program (bez instalacji), który diagnozuje komputer z Windows i mówi po ludzku, co jest nie tak i co z tym zrobić. Dwa samodzielne pliki ze wspólnego kodu, żaden nie potrzebuje drugiego:

- `pcdiag.exe`: GUI (podsystem okienkowy). Użytkownik domowy dostaje tylko ten jeden plik.
- `pcdiag-cli.exe`: CLI (podsystem konsolowy, bez Slinta, dużo mniejszy) do skryptów, Intune, PsExec, RMM.

Jedno exe na oba tryby odrzucone: exe okienkowe z `AttachConsole` psuje kody wyjścia i czekanie w `cmd`/PowerShell, a exe konsolowe miga oknem konsoli przy dwukliku.

Dwa tryby:

- **Dom**: dla zwykłego użytkownika. Duży przycisk „Sprawdź komputer”, wyniki w kolorach (OK / uwaga / problem), proste wyjaśnienia.
- **Service desk**: dla technika i komputerów w domenie AD. Szczegóły techniczne, GPO, Kerberos, DC, kanał zabezpieczeń, eksport raportu do zgłoszenia.

Docelowe systemy: Windows 10 22H2+, Windows 11, Windows Server 2016+ (opcjonalnie).

## 2. Zasady (obowiązkowe)

1. **Domyślnie tylko odczyt.** Żaden check niczego nie zmienia w systemie.
2. **Naprawy** („fix actions”) są osobne, zawsze wymagają kliknięcia lub komendy `pcdiag-cli fix <id>` i potwierdzenia (`--yes` pomija pytanie). Każda naprawa opisuje, co zrobi, zanim to zrobi (sekcja 6).
3. **Zero telemetrii.** Program niczego nie wysyła w sieć poza samymi testami diagnostycznymi (ping, DNS, LDAP do DC itp.). Nie sprawdza aktualizacji i niczego nie pobiera; zmiana tego wymaga nowej decyzji. Pełna lista ruchu sieciowego w README (sekcja „Ruch sieciowy”). Tryb `--offline` / przełącznik w ustawieniach wyłącza wszystko, co wychodzi poza sieć lokalną i domenę.
4. **Działa bez admina.** Checki, które wymagają uprawnień administratora, zwracają `Skipped (wymaga uprawnień administratora)`, a UI oferuje „Uruchom ponownie jako administrator”. Manifest: `asInvoker`. Naprawy wymagające admina podnoszą uprawnienia tylko dla siebie (sekcja 6), nie dla całego programu.
5. **Każdy check ma timeout** (domyślnie 10 s, konfigurowalny). Zawieszony check nie może zablokować całego programu (trzy warstwy, sekcja 3.2), a awaria jednego checku nie zabiera wyników pozostałych (czwarta warstwa).
6. **Każdy check w osobnym pliku**, implementuje wspólny trait, ma testy jednostkowe na danych z fixture'ów.
7. Preferuj natywne API (crate `windows`, WMI, rejestr, Event Log API). Narzędzia systemowe (`nltest`, `gpresult`, `klist`, `w32tm`) wywołuj i parsuj tylko jako fallback, gdy API jest niepraktyczne. Zawsze z timeoutem i bez powłoki pośredniej.
8. Teksty dla użytkownika po polsku, z architekturą gotową na tłumaczenia (np. `fluent` albo prosty plik z kluczami). Wyniki checków niosą klucze tłumaczeń z parametrami (`Text`), a tłumaczy dopiero UI/raport. Identyfikatory i kod po angielsku.
9. **Licencja:** nasz kod `MIT OR Apache-2.0`. Slint na licencji Royalty-free 2.0 (sekcja 3.4).

## 3. Architektura

Workspace Cargo, korzeń repozytorium = `E:\PCDiagAPP` (ten folder, razem z `PLAN.md` i `docs/design/`). Crate'y mają prefiks `pcdiag-`: nazwa `core` koliduje z wbudowanym crate'em Rusta.

```
E:\PCDiagAPP\
├── Cargo.toml              # workspace
├── PLAN.md
├── crates/
│   ├── pcdiag-core/        # silnik: trait Check, runner, modele wyników, rejestr napraw, raporty, anonimizacja
│   ├── pcdiag-probes/      # warstwa dostępu do systemu: WMI, rejestr, eventlog, sieć, procesy
│   ├── pcdiag-checks/      # implementacje checków (home/, domain/)
│   ├── pcdiag-cli/         # binarka pcdiag-cli.exe (clap), bez Slinta
│   ├── pcdiag-gui/         # binarka pcdiag.exe (Slint)
│   │   ├── ui/             # pliki .slint: theme.slint (tokeny), components/, screens/
│   │   └── src/            # spięcie UI z silnikiem (runner → modele Slint)
│   └── pcdiag-resources/   # przy budowaniu: ikona, wersja i manifest obu exe
├── xtask/                  # narzędzia deweloperskie (redact-fixture, licenses, icon, package)
├── fixtures/               # zanonimizowane dane (JSON/XML) do testów + README ze źródłami
└── docs/
```

### 3.1 Model

```rust
pub enum Status { Ok, Warning, Fail, Skipped, Error }
pub enum Severity { Warning, Fail }   // ważność pojedynczego problemu: „OK-owych” findingów nie ma

/// Tekst dla człowieka: klucz tłumaczenia + parametry. Tłumaczy UI/raport.
/// W JSON: {"key": "...", "args": {"drive": "H:"}} (argumenty posortowane po nazwie).
pub struct Text { pub key: String, pub args: BTreeMap<String, String> }

pub struct CheckId(String);        // np. "domain.secure_channel": segmenty [a-z][a-z0-9_]* rozdzielone kropką, min. 2;
pub struct FixId(String);          // np. "gpo.gpupdate_force"; walidowane też przy odczycie z JSON

pub struct Detail { pub label: Text, pub value: String }   // np. "Kod" → "0x80070035"

/// Pola prywatne + konstruktory, żeby status zawsze zgadzał się z findings.
/// Te same niezmienniki są sprawdzane przy odczycie z JSON.
pub struct CheckResult {
    id: CheckId,
    category: Category,            // System, Storage, Performance, Security, Updates, Stability,
                                   // Network, Power, Time, Domain, Gpo, Profile, Certificates, Printing
    status: Status,                // Ok/Warning/Fail = najgorsza Severity z findings (brak = Ok);
                                   // Skipped/Error = bez findings, powód w summary
    summary: Text,                 // jedno zdanie o całym checku
    findings: Vec<Finding>,        // pusty = bez problemów
    details: Vec<Detail>,          // fakty dla technika (wersje, nazwa DC...)
    duration_ms: u64,              // ustawia runner, nie check
}
// konstruktory: CheckResult::evaluated(id, category, summary, findings), ::skipped(.., reason), ::error(.., reason)

/// Jeden konkretny problem; jeden check może zwrócić wiele (np. kilka błędów GPO).
pub struct Finding {
    pub severity: Severity,
    pub title: Text,               // "Dysk H: nie podłącza się"
    pub meta: Option<Text>,        // "Mapowanie dysków · 3× dziś, ostatnio 20:59"
    pub what: Text,                // Co się stało
    pub cause: Option<Text>,       // Prawdopodobna przyczyna
    pub steps: Vec<Text>,          // Co sprawdzić (ponumerowane)
    pub tech: Vec<Detail>,         // blok techniczny: Zdarzenie, Kod, GPO, Element
    pub fixes: Vec<FixId>,
    pub fix_note: Option<Text>,    // gdy naprawy lokalnie nie ma, np. "Wymaga zmiany w AD"
}

#[async_trait]
pub trait Check: Send + Sync {
    fn id(&self) -> CheckId;
    fn title(&self) -> Text;               // "Kanał zabezpieczeń z domeną"
    fn category(&self) -> Category;        // potrzebne też dla wyników Skipped/Error, których check sam nie tworzy
    fn modes(&self) -> &'static [Mode];    // HOME_AND_DESK (sekcja 4) albo DESK_ONLY (sekcja 5)
    fn requires_admin(&self) -> bool { false }
    fn requires_domain(&self) -> bool { false }
    async fn run(&self, ctx: &Ctx) -> CheckResult;
}
// Ctx { env: Environment { is_admin, domain: Option<String>, offline }, ...probe'y }
// Registry: unikalne ID, for_mode(), select(mode, --only): pełne ID albo pierwszy segment ("gpo"),
//           nieznany selektor = błąd (literówki nie znikają po cichu).
// gate(check, env): Skipped przed startem; brak domeny ma pierwszeństwo przed brakiem admina.
```

`#[async_trait]` zostaje, bo runner trzyma checki jako `Box<dyn Check>`, a natywne `async fn` w traitach nie są dyn-kompatybilne.

`Ctx` daje dostęp do probe'ów przez **traity** (`WmiProbe`, `RegistryProbe`, `SystemProbe`, `NetProbe`, a od M2 `EventLogProbe` i `ProcessProbe`), żeby w testach podmienić je na mocki zasilane fixture'ami. To kluczowe: logika checków musi dać się testować bez Windowsa.

Położenie: **traity w `pcdiag-core`** (bo `Ctx` je przechowuje; w `pcdiag-probes` dałyby zależność cykliczną), **implementacje Windows w `pcdiag-probes`**, **mock `MockMachine`** w `pcdiag-core` za cechą `test-support`. Mock odpowiada na wszystkie probe'y z jednego fixture'a JSON, zapisuje każde wywołanie (do testu trybu offline) i głośno zawodzi, gdy wywołanie nie ma wpisu w fixturze. Każdy pakiet wysyłany przez program idzie przez `NetProbe`.

### 3.2 Runner

- `tokio`, checki równolegle (limit współbieżności ~8).
- Postęp przez kanał (`mpsc`), żeby GUI i CLI mogły pokazywać wyniki na bieżąco.

**Timeouty: trzy warstwy.** Sam `tokio::time::timeout` tylko przestaje czekać, a zawieszone wywołanie dalej zajmuje wątek lub proces.

1. **Timeout w samym API, gdzie się da** (jedyny, który naprawdę przerywa pracę): WMI półsynchronicznie (`IEnumWbemClassObject::Next` z limitem), własne timeouty TCP/DNS/LDAP/HTTP. Procesy zewnętrzne: `CREATE_NO_WINDOW`, bez powłoki, w Job Object z `KILL_ON_JOB_CLOSE`, więc po timeoucie ginie cały proces z dziećmi.
2. **Dedykowana pula wątków COM** zamiast `spawn_blocking`: 4 wątki z `CoInitializeEx` (MTA). Wątek, który przekroczył timeout, jest „zatruty” i zastępowany nowym (maks. 4 zapasowe). Po wyczerpaniu limitu kolejne checki WMI od razu dostają `Error` („Usługa WMI nie odpowiada”).
3. **Zewnętrzny bezpiecznik:** `tokio::time::timeout` na każdym checku (timeout = `Error` z czasem trwania), token anulowania („Przerwij skan” w GUI, Ctrl+C w CLI), przy zamknięciu `shutdown_timeout(1 s)` bez dołączania zawieszonych wątków.
4. **Proces roboczy** (dodane 2026-12-21, po awarii `TC_QUERY` w labie): panikę Rusta runner zamienia w `Error`, ale awaria natywna (naruszenie dostępu, przepełnienie stosu, fail fast w bibliotece Windows) kończy cały proces. Dlatego `run` uruchamia checki w ukrytym procesie `pcdiag-cli worker`, który wysyła po jednym wierszu JSON na zdarzenie („start”, „wynik”), i go pilnuje:
   - gdy proces roboczy zginie, jedyny trwający check dostaje `Error` „przerwał działanie procesu testów (kod 0xC0000005)”; gdy trwało kilka, każdy idzie jeszcze raz osobno, a winny to ten, który wywraca proces znowu; nierozpoczęte idą do nowego procesu;
   - proces roboczy milczący dłużej niż timeout + 10 s zostaje zabity, a jego trwające checki dostają timeout;
   - proces roboczy jest w Job Object z `KILL_ON_JOB_CLOSE`, więc ginie razem z `run`.
   Normalnie działa jeden dodatkowy proces. Nadzorca i strona procesu roboczego są we wspólnym crate'cie `pcdiag-scan`; każde exe jest procesem roboczym samo dla siebie (`pcdiag-cli.exe worker`, `pcdiag.exe worker`), więc GUI działa bez `pcdiag-cli.exe` obok.

Naprawy (sekcja 6) mają osobne limity.

### 3.3 Crate'y (propozycja, zweryfikuj aktualne wersje)

`windows` (windows-rs), `wmi`, `winreg`, `tokio`, `clap`, `serde`/`serde_json`, `slint` + `slint-build`, `quick-xml` (parsowanie gpresult /x, eventów), `tracing`, `anyhow`/`thiserror`. Raport HTML nie ma biblioteki szablonów: to jedna strona, a każdy tekst przechodzi przez `escape` w `html.rs`.

DNS bez osobnego resolvera (`hickory-resolver` odrzucony): `DnsQuery_W` daje ścieżkę systemową (NRPT, sufiksy, cache, czyli to, co widzi logowanie do domeny), a `DnsQueryEx` z jawną listą serwerów odpytuje osobno każdy DNS z kart (`GetAdaptersAddresses`).

### 3.4 Decyzja: GUI w Slint

Design (sekcja 8) opiera się na płynnych animacjach: wjazd elementów, przesuwany przełącznik, pierścień postępu, przejścia stanów. Dlatego Slint, nie egui:

- Animacje i stany są deklaratywne w języku `.slint` (`animate`, `states`, `transitions`), więc nie trzeba ich pisać ręcznie klatka po klatce jak w egui.
- Dalej jest to jedno natywne exe bez WebView2. Diagnozowany komputer często jest „chory”, więc to ważne. Dlatego nie Tauri.
- Wątki: pętla zdarzeń Slint na wątku głównym, runner (tokio) na osobnym. Wyniki trafiają do UI przez `Weak::upgrade_in_event_loop` / `slint::invoke_from_event_loop`. UI nigdy nie czeka na check.
- **Licencja (sprawdzona 2026-12-15 na slint.dev i w `LICENSE.md` Slinta):** Slint jest dostępny na Royalty-free 2.0, GPLv3 albo komercyjnej. Wybór: **Royalty-free 2.0**, nasz kod `MIT OR Apache-2.0`. Atrybucja: widżet `AboutSlint` na ekranie „O programie”, dostępnym jako stała pozycja bocznego menu (licencja wymaga dostępu z głównego menu). GPLv3 odrzucone: wymusza GPL na całości i forkach, bez zysku. Opisz wybór w README (sekcja „Licencje”).
- **Renderer (M5, krok f; decyzja właściciela 2026-12-22):** domyślnie programowy (`software`), bo pcdiag działa na komputerach, z którymi coś jest nie tak. `--gpu` włącza FemtoVG (OpenGL); gdy okna nie da się tak otworzyć, program uruchamia się ponownie bez tej opcji. Skia odpada, bo pobiera przy budowie gotowe biblioteki z sieci. Pomiary z 2026-12-22 na i7-13700K, program przypięty do jednego rdzenia E, okno 5120×1440 przy skali 100%: programowy 61 klatek/s i 12% rdzenia w animacjach skanu, 155–187 klatek/s przy zmianie ekranów, 36 MB pamięci; FemtoVG 61 klatek/s i 19%, 322–328 klatek/s, 292 MB.

### 3.5 Dane programu

- Domyślnie `%LOCALAPPDATA%\pcdiag\`: `settings.toml`, `reports\`, `fixes.log`. Działa także, gdy exe leży na udziale tylko do odczytu.
- **Tryb przenośny:** jeśli obok exe leży plik `pcdiag.portable`, dane trafiają do `pcdiag-data\` obok exe (technik nosi historię na pendrivie).
- GUI zapisuje każdy skan jako JSON i trzyma ostatnie 20. CLI zapisuje tylko to, co wskaże `--json` / `--html`.
- Nic w rejestrze. Dane zostają lokalnie.

## 4. Checki: tryb Dom

| ID | Co sprawdza | Źródło |
|---|---|---|
| `sys.info` | Wersja/build Windows, model, CPU, RAM, uptime | WMI `Win32_OperatingSystem`, `Win32_ComputerSystem` |
| `sys.uptime` | Uptime > 14 dni → sugestia restartu | jw. |
| `sys.pending_reboot` | Oczekujący restart (WU, CBS, PendingFileRenameOperations) | rejestr |
| `storage.free_space` | Wolne miejsce na dyskach lokalnych. Próg = procent rozmiaru z podłogą i sufitem (GB = 1024³ B). Dysk systemowy: warn < 10% (min. 15 GB, maks. 50 GB), fail < 5% (min. 5 GB, maks. 20 GB). Pozostałe: warn < 10% (maks. 50 GB), fail < 5% (maks. 10 GB) | WMI `Win32_LogicalDisk` (`DriveType = 3`), `Win32_OperatingSystem.SystemDrive` |
| `storage.health` | Stan dysków fizycznych (HealthStatus, OperationalStatus), SMART predict failure | WMI `root\Microsoft\Windows\Storage` `MSFT_PhysicalDisk`, `MSStorageDriver_FailurePredictStatus` |
| `mem.pressure` | Zużycie RAM, plik stronicowania | WMI / `GlobalMemoryStatusEx` |
| `startup.programs` | Lista programów autostartu (Run keys, Startup folder, zadania logon) | rejestr, system plików, Task Scheduler |
| `security.defender` | Defender włączony, definicje aktualne, ochrona w czasie rzeczywistym | WMI `root\Microsoft\Windows\Defender` `MSFT_MpComputerStatus`; inny AV przez `root\SecurityCenter2` |
| `security.firewall` | Zapora włączona dla profili | API `INetFwPolicy2` lub rejestr |
| `updates.status` | Ostatnia instalacja aktualizacji zbiorczej systemu, czy usługa wuauserv działa | rejestr CBS (`Component Based Servicing\Packages`, zainstalowany `Package_for_RollupFix`), zapasowo WMI `Win32_QuickFixEngineering` (na komputerze domenowym bez DC trwa ponad 20 s) |
| `stability.crashes` | BSOD i nieoczekiwane wyłączenia z 30 dni | Event Log System: 41 (Kernel-Power), 1001 (BugCheck), 6008; folder `Minidump` |
| `stability.app_crashes` | Najczęściej crashujące aplikacje | Application: 1000, 1002 |
| `drivers.problems` | Urządzenia z błędem (żółty wykrzyknik) | WMI `Win32_PnPEntity` gdzie `ConfigManagerErrorCode != 0` |
| `net.basics` | Karta aktywna, IP, brama, ping bramy, DNS działa, internet, portal logowania (hotel, lotnisko) | API IP Helper, `DnsQuery_W`; internet przez te same adresy co NCSI Windows: HTTP `http://www.msftconnecttest.com/connecttest.txt` (oczekiwane „Microsoft Connect Test”; inna treść lub przekierowanie = portal), DNS `dns.msftncsi.com` → `131.107.255.255`. `User-Agent: pcdiag/<wersja>`. HTTP zawsze bezpośrednio, z pominięciem proxy; check czyta ustawienia proxy (WinHTTP oraz użytkownika: `ProxyEnable`, `ProxyServer`, `AutoConfigURL`) i gdy bezpośrednie połączenie nie działa, a proxy jest ustawione, daje Warning „Internet tylko przez proxy” zamiast Fail. W trybie `--offline`: `Skipped` |
| `net.wifi` | Siła sygnału, pasmo (jeśli Wi-Fi) | `WlanQueryInterface` |
| `power.battery` | Stan baterii (pojemność obecna vs projektowa) | WMI `BatteryFullChargedCapacity`/`BatteryStaticData` (`root\wmi`) |
| `time.sync` | Synchronizacja czasu, offset | konfiguracja W32Time z rejestru i jedno zapytanie SNTP do ustawionego serwera (`w32tm /query /status` odpowiada tylko przy uruchomionej usłudze, a ta zwykle stoi) |
| `integrity.hint` | Ślady uszkodzeń plików systemowych w CBS.log | odczyt logu; sama naprawa SFC/DISM to fix action |

## 5. Checki: tryb Service desk (domena / GPO)

Tryb Service desk uruchamia checki z sekcji 4 **i** 5. Wiele ticketów „domenowych” ma przyczynę lokalną (pełny dysk, zły DNS na karcie, zegar). Na Starcie kafelki pokazują 6 obszarów domenowych, a checki domowe trafiają tylko do Wyników, do swoich kategorii. Liczba testów na pierścieniu pochodzi z rejestru checków dla trybu.

`requires_domain` ustawia się per check, a nie dla całej sekcji: np. `net.proxy`, maszynowa część `certs.autoenroll` i `profile.size` mają sens także poza domeną. Na komputerze spoza domeny checki z `requires_domain` dostają `Skipped` („Komputer nie jest w domenie”), reszta działa. Tryb domyślny: Service desk w domenie, Dom poza nią.

### 5.1 Domena i uwierzytelnianie

| ID | Co sprawdza | Źródło |
|---|---|---|
| `domain.membership` | Nazwa domeny, OU komputera, nazwa NetBIOS | `NetGetJoinInformation`, `GetComputerObjectName` |
| `domain.dc_discovery` | Znaleziony DC, site, czas odpowiedzi | `DsGetDcNameW` |
| `domain.dns_srv` | Rekordy `_ldap._tcp.dc._msdcs.<domena>` ścieżką systemową; potem osobno każdy serwer DNS z każdej karty: serwer, który nie zna strefy domeny (np. 8.8.8.8, DNS routera), to problem. Rozpoznawane po zachowaniu, nie po liście „publicznych DNS-ów”. Windows stosuje NRPT także do `DnsQueryEx` z listą serwerów: przy regule NRPT obejmującej zapytanie (dla całej przestrzeni nazw `.`, typowe dla klientów VPN, albo dla domeny, np. `.firma.local` z DirectAccess) zapytania per serwer są pomijane z wyjaśnieniem, że zapytania DNS idą przez regułę NRPT, bo ich wynik byłby fałszywy. Reguły z rejestru (lokalne i z GPO, jak `Get-DnsClientNrptPolicy`), z nazwą programu z `DisplayName` | `DnsQuery_W`, `DnsQueryEx` z listą serwerów, `GetAdaptersAddresses` |
| `domain.secure_channel` | Stan kanału zabezpieczeń (jak `Test-ComputerSecureChannel`) | `I_NetLogonControl2` (NETLOGON_CONTROL_TC_QUERY), fallback `nltest /sc_query:` |
| `domain.time_skew` | Różnica czasu do DC (>5 min psuje Kerberosa: fail; >2 min: warn) | zapytanie NTP do DC lub `w32tm /stripchart /computer:<dc> /samples:1` |
| `domain.kerberos` | Bilety TGT/TGS użytkownika, ich ważność | `LsaCallAuthenticationPackage` (KerbQueryTicketCacheMessage), fallback `klist` |
| `domain.ldap_bind` | Czy da się połączyć z LDAP na DC (389, opcjonalnie 636) | `ldap_*` z `wldap32` lub test TCP + bind |
| `domain.ports` | Osiągalność portów DC: 53, 88, 135, 389, 445, 464, 3268 | TCP connect z timeoutem |
| `domain.network_profile` | Profil sieci = DomainAuthenticated (jeśli nie, zapora i GPO działają inaczej) | WMI `MSFT_NetConnectionProfile` (te same dane co `INetworkListManager` i `Get-NetConnectionProfile`) |
| `domain.sysvol` | Dostęp do `\\<domena>\SYSVOL` i `\\<domena>\NETLOGON` | odczyt katalogów |

### 5.2 GPO (najważniejsza część)

| ID | Co sprawdza | Źródło |
|---|---|---|
| `gpo.last_apply` | Kiedy ostatnio przetworzono GPO komputera i użytkownika, czy się udało | rejestr `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\State\...`, eventy |
| `gpo.errors` | Błędy przetwarzania GPO z ostatnich 7 dni, zgrupowane i przetłumaczone na ludzki język | Event Log `System` (źródło GroupPolicy) i `Microsoft-Windows-GroupPolicy/Operational` |
| `gpo.applied` | Lista zastosowanych i odfiltrowanych GPO (z powodem: filtr WMI, security filtering, wyłączony link) | RSoP przez WMI `root\rsop\computer` (wymaga admina) lub `gpresult /x` + parsowanie XML |
| `gpo.cse_failures` | Które rozszerzenia (CSE) się wywalają: Drive Maps, Printers, Scripts, Software Installation, Security... | eventy Operational **i Application** (źródła Group Policy Preferences „Group Policy …”, np. 4098 „Group Policy Drive Maps”), rejestr `Extension-List` |
| `gpo.slow_link` | Czy wykryto wolne łącze (wtedy część CSE się nie stosuje) | eventy Operational |
| `gpo.duration` | Czas przetwarzania (długi logon = częsty ticket) | eventy start/koniec przetwarzania |
| `gpo.gpt_access` | Czy da się odczytać `gpt.ini` z każdego zastosowanego GPO w SYSVOL | system plików |

Przykładowe ID zdarzeń do mapowania (**zweryfikuj z dokumentacją Microsoft**, nie zakładaj):
1006 (LDAP bind), 1030 (nie można pobrać listy GPO), 1053/1055 (nie można rozwiązać nazwy), 1054 (nie znaleziono DC), 1058 (brak dostępu do gpt.ini), 1085 (błąd CSE), 1096 (błąd registry.pol), 1129 (brak łączności z DC), 7016/5016 (zakończenie CSE z wynikiem), 8004/8001 (czas przetwarzania). Do tego zdarzenia GPP z dziennika Application (np. 4098). ID dopisuj do TOML dopiero po sprawdzeniu w dokumentacji i na prawdziwych zdarzeniach z labu.

Każde zdarzenie mapuj na: **co się stało / prawdopodobna przyczyna / co sprawdzić**. To jest główna wartość dla service desku. Mapowanie trzymaj w pliku danych (`checks/domain/gpo_events.toml`), nie w kodzie.

### 5.3 Inne częste tickety domenowe

| ID | Co sprawdza |
|---|---|
| `profile.temp` | Użytkownik zalogowany na profilu tymczasowym (eventy User Profile Service 1511, 1515; ścieżka profilu) |
| `profile.size` | Rozmiar profilu (problemy z roaming/FSLogix, jeśli wykryte) |
| `certs.autoenroll` | Certyfikaty maszyny/użytkownika: wygasające <30 dni, błędy autoenrollmentu |
| `updates.wsus` | Skonfigurowany WSUS/WUfB z polityki, czy serwer odpowiada |
| `net.proxy` | Proxy z GPO/WPAD/WinHTTP vs ustawienia użytkownika |
| `drives.mapped` | Bieżący stan zmapowanych dysków, także ręcznych (`WNetEnumResource`/`WNetGetConnection`, `HKCU\Network`). Nie duplikuje problemu zgłoszonego przez `gpo.cse_failures` dla tej samej litery: dopisuje tylko odnośnik „zobacz: Zasady grupy” |
| `printers.gpo` | Drukarki z GPO, błędy Print Spoolera |

## 6. Naprawy (fix actions)

Zawsze osobno, z potwierdzeniem, z logiem tego, co zrobiono.

**Rejestr napraw** (w `pcdiag-core`, wspólny dla GUI i CLI). Każdy wpis ma: `id`, dokładną komendę (exe + argumenty, bez powłoki), `requires_admin`, opis skutków (np. „wydruki w kolejce zostaną usunięte”), czy jest odwracalna, przewidywany czas, automatyczne odpowiedzi na pytania. Karta potwierdzenia pokazuje to wszystko.

- **Admin tylko dla pojedynczej naprawy:** gdy program działa bez admina, przycisk nie jest wyszarzony. Naprawa uruchamia się w osobnym procesie przez UAC „runas” (`pcdiag.exe --elevated-fix <id> --result <plik>`, bez konsoli; przyjmuje tylko gotowe naprawy z rejestru i tylko nowy plik `fix-*.json`). Wynik wraca przez plik tymczasowy w folderze danych. GUI zostaje `asInvoker`.
- **Log:** każda naprawa trafia do `fixes.log` (data, użytkownik, komenda, kod wyjścia, skrót wyjścia). Ten sam log pokazuje ekran Naprawy.
- **Limity:** timeout 10 s checków nie dotyczy napraw. Długie naprawy (`sfc`, `DISM`) mają własny limit (ok. 2 h), postęp i „Anuluj” (ubija Job Object).
- **Testowanie:** na komputerze dewelopera tylko bezpieczne naprawy (`ipconfig /flushdns`, `klist purge`, `w32tm /resync`, otwieranie okien). `sfc`, `DISM` i restart usług w VM w labie.

Pierwsza wersja:

- `gpupdate /force /wait:120` (z wyświetleniem wyniku): bez `/logoff` i `/boot`, na wejście „N”. Program nigdy sam nie wyloguje ani nie zrestartuje komputera. Jeśli wynik mówi, że trzeba, karta wyniku mówi to wprost.
- `ipconfig /flushdns`, `/registerdns`
- `klist purge` (bieżący użytkownik)
- Restart usług: Windows Update, Print Spooler, Netlogon, W32Time
- `w32tm /resync`
- Uruchomienie `sfc /scannow` i `DISM /Online /Cleanup-Image /RestoreHealth` (długie, z postępem)
- Otwarcie odpowiedniego okna systemowego (Menedżer urządzeń, Oczyszczanie dysku itp.)

**Bez** automatycznej naprawy kanału zabezpieczeń (`Reset-ComputerMachinePassword`, `nltest /sc_reset`). Ta wymaga poświadczeń domenowych i wiedzy technika, więc program tylko podaje instrukcję.

## 7. Interfejs

### GUI (Slint)
Wygląd i zachowanie: **sekcja 8 (Design)** oraz makiety na płótnie „pcdiag — makiety UI”. Obowiązują ekrany v2 (ciemne). Jasny ekran v1 jest odrzucony.

- **Okno:** własny pasek tytułu (logo, wyszukiwarka testów, przyciski okna), boczne menu (Start, Wyniki, Raporty, Naprawy, Ustawienia, O programie) o stałej szerokości **232 px** na wszystkich ekranach.
- **Lewy panel:** na Starcie pełna karta „Ten komputer” (nazwa, system, użytkownik, sieć/domena, uprawnienia, przycisk „Uruchom jako administrator”) i stopka „Tylko odczyt · dane zostają lokalnie”. Na pozostałych ekranach zwarta stopka (nazwa komputera, użytkownik · domena) z ikoną tarczy „Uruchom jako administrator”, gdy program nie ma uprawnień.
- **Wyszukiwarka** (po głównych ekranach M5; do tego czasu pole może być nieaktywne): filtruje nazwy checków, tytuły problemów i ID, lista podpowiedzi, strzałki + Enter, skrót Ctrl+K. Po skanie przenosi do Wyników i zaznacza problem, przed skanem pokazuje opis checku („jeszcze nie sprawdzono”). Bez pełnotekstowego szukania w szczegółach i bez uruchamiania pojedynczego checku.
- **Start:** duża karta główna z przełącznikiem Dom / Service desk (tryb domenowy domyślny, gdy komputer jest w domenie), nagłówek zależny od stanu (przed skanem / skan / po skanie), przycisk skanu i pierścień postępu. Pod nią kafelki obszarów (6 na tryb), które w trakcie skanu zmieniają stan po kolei, i rząd szybkich akcji zależny od trybu.
- **Wyniki (np. GPO):** nagłówek z licznikami (problem / ostrzeżenie / OK), lista problemów (`Finding`) po lewej, panel szczegółów po prawej: „Co się stało”, „Prawdopodobna przyczyna”, „Co sprawdzić” (kroki), blok techniczny (monospace: zdarzenie, kod, GPO, element), akcje. Checki bez problemów zwinięte w „Bez problemów (N)”. Jeśli checki zostały pominięte z braku admina, nad listą jest pasek: „N testów pominiętych, bo wymagają uprawnień administratora [Uruchom ponownie jako administrator]”.
- **Naprawa w panelu:** przycisk → karta potwierdzenia z dokładną komendą i skutkami → wykonywanie (spinner) → wynik z dalszą instrukcją. Gdy naprawy nie da się zrobić lokalnie (np. zmiana w AD), brak przycisku i jedno zdanie wyjaśnienia.
- Zawsze dostępne: „Kopiuj do zgłoszenia”, eksport raportu.
- Okno ma działać od ~960×640 wzwyż. Przy wąskim oknie panel szczegółów przechodzi pod listę.
- **Przerwij skan:** przycisk w trakcie skanu (token anulowania z sekcji 3.2).

**Ekrany bez makiet** (z tych samych komponentów; robione w M5 po Starcie i Wynikach, każdy zrzut do akceptacji):

| Ekran | Zawartość |
|---|---|
| Raporty | zapisane skany (data, tryb, liczniki); otwórz w Wynikach, eksport HTML/JSON, kopiuj podsumowanie, usuń |
| Naprawy | dostępne naprawy (opis, „wymaga admina”), przycisk otwiera tę samą kartę potwierdzenia; niżej log wykonanych napraw |
| Ustawienia | kolor akcentu (4 z sekcji 8.1), ograniczenie ruchu (systemowe / wł. / wył.), timeout checku, domyślny tryb (automatycznie / Dom / Service desk), tryb offline, „Otwórz folder danych” |
| O programie | wersja, licencja MIT/Apache, widżet `AboutSlint`, licencje zależności (generowane przy budowie, np. `cargo-about`) |

Wyboru języka nie ma, dopóki jest tylko polski.

Stan M6: z programu działają wszystkie naprawy; wymagające administratora przez UAC tylko dla jednej naprawy. `time.resync` najpierw uruchamia usługę czasu, bo poza domeną zwykle jest zatrzymana. Wszystkie te naprawy przeszły test na komputerze dewelopera albo w labie (`docs/testing-domain.md`, punkt 6). Po rejestracji w DNS, restarcie usługi i synchronizacji zegara program sprawdza w tle, czy naprawa zadziałała (DNS najdłużej 15 minut), i pokazuje wynik na pasku na dole okna oraz w `fixes.log`. Każda naprawa przechodzi przez kartę potwierdzenia i trafia do `fixes.log`. `sfc` i `DISM` mają postęp, limit 2 h i „Anuluj” (sprawdzone w labie); zamknięcie programu też je przerywa. Wynik `sfc` pochodzi z `CBS.log`, nie z kodu wyjścia. Tryb offline wyłącza naprawy, które wychodzą do internetu. Raport HTML, podsumowanie do zgłoszenia i ukrywanie nazw działają w oknie, a HTML i `--redact` także w CLI. M6 jest skończone. Licencje zależności generuje `cargo xtask licenses` (bez `cargo-about`), a wynik jest w repozytorium.

### CLI
```
pcdiag-cli run [--mode home|desk] [--only gpo,domain] [--json] [--html raport.html] [--redact] [--timeout 10] [--offline]
pcdiag-cli list                 # lista checków i napraw
pcdiag-cli fix <fix-id> [--yes] [--offline]
```
`--mode desk` uruchamia checki z sekcji 4 i 5, a `--only` zawęża wybór.

Kody wyjścia `run` (wygrywa pierwszy pasujący warunek). Przydatne w skryptach i przy zdalnym uruchamianiu (Intune, PsExec, RMM):

| Kod | Znaczenie |
|---|---|
| 2 | co najmniej jeden `Fail` |
| 3 | brak `Fail`, ale co najmniej jeden `Error` (diagnoza niepełna; timeout też jest `Error`) |
| 1 | tylko `Warning` (plus OK/Skipped) |
| 0 | wszystko `Ok` lub `Skipped` |
| 64 | złe argumenty (przechwycony błąd clapa, który domyślnie zwraca 2) |
| 70 | błąd wewnętrzny programu (np. nie da się zapisać raportu) |

Kody `fix`: 0 = wykonana, 1 = nie udała się albo nie zadziałała, 4 = nic nie uruchomiono albo przerwana, 64 = złe argumenty. CLI nie wywołuje UAC i bez `--yes` nie wykonuje niczego, gdy nie ma konsoli do odpowiedzi. Tabele mają być też w README i w `--help`.

## 8. Design

Źródło prawdy: płótno „pcdiag — makiety UI” (ekrany `Start-v2` i `Wyniki-GPO`), zrzuty w `docs/design/start.png` i `docs/design/wyniki-gpo.png`. Jeśli coś w makiecie i tutaj się różni, wygrywa ta sekcja. Wszystkie tokeny trzymaj w jednym `ui/theme.slint` (`global Theme`), żadnych kolorów „z ręki” w komponentach.

### 8.1 Kolory (motyw ciemny)

| Token | Wartość | Użycie |
|---|---|---|
| `bg` | `#0B0D10` | tło okna |
| `surface` | `#13161B` | boczne menu, kafelki, panele |
| `surface-2` | `#161A20` | karta główna, pole wyszukiwania |
| `raised` | `#1F242C` | aktywny element menu, zaznaczony wiersz, tło ikon |
| `inset` | `#0F1216` | blok techniczny, tło przełącznika |
| `border` | biały 6% | obramowania kart |
| `border-strong` | biały 10–16% | przyciski drugorzędne, hover |
| `text` | `#F2F4F7` | tekst główny |
| `text-2` | `#DDE3EA` | treść w panelach |
| `muted` | `#AEB6C1` | opisy |
| `subtle` | `#9AA3AE` | etykiety, metadane |
| `accent` | `#5B8CFF` | przycisk główny, pierścień, ikony akcji; do wyboru w ustawieniach: `#3DD9B0`, `#B18CFF`, `#FF9A62` |
| `on-accent` | `#0B0D10` | tekst na akcencie |
| `ok` / `ok-bg` / `ok-text` | `#4ADE80` / `#17321F` / `#86EFAC` | status OK |
| `warn` / `warn-bg` / `warn-text` | `#FBBF24` / `#3A3016` / `#FCD34D` | ostrzeżenie |
| `fail` / `fail-bg` / `fail-text` | `#F87171` / `#3A1D1F` / `#FCA5A5` | problem |
| `idle` | `#4B5563` | jeszcze nie sprawdzono |

Kontrast tekstu min. 4.5:1 (sprawdź przy zmianie koloru). Statusu nigdy nie przekazuj samym kolorem: zawsze kropka + słowo (np. „Problem”, „Ostrzeżenie”).

### 8.2 Typografia, odstępy, kształty

- Font: `Segoe UI Variable` (systemowy), fallback `Segoe UI`. Monospace: `Cascadia Mono`, fallback `Consolas`.
- Skala: nagłówek ekranu startowego 34/42 bold, nagłówek wyników 28/36 bold, tytuł panelu 20/28 semibold, sekcja 18 semibold, treść 14/20, opisy 13, metadane 12. Etykiety sekcji: 12, wersaliki, odstęp liter 0.05em.
- Odstępy: siatka co 2 px, typowe wartości 8 / 12 / 14 / 18 / 24 / 32.
- Zaokrąglenia: karta główna 20, panele i kafelki 14, wiersze listy i przyciski 12, małe elementy 8–10, pigułki statusu pełne.
- Bez gradientów poza jedną miękką poświatą akcentu w rogu karty głównej. Bez cieni poza poświatą pod przyciskiem głównym.
- Ikony: liniowe, 1.8–2 px, 16–20 px (jeden zestaw, np. Lucide jako SVG w `ui/icons/`, sprawdź licencję).
- Cele kliknięcia min. 44 px wysokości dla głównych przycisków i pozycji menu.

### 8.3 Animacje

Krzywa domyślna: `cubic-bezier(0.2, 0.8, 0.2, 1)` (szybki start, miękkie hamowanie). Animuj tylko przezroczystość, przesunięcie, skalę i kolory, nigdy rozmiar układu.

| Gdzie | Co | Czas |
|---|---|---|
| Wejście ekranu | opacity 0→1 + przesunięcie 12–14 px w górę, elementy po kolei co 60 ms | 600–700 ms |
| Kafelek / wiersz — hover | uniesienie o 3 px (wiersz: przesunięcie 2 px w prawo), jaśniejsze obramowanie | 250–300 ms |
| Przycisk — hover / wciśnięcie | uniesienie 1 px i rozjaśnienie / skala 0.97 | 180 ms |
| Przełącznik Dom / Service desk | przesuwające się podświetlenie, zmiana koloru tekstu | 350 ms |
| Pierścień postępu | płynne domykanie łuku przy każdej zmianie postępu, wolno obracający się łuk w tle | 350 ms / 7 s pętla |
| Kafelek w trakcie skanu | przesuwający się połysk + pulsująca kropka; po zakończeniu kropka płynnie zmienia kolor na status | 1.1 s / 1.2 s pętla, 400 ms |
| Panel szczegółów — zmiana elementu | opacity + przesunięcie 10 px z prawej | 400 ms |
| Karta potwierdzenia / wynik naprawy | jak wejście ekranu | 600 ms |
| Spinner | obrót | 0.9 s pętla |

**Ograniczenie ruchu:** odczytaj ustawienie Windows (Ustawienia › Ułatwienia dostępu › Efekty animacji, przez `SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION)`) i wystaw je jako `Theme.reduce-motion`. Gdy jest włączone, wszystkie czasy = 0, a animacje w pętli wyłączone (statyczna kropka, brak połysku). Ta sama opcja ma być w ustawieniach programu.

Wydajność: animacje nie mogą obciążać CPU, gdy nic się nie dzieje (pętle tylko w trakcie skanu albo w widocznym elemencie). Cel: płynne 60 kl./s także na renderze programowym przy oknie 1280×800. Pętle mają wspólny zegar co 16 ms (`Loops`), a nie `animation-tick()`: ten rysuje w tempie monitora i przy 360 Hz zajmował 68% rdzenia zamiast 12%.

## 9. Raporty

- **HTML**: jeden samodzielny plik (CSS inline), czytelny, z sekcją „najważniejsze problemy” na górze, do wysłania mailem. Bez skryptów i zasobów z sieci. Okno zapisuje go obok pliku JSON skanu i usuwa razem z nim.
- **JSON**: pełne dane, stabilny schemat (`schema_version`), do importu w systemie ticketowym.
- **Podsumowanie do schowka**: 10–15 linii tekstu do wklejenia w zgłoszenie (hostname, user, domena, DC, problemy). Przyciski: szybka akcja na ekranie Start (po skanie) i „Kopiuj” przy każdym raporcie. Najwyżej 7 pozycji, najpierw problemy; reszta jest tylko policzona.
- Raport nie zawiera haseł, tokenów ani pełnych zawartości biletów Kerberos. Nazwy użytkowników i hostów: tak (są potrzebne). Dodaj opcję `--redact` do anonimizacji. Używa tego samego modułu anonimizacji w `pcdiag-core` co `xtask redact-fixture` (sekcja 11). Nazwy innych komputerów, kont i sieci zbiera z samych wyników (`redact/scan.rs`). W oknie odpowiada za to ustawienie „Ukrywaj nazwy i adresy”, domyślnie wyłączone; zapisane skany JSON zostają pełne.
- Gdzie GUI zapisuje raporty: sekcja 3.5.

## 10. Kamienie milowe

**M0: szkielet.** Workspace, crate'y, CI (GitHub Actions na `windows-latest`: fmt, clippy, test, build release; cache `Swatinem/rust-cache`), `README.md` (w tym sekcje „Licencje” i „Ruch sieciowy”, pliki `LICENSE-MIT` i `LICENSE-APACHE`), `CLAUDE.md` z zasadami z sekcji 2. Git: `git init` (gałąź `main`), `.gitattributes` z `* text=auto eol=lf`, `.gitignore` (`target/`, `pcdiag-data/`). Repozytorium publiczne `pcdiag` na GitHubie (publiczne = bez limitu minut Actions). Utworzenie repo i pierwszy push dopiero po osobnym potwierdzeniu właściciela.

**M1: silnik + CLI.** Trait `Check`, runner z trzema warstwami timeoutów, rejestr checków, traity probe'ów z implementacją Windows i mockami, moduł anonimizacji, `xtask redact-fixture`, CLI `run`/`list` z kodami wyjścia, wyjście JSON. Pierwsze checki: `sys.info`, `storage.free_space`, `net.basics`, `domain.membership`. Testy obowiązkowe: mock probe'a, który wisi w nieskończoność (skan kończy się w czasie ~timeoutu, inne checki dają wyniki, program zamyka się od razu), oraz `offline = true` (mock sieci nie dostaje żadnego żądania poza siecią lokalną).

**M2: tryb Dom.** Wszystkie checki z sekcji 4 + testy na fixture'ach (zanonimizowanych, z komputera dewelopera).

**Lab AD (między M2 a M3).** Hyper-V na komputerze dewelopera, prywatny przełącznik wirtualny: VM z Windows Server 2025 (wersja ewaluacyjna) jako DC + DNS + udział `fs01`, VM z Windows 11 Enterprise (wersja ewaluacyjna) jako klient. Nazwy z makiet: `firma.local`, `DC01`, `fs01`, `PC-KSIEGOWA-07`, `a.nowak` (makiety pokazują `PC-KSIEGOWOSC-07`, ale to 16 znaków, a nazwa NetBIOS komputera ma najwyżej 15: Windows obciąłby ją do `PC-KSIEGOWOSC-0`). W labie celowo psujemy rzeczy (wyłączony `fs01`, przestawiony zegar, zły DNS, brak dostępu do `gpt.ini`) i zbieramy z tego fixture'y. Procedura w `docs/testing-domain.md`.

**M3: domena.** Sekcja 5.1.

**M4: GPO.** Sekcja 5.2 + mapowanie eventów w TOML. Najważniejszy kamień, więc tu najwięcej testów na prawdziwych danych (zbierz XML-e z `gpresult /x` i eksporty eventów do `fixtures/`).

**M5: GUI.** Slint wg sekcji 7 i 8. Kolejność: (a) `theme.slint` z tokenami i podstawowe komponenty (przycisk, pigułka statusu, kafelek, wiersz listy, karta), (b) okno z paskiem i menu, (c) ekran Start z prawdziwym postępem z runnera, (d) ekran Wyników z panelem szczegółów, (e) animacje i `reduce-motion`, (f) fallback na renderer programowy, (g) ekrany Raporty, Naprawy, Ustawienia, O programie, (h) wyszukiwarka. Po każdym kroku zrzut ekranu porównany z makietą (dla ekranów bez makiety: do akceptacji).

**M6: raporty + naprawy.** HTML, schowek, `--redact`, fix actions z sekcji 6.

**M7: pakowanie.** Release jako dwa samodzielne exe, `pcdiag.exe` i `pcdiag-cli.exe`, osobno i razem w jednym zipie (statyczny CRT: `-C target-feature=+crt-static`, ustawiony już w `.cargo/config.toml` od M3, bo bez niego exe nie startuje na czystym Windows), ikona, manifest, informacja o wersji. Opcjonalnie MSI (`cargo-wix`). Uwaga: bez podpisu cyfrowego SmartScreen będzie ostrzegał, więc do rozważenia certyfikat code signing.

Stan M7: oba exe mają ikonę, informację o wersji i manifest `asInvoker` (do tej pory manifestu nie było wcale). Zasoby zapisuje `pcdiag-resources`, bez `rc.exe` i dodatkowych bibliotek. Ikonę rysuje `cargo xtask icon`. Pliki wydania składa `cargo xtask package` (opis w README). Zip sprawdzony w labie na kliencie z Windows 11 (2026-12-23): okno działa u zwykłego użytkownika bez instalowania czegokolwiek. Bez internetu SmartScreen pokazuje „can't be reached” z przyciskiem Run. Wydanie [0.1.0](https://github.com/Iz1nox/pcdiag/releases/tag/v0.1.0) opublikowane 2026-12-23: M7 zrobione, bez MSI (opcjonalne).

## 11. Testowanie

- Logika checków: testy jednostkowe na mockach + fixture'ach (działają na każdym OS).
- Probe'y: testy integracyjne `#[cfg(windows)]`, uruchamiane w CI na `windows-latest` (to maszyna spoza domeny, więc checki domenowe mają dawać `Skipped`, a nie błąd).
- Testy domenowe: ręcznie w labie (VM z DC + klient, opis w sekcji 10 przy „Lab AD”). Opisz procedurę w `docs/testing-domain.md`.
- **Prywatność fixture'ów.** Fixture'y domenowe pochodzą tylko z labu (fikcyjne nazwy). Domowe pochodzą z komputera dewelopera, ale wyłącznie po `cargo xtask redact-fixture <plik>`. Narzędzie zamienia spójnie (ta sama wartość = ten sam zamiennik):
  - nazwy hostów, użytkowników i domeny → `PC-DOM-01`, `user01`, `example.local`,
  - SID-y → `S-1-5-21-1000-1000-1000-<RID>` (RID zostaje),
  - IP → zakresy dokumentacyjne `192.0.2.x` / `198.51.100.x`,
  - MAC i numery seryjne → zera / `REDACTED`.
- Test-strażnik `fixtures_are_redacted` skanuje `fixtures/` w poszukiwaniu prawdziwych SID-ów, MAC-ów, IP spoza zakresów testowych oraz nazwy bieżącego komputera i konta (czytanych w czasie testu, nie zapisanych w repo). `fixtures/README.md` opisuje źródło każdego pliku.
- Jeśli Claude Code pracuje na Linuksie: kompilacja przez `cargo-xwin` do sprawdzania, ale uruchamianie i testy integracyjne tylko na Windows/CI.

## 12. Poza zakresem v1 (pomysły na później)

- Zdalne uruchamianie na innym komputerze (WinRM) z konsoli technika
- Porównanie dwóch raportów („co się zmieniło od ostatniego razu”)
- Baza wiedzy: link z każdego problemu do wewnętrznej instrukcji firmy (konfigurowalny plik)
- Integracja z systemem ticketowym (Jira SD, GLPI) przez API
- Monitoring w tle / harmonogram
