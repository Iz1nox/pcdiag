# Testy domenowe: lab AD

Checki domenowe (PLAN.md, sekcje 5.1 i 5.2) testujemy w labie, nigdy na komputerze w prawdziwej firmie. Fixture'y domenowe w `fixtures/` pochodzą wyłącznie z tego labu albo są syntetyczne, z fikcyjnymi nazwami z makiet.

Lab stawia właściciel repozytorium. Pobranie obrazów i konfiguracja Hyper-V wymagają uprawnień administratora, więc Claude Code tego nie robi.

## Co jest potrzebne

- Windows 11 Pro/Enterprise z włączonym Hyper-V i konto administratora (albo członkostwo w grupie „Administratorzy funkcji Hyper-V”).
- Około 12 GB wolnej pamięci RAM na dwie maszyny i 150 GB miejsca na dysku.
- Obrazy ewaluacyjne z Microsoft Evaluation Center (180 i 90 dni, bez klucza):
  - Windows Server 2025 (ISO),
  - Windows 11 Enterprise (ISO).

## Sieć i nazwy

Sieć labu jest izolowana: prywatny przełącznik wirtualny bez dostępu do internetu i do komputera gospodarza. Adresy są z zakresu dokumentacyjnego `192.0.2.0/24`, więc nagrania z labu nie wymagają anonimizacji adresów.

| Element | Wartość |
|---|---|
| przełącznik | `pcdiag-lab`, typ Private |
| domena (DNS / NetBIOS) | `firma.local` / `FIRMA` |
| kontroler domeny | `DC01`, `192.0.2.10`, też serwer DNS |
| serwer plików | alias DNS `fs01` → `DC01`, udział `\\fs01\dane` |
| klient | `PC-KSIEGOWA-07`, `192.0.2.50`, DNS `192.0.2.10` |
| jednostki organizacyjne | `Komputery/Ksiegowosc` (klient), `Uzytkownicy/Ksiegowosc` (użytkownik) |
| użytkownik | `a.nowak` (Anna Nowak) |

Nazwa klienta różni się od makiet (`PC-KSIEGOWOSC-07`): ma 16 znaków, a nazwa NetBIOS komputera najwyżej 15, i Windows przy dołączaniu do domeny po cichu obciął ją do `PC-KSIEGOWOSC-0`. Każda nowa nazwa komputera w labie: najwyżej 15 znaków.

Te nazwy są w makietach (`docs/design/`) i w fixture'ach syntetycznych, więc nagrania z labu mogą je zastąpić bez zmian w testach.

## 1. Przełącznik i maszyny (PowerShell jako administrator, na gospodarzu)

Dyski maszyn trafiają do `D:\Hyper-V` (dwa dyski dynamiczne, do 124 GB razem). Na komputerze z mniejszym dyskiem D: zmień ścieżkę na dysk z co najmniej 130 GB wolnego miejsca.

```powershell
New-Item -ItemType Directory -Force D:\Hyper-V
```

```powershell
New-VMSwitch -Name pcdiag-lab -SwitchType Private
New-VM -Name DC01 -Generation 2 -MemoryStartupBytes 4GB -NewVHDPath "D:\Hyper-V\DC01.vhdx" -NewVHDSizeBytes 60GB -SwitchName pcdiag-lab -Path D:\Hyper-V
New-VM -Name PC-KSIEGOWA-07 -Generation 2 -MemoryStartupBytes 4GB -NewVHDPath "D:\Hyper-V\PC-KSIEGOWA-07.vhdx" -NewVHDSizeBytes 64GB -SwitchName pcdiag-lab -Path D:\Hyper-V
Set-VMProcessor DC01 -Count 2
Set-VMProcessor PC-KSIEGOWA-07 -Count 2
Set-VMKeyProtector PC-KSIEGOWA-07 -NewLocalKeyProtector
Enable-VMTPM PC-KSIEGOWA-07
Add-VMDvdDrive DC01 -Path <ścieżka do ISO Windows Server 2025>
Add-VMDvdDrive PC-KSIEGOWA-07 -Path <ścieżka do ISO Windows 11 Enterprise>
Set-VMFirmware DC01 -FirstBootDevice (Get-VMDvdDrive DC01)
Set-VMFirmware PC-KSIEGOWA-07 -FirstBootDevice (Get-VMDvdDrive PC-KSIEGOWA-07)
# Guest Service Interface, for Copy-VMFile. Integration services are
# chosen by Id: their names are translated (Polish Windows: "Interfejs
# usługi gościa").
Get-VMIntegrationService -VMName DC01, PC-KSIEGOWA-07 | Where-Object Id -like '*6C09BB55-D683-4DA0-8931-C9BF705F6480' | Enable-VMIntegrationService
```

Zainstaluj systemy (`Start-VM`, potem `vmconnect localhost <nazwa>`; przy pierwszym starcie naciśnij dowolny klawisz, gdy maszyna prosi o start z DVD). Na serwerze wybierz wersję z interfejsem graficznym (Desktop Experience). Na kliencie, gdy instalator chce sieci, wybierz „I don't have internet” i utwórz konto lokalne `admin`.

### Jak wpisywać polecenia w maszynach

Nie wklejaj poleceń do okna maszyny („Wpisz tekst ze schowka”): przekręca znaki, np. `Select-Object` zamienia się w `Selec1_t-Object`, a średniki w śmieci. Używaj PowerShell Direct z okna administratora na gospodarzu. Działa bez sieci, przez Hyper-V, i zwykłe wklejanie działa normalnie:

```powershell
Enter-PSSession -VMName DC01 -Credential FIRMA\Administrator
Invoke-Command -VMName PC-KSIEGOWA-07 -Credential FIRMA\Administrator { hostname }
```

Pisanie z klawiatury w oknie maszyny (`vmconnect`) też potrafi przekręcić polecenie: w labie zamiast `run --only gpo` doszło `run;0;1_`. Polecenia, które Anna ma uruchomić w swojej sesji, zapisz więc w skryptach `.cmd` wgranych przez PowerShell Direct (punkt 5, „Checki GPO (M4)”) i wpisuj tylko ich krótką nazwę.

Konto podajesz tak:

- przed utworzeniem domeny: `DC01\Administrator`;
- konto lokalne klienta przed dołączeniem do domeny: `admin`;
- konto lokalne klienta po dołączeniu do domeny: `PC-KSIEGOWA-07\admin` (samo `admin` daje „The credential is invalid”, a `.\admin` też nie działa);
- konto domeny: `FIRMA\Administrator`.

Dwie pułapki przy wynikach z `Invoke-Command`:

- `Format-List` i `Format-Table` w bloku zdalnym zwracają obiekty formatowania, a nie tekst. Na gospodarzu po `Set-Content` zostaje `Microsoft.PowerShell.Commands.Internal.Format...`. Używaj `Select-Object ... | Out-String`.
- Polskie litery z wyjścia `pcdiag-cli.exe` przychodzą jako krzaki (`Kana┼é`), a linie ze standardowego wyjścia błędów są oznaczane jako `NativeCommandError`. To efekt przesyłania przez PowerShell Direct. Tekst raportu oceniaj w sesji użytkownika na kliencie, a raport JSON czytaj jako plik.

## 2. Kontroler domeny (na DC01)

Polecenia wykonujesz w sesji `Enter-PSSession -VMName DC01`. `Install-ADDSForest` pyta o hasło trybu awaryjnego (DSRM) i restartuje serwer. Pierwszy start kontrolera trwa kilka minut, a do tego czasu PowerShell Direct odpowiada „The credential is invalid”. Potem łączysz się już kontem `FIRMA\Administrator`.

```powershell
Rename-Computer DC01 -Restart
New-NetIPAddress -InterfaceAlias Ethernet -IPAddress 192.0.2.10 -PrefixLength 24
Set-DnsClientServerAddress -InterfaceAlias Ethernet -ServerAddresses 127.0.0.1
Install-WindowsFeature AD-Domain-Services -IncludeManagementTools
Install-ADDSForest -DomainName firma.local -DomainNetbiosName FIRMA -InstallDns
```

Po restarcie:

```powershell
New-ADOrganizationalUnit Komputery
New-ADOrganizationalUnit Ksiegowosc -Path "OU=Komputery,DC=firma,DC=local"
New-ADOrganizationalUnit Uzytkownicy
New-ADOrganizationalUnit Ksiegowosc -Path "OU=Uzytkownicy,DC=firma,DC=local"
New-ADUser -SamAccountName a.nowak -Name "Anna Nowak" -GivenName Anna -Surname Nowak -UserPrincipalName a.nowak@firma.local -Path "OU=Ksiegowosc,OU=Uzytkownicy,DC=firma,DC=local" -AccountPassword (Read-Host -AsSecureString) -Enabled $true
Add-DnsServerResourceRecordCName -ZoneName firma.local -Name fs01 -HostNameAlias dc01.firma.local
New-Item C:\Dane -ItemType Directory
New-SmbShare -Name dane -Path C:\Dane -FullAccess "FIRMA\Domain Users"
```

Hasło wpisujesz sam. Nie zapisuj go w repozytorium. Domyślne wymagania domeny: co najmniej 7 znaków, wielkie i małe litery oraz cyfry.

Sprawdzenie:

```powershell
Get-ADDomain | Select-Object DNSRoot, NetBIOSName, PDCEmulator
Get-ADUser a.nowak | Select-Object DistinguishedName, Enabled
Resolve-DnsName fs01.firma.local | Select-Object Name, Type, NameHost, IPAddress
```

## 3. Klient (na PC-KSIEGOWA-07)

W sesji `Enter-PSSession -VMName PC-KSIEGOWA-07 -Credential admin`:

```powershell
New-NetIPAddress -InterfaceAlias Ethernet -IPAddress 192.0.2.50 -PrefixLength 24
Set-DnsClientServerAddress -InterfaceAlias Ethernet -ServerAddresses 192.0.2.10
```

Zaraz po nadaniu adres ma stan `Tentative`: Windows przez kilka sekund sprawdza, czy nikt inny go nie używa, i nic z niego nie wysyła. Zapytanie DNS wysłane w tym czasie kończy się timeoutem. Odczekaj, aż `Get-NetIPAddress -InterfaceAlias Ethernet -AddressFamily IPv4` pokaże `Preferred`, i sprawdź, czy klient widzi domenę:

```powershell
Resolve-DnsName _ldap._tcp.dc._msdcs.firma.local -Type SRV | Select-Object Name, NameTarget, Port
```

Powinno zwrócić `dc01.firma.local` i port `389`. Wtedy:

```powershell
Add-Computer -DomainName firma.local -NewName PC-KSIEGOWA-07 -OUPath "OU=Ksiegowosc,OU=Komputery,DC=firma,DC=local" -Credential (Get-Credential FIRMA\Administrator) -Restart
```

Sprawdzenie na DC: `Get-ADComputer -Filter 'Name -like "PC-*"' | Select-Object Name, SamAccountName, DistinguishedName`. Zmiana nazwy już dołączonego komputera wymaga konta domeny przekazanego do bloku zdalnego (wewnątrz `Invoke-Command` okno logowania się nie pojawi):

```powershell
$domain = Get-Credential FIRMA\Administrator
Invoke-Command -VMName PC-KSIEGOWA-07 -Credential 'PC-KSIEGOWA-07\admin' -ArgumentList $domain { param($d) Rename-Computer -NewName <nowa nazwa> -DomainCredential $d -Restart }
```

Pierwsze logowanie `FIRMA\a.nowak` rób w oknie maszyny (`vmconnect`, Ctrl+Alt+Del z paska okna, „Other user”), nie przez PowerShell Direct. Tylko prawdziwe logowanie interaktywne tworzy profil i bilety Kerberos takie jak u pracownika. Sprawdzenie w sesji Anny: `whoami` (`firma\a.nowak`) i `klist` (bilet `krbtgt/FIRMA.LOCAL`).

### Aktywacja i strefa czasowa

Bez internetu systemy się nie aktywują. Klient od razu pokazuje „Windows License is expired” (`slmgr /dlv`: `Notification`, `0xC004F009`), a serwer jest w `Initial grace period`. Aktywuj oba przez tymczasową kartę w przełączniku `Default Switch` (NAT gospodarza z internetem), przed punktem kontrolnym.

Najpierw klient, potem DC (`-VMName DC01`):

```powershell
Add-VMNetworkAdapter -VMName PC-KSIEGOWA-07 -SwitchName 'Default Switch' -Name aktywacja
Invoke-Command -VMName PC-KSIEGOWA-07 -Credential FIRMA\Administrator {
    Start-Sleep 20
    $nic = Get-NetAdapter | Where-Object Name -ne 'Ethernet'
    Set-DnsClient -InterfaceIndex $nic.ifIndex -RegisterThisConnectionsAddress $false
    cscript //nologo C:\Windows\System32\slmgr.vbs /ato
    (cscript //nologo C:\Windows\System32\slmgr.vbs /dlv) | Where-Object { $_ -match 'License Status|Timebased' }
    tzutil /s "Central European Standard Time"
}
Remove-VMNetworkAdapter -VMName PC-KSIEGOWA-07 -Name aktywacja
```

Wynik powinien być `License Status: Licensed`, 90 dni dla klienta i 180 dla serwera. `Set-DnsClient` wyłącza rejestrację adresu NAT w DNS domeny. Kontroler i tak rejestruje swoje adresy sam (usługa DNS, Netlogon), więc po odłączeniu jego karty posprzątaj:

```powershell
Invoke-Command -VMName DC01 -Credential FIRMA\Administrator {
    ipconfig /registerdns | Out-Null
    Restart-Service Netlogon
    Start-Sleep 10
    foreach ($zone in 'firma.local', '_msdcs.firma.local') {
        Get-DnsServerResourceRecord -ZoneName $zone -RRType A |
            Where-Object { $_.RecordData.IPv4Address.ToString() -like '172.*' } |
            Remove-DnsServerResourceRecord -ZoneName $zone -Force
        Get-DnsServerResourceRecord -ZoneName $zone -RRType A | Select-Object @{n='Zone';e={$zone}}, HostName, @{n='IP';e={$_.RecordData.IPv4Address}}
    }
}
```

Zostać mają tylko adresy `192.0.2.x`. Rekord ze starym adresem NAT kierowałby klienta do nieistniejącego kontrolera, czyli dawałby dokładnie scenariusz „zły DNS”, tylko przypadkowy.

Pole „Trusted time” w `slmgr /dlv` nie jest zegarem systemu. Zegary porównuj przez `(Get-Date).ToUniversalTime()` na gospodarzu i w maszynach.

### GPO do testów M4

Trzy GPO dają checkom GPO co diagnozować (okno administratora na gospodarzu):

```powershell
Invoke-Command -VMName DC01 -Credential FIRMA\Administrator {
    $pc = 'OU=Ksiegowosc,OU=Komputery,DC=firma,DC=local'
    $us = 'OU=Ksiegowosc,OU=Uzytkownicy,DC=firma,DC=local'
    New-GPO -Name 'Ksiegowosc - komputery' | New-GPLink -Target $pc | Out-Null
    Set-GPRegistryValue -Name 'Ksiegowosc - komputery' -Key 'HKLM\Software\Policies\pcdiag-lab' -ValueName Marker -Type String -Value komputer | Out-Null
    New-GPO -Name 'Ksiegowosc - dyski' | New-GPLink -Target $us | Out-Null
    New-GPO -Name 'Ksiegowosc - odfiltrowane' | New-GPLink -Target $pc | Out-Null
    Set-GPRegistryValue -Name 'Ksiegowosc - odfiltrowane' -Key 'HKLM\Software\Policies\pcdiag-lab' -ValueName Odfiltrowane -Type String -Value tak | Out-Null
    Set-GPPermission -Name 'Ksiegowosc - odfiltrowane' -TargetName 'Authenticated Users' -TargetType Group -PermissionLevel GpoRead -Replace | Out-Null
}
```

- **Ksiegowosc - komputery** (komputer): wartość `Marker = komputer` w `HKLM\Software\Policies\pcdiag-lab`, dowód zastosowania.
- **Ksiegowosc - odfiltrowane** (komputer): „Authenticated Users” ma tylko odczyt, bez „Apply Group Policy”. `gpresult` pokazuje je jako „Denied (Security)”, a wartości `Odfiltrowane` nie ma.
- **Ksiegowosc - dyski** (użytkownik): mapowanie dysku z Preferencji zasad grupy. Moduł GroupPolicy w PowerShell go nie tworzy, więc wyklikaj je w oknie DC01 (`vmconnect localhost DC01`, Ctrl+Alt+End zamiast Ctrl+Alt+Del): Group Policy Management → Group Policy Objects → Ksiegowosc - dyski → Edit → User Configuration → Preferences → Windows Settings → Drive Maps → New → Mapped Drive. Action **Create**, Location `\\fs01\dane`, Reconnect, Label `Dane`, litera **Z**.

Sprawdzenie (2026-12-19): po `gpupdate /force` w sesji Anny `net use` pokazuje `Z: \\fs01\dane` (OK). `gpresult /r /scope computer` jako admin pokazuje Ksiegowosc - komputery i Default Domain Policy jako zastosowane, a Ksiegowosc - odfiltrowane z „Denied (Security)”.

### Punkt kontrolny

Zrób punkt kontrolny obu maszyn w stanie „wszystko działa”:

```powershell
Checkpoint-VM -Name DC01, PC-KSIEGOWA-07 -SnapshotName sprawny
```

Każdy scenariusz z punktu 5 zaczynaj od tego punktu kontrolnego. Przywracaj zawsze obie maszyny razem. Komputer co 30 dni zmienia hasło swojego konta w domenie, więc sam klient ze starego punktu kontrolnego może mieć już nieaktualne hasło, a wtedy kanał zabezpieczeń się zepsuje. Zmiany po punkcie kontrolnym (np. aktywacja) wymagają nowego: `Remove-VMSnapshot -VMName DC01, PC-KSIEGOWA-07 -Name sprawny`, potem `Checkpoint-VM` jeszcze raz.

## 4. Program w labie

Lab nie ma dostępu do gospodarza przez sieć. Plik kopiujesz przez Hyper-V (na gospodarzu, jako administrator), po każdym przywróceniu punktu kontrolnego i po każdej przebudowie (`-Force` nadpisuje).

PowerShell uruchomiony jako administrator startuje w `C:\Windows\system32`, a ścieżki względne liczą się od bieżącego folderu: najpierw przejdź do repozytorium (`cd <ścieżka do repozytorium>`), albo podawaj pełne ścieżki. Inaczej `Copy-VMFile` i `Copy-Item` kończą się błędem „nie można odnaleźć ścieżki”.

```powershell
cargo build --release -p pcdiag-cli
Get-Item target\release\pcdiag-cli.exe | Select-Object Length, LastWriteTime
git log -1 --format=%cd
Copy-VMFile PC-KSIEGOWA-07 -SourcePath (Resolve-Path target\release\pcdiag-cli.exe) -DestinationPath C:\pcdiag\pcdiag-cli.exe -CreateFullPath -FileSource Host -Force
```

Porównaj datę pliku z datą ostatniego commitu: exe zbudowany przed commitem nie ma ostatniej poprawki, a w labie łatwo wtedy wziąć stary błąd za nowy. Po skopiowaniu porównaj też rozmiar pliku na kliencie.

Jeśli `Copy-VMFile` kończy się błędem „Serwer RPC jest niedostępny” (`0x800706BA`), choć wcześniej działał, kopiuj przez PowerShell Direct. Ta droga nie zależy od usługi gościa (`vmicguestinterface`, uruchamianej na żądanie):

```powershell
$s = New-PSSession -VMName PC-KSIEGOWA-07 -Credential 'PC-KSIEGOWA-07\admin'
Invoke-Command -Session $s { New-Item -ItemType Directory -Force C:\pcdiag | Out-Null }
Copy-Item (Resolve-Path target\release\pcdiag-cli.exe) -Destination C:\pcdiag\pcdiag-cli.exe -ToSession $s -Force
Remove-PSSession $s
```

`Copy-Item -ToSession` nie tworzy brakującego folderu docelowego. Bez `New-Item` po przywróceniu punktu kontrolnego „sprawny” (zapisanego przed pierwszym kopiowaniem) kończy się serią błędów „The directory name is invalid”.

Exe musi mieć statycznie dołączoną bibliotekę uruchomieniową C (`+crt-static` w `.cargo/config.toml`). Czysty Windows nie ma `VCRUNTIME140.dll`, a bez niej program nie wypisuje nic i kończy się kodem `-1073741515` (`0xC0000135`). PowerShell nie pokazuje przy tym żadnego komunikatu. Jeśli program milczy, zacznij od `$LASTEXITCODE`.

Na kliencie, jako `a.nowak`, w zwykłym PowerShellu (bez administratora, jak zwykły użytkownik):

```powershell
cd $HOME
C:\pcdiag\pcdiag-cli.exe run --mode desk --json raport.json
klist > klist.txt
```

Raport zapisuj w profilu Anny: zwykły użytkownik nie musi mieć prawa zapisu w `C:\pcdiag`. `klist` uruchamiaj w jej sesji, bo bilety należą do jej logowania, a PowerShell Direct ma własne. Check, który wywraca proces (np. błąd dostępu do pamięci w sondzie), od 21 grudnia 2026 dostaje w raporcie `Error` „przerwał działanie procesu testów” z kodem (`0xC0000005` to błąd dostępu do pamięci), a pozostałe checki dają wyniki: działają w osobnym procesie roboczym (PLAN.md, sekcja 3.2, warstwa 4). Jeśli mimo to program kończy się bez podsumowania (awaria w samym `run`, nie w checku), uruchom checki po kolei:

```powershell
Invoke-Command -VMName PC-KSIEGOWA-07 -Credential FIRMA\Administrator {
    foreach ($c in (C:\pcdiag\pcdiag-cli.exe list | ForEach-Object { ($_ -split ' ')[0] })) {
        C:\pcdiag\pcdiag-cli.exe run --only $c *> $null
        "{0,-24} {1}" -f $c, $LASTEXITCODE
    }
}
```

Raport i wzorce z Windows ściągasz na gospodarza (ścieżkę `$out` wybierz sam, poza repozytorium):

```powershell
Invoke-Command -VMName PC-KSIEGOWA-07 -Credential FIRMA\Administrator { Get-Content C:\Users\a.nowak\raport.json -Raw -Encoding UTF8 } | Set-Content "$out\lab-raport.json" -Encoding UTF8
Invoke-Command -VMName PC-KSIEGOWA-07 -Credential FIRMA\Administrator {
    Get-Content C:\Users\a.nowak\klist.txt
    '=== nltest dsgetdc ==='; nltest /dsgetdc:firma.local 2>&1
    '=== nltest sc_query ==='; nltest /sc_query:firma.local 2>&1
    '=== w32tm ==='; w32tm /stripchart /computer:dc01.firma.local /samples:3 /dataonly 2>&1
    '=== profile ==='; Get-NetConnectionProfile | Select-Object Name, InterfaceAlias, NetworkCategory | Out-String
    '=== sysvol ==='; Get-ChildItem \\firma.local\SYSVOL, \\firma.local\NETLOGON 2>&1 | Out-String
} | Set-Content "$out\lab-ref.txt" -Encoding UTF8
```

W stanie „sprawny” (19 grudnia 2026) wszystkie 10 checków `domain.*` dały OK i zgodziły się z tymi wzorcami. Wyniki z labu, których nie trzeba się bać:

- `net.basics` i `updates.status` Fail oraz `security.defender` Fail: lab nie ma internetu.
- LDAPS „niedostępny”: DC nie ma certyfikatu.
- NETLOGON z 0 elementami: udział jest pusty.

Fixture'y (odpowiedzi sond w formacie mocka, nie raport) zbiera tryb nagrywania sond. Jego opis dopiszemy tutaj, gdy powstanie. Do tego czasu fixture'y domenowe są syntetyczne i opisane w `fixtures/README.md` jako „do zastąpienia nagraniem z labu”.

## 5. Scenariusze awarii

| Scenariusz | Jak zepsuć | Czego oczekujemy |
|---|---|---|
| wszystko działa | punkt kontrolny „sprawny” | checki `domain.*` OK |
| brak DC | wyłącz DC01 (`Stop-VM DC01`) | `domain.dc_discovery` Fail, pozostałe checki wymagające DC: Fail albo Warning z przyczyną „brak kontrolera” |
| zły DNS | na kliencie DNS `192.0.2.99` (nie istnieje) albo drugi serwer DNS, który nie zna strefy | `domain.dns_srv` Fail: serwer nie zna strefy domeny |
| przestawiony zegar | na kliencie wyłącz synchronizację gospodarza (`Get-VMIntegrationService PC-KSIEGOWA-07 | Where-Object Id -like '*2497F4DE-E9FA-4204-80E4-4B75C46419C0' | Disable-VMIntegrationService`, po polsku „Synchronizacja czasu”) i przestaw zegar o 3 i o 10 minut | `domain.time_skew` Warning (3 min) i Fail (10 min) |
| zepsuty kanał zabezpieczeń | na DC zmień hasło konta komputera (losowe, nikt go nie zna), potem na kliencie `Restart-Service Netlogon -Force`; polecenia niżej | jako admin: `domain.secure_channel` Fail, kod 86; bez admina: OK z „hasła komputera nie sprawdzono” |
| zablokowany port | na DC reguła zapory blokująca TCP 389: `New-NetFirewallRule -DisplayName 'pcdiag-lab blokada LDAP 389' -Direction Inbound -Protocol TCP -LocalPort 389 -Action Block` (UDP 389 zostaje, lokalizator działa) | `domain.ports` i `domain.ldap_bind` Fail dla 389, reszta OK (sprawdzone w labie 2026-12-19) |
| brak `fs01` | z punktu „sprawny-gpo”: usuń alias DNS `fs01`, w sesji Anny `C:\pcdiag\odlacz` (usuwa Z:), potem wyloguj i zaloguj Annę | `gpo.cse_failures` Warning „Group Policy Drive Maps” z dziennika Aplikacja (4098 i 4117, raz na logowanie), choć rejestr i Operational 5016 mówią „sukces”; `gpo.duration` jako admin: logowanie ok. 11 s, asynchronicznie (sprawdzone w labie 2026-12-21) |
| brak dostępu do `gpt.ini` | z punktu „sprawny-gpo”: w SYSVOL wyłącz dziedziczenie folderu GPO „Ksiegowosc - dyski” i usuń z niego „Authenticated Users” (polecenie niżej), w sesji Anny `gpupdate /force` | `gpo.gpt_access` Fail „Brak dostępu”, `gpo.errors` Fail 1058 (kod 5, ścieżka `gpt.ini`), `gpo.last_apply` Fail: rejestr mówi 0, ale w dzienniku System jest 1058 (sprawdzone w labie 2026-12-21) |
| DC wyłączony przy logowaniu | z punktu „sprawny-gpo”: `Stop-VM DC01`, wyloguj i zaloguj Annę (na zapamiętane dane), odczekaj 2 minuty | po 96 s System 1053 (kod 1355): `gpo.errors` Fail z opisem, `gpo.last_apply` Fail (rejestr znowu mówi 0), `gpo.gpt_access` Fail (3× przekroczony czas), `gpo.duration` jako admin: logowanie 96 s, asynchronicznie (sprawdzone w labie 2026-12-21). Przed upływem tych 96 s Windows nie zapisał jeszcze nic poza startem logowania |
| profil sieci nie domenowy | przy blokadzie TCP 389 z poprzedniego wiersza odłącz i podłącz kabel klienta (`Disconnect-VMNetworkAdapter`, `Connect-VMNetworkAdapter -SwitchName pcdiag-lab`): NLA rozpoznaje domenę przez TCP 389 i daje „Unidentified network”, profil publiczny | `domain.network_profile` Warning (sprawdzone w labie 2026-12-19). Po zdjęciu blokady profil zostaje publiczny, dopiero ponowne podłączenie kabla przywraca `DomainAuthenticated` i OK, tak jak radzi check |

### Checki GPO (M4)

Zaczynaj od punktu kontrolnego „sprawny-gpo” (19 grudnia 2026, z trzema GPO z punktu 3), potem wgraj program i skrypty dla Anny (okno administratora na gospodarzu, w folderze repozytorium):

```powershell
$s = New-PSSession -VMName PC-KSIEGOWA-07 -Credential 'PC-KSIEGOWA-07\admin'
Invoke-Command -Session $s { New-Item -ItemType Directory -Force C:\pcdiag | Out-Null }
Copy-Item (Resolve-Path target\release\pcdiag-cli.exe) -Destination C:\pcdiag\pcdiag-cli.exe -ToSession $s -Force
Invoke-Command -Session $s {
    Set-Content -Encoding ascii C:\pcdiag\odswiez.cmd "gpupdate /force"
    Set-Content -Encoding ascii C:\pcdiag\odlacz.cmd "net use Z: /delete /y", "net use"
    Set-Content -Encoding ascii C:\pcdiag\gpo.cmd "C:\pcdiag\pcdiag-cli.exe run --only gpo --json %USERPROFILE%\gpo.json"
}
Remove-PSSession $s
```

W sesji Anny wpisujesz wtedy tylko `C:\pcdiag\gpo` (albo `odswiez`, `odlacz`), a `gpresult /r /scope user` porównujesz z wynikiem. Na stanie „sprawny-gpo” wszystkie 7 checków `gpo.*` dają OK, a `gpo.applied` tę samą listę co `gpresult` (sprawdzone w labie 2026-12-21). Jako admin `gpresult /r /scope computer` pokazuje część komputera.

Uruchamiaj checki dwa razy: jako Anna i jako administrator (np. w PowerShell Direct jako `FIRMA\Administrator`, raport do `C:\pcdiag\dump`). Wyniki różnią się z powodów, które nie są błędami:

- Dziennik `Microsoft-Windows-GroupPolicy/Operational` czytają tylko SYSTEM, administratorzy i konta usług (sprawdzone w `channelAccess`). Anna widzi w `gpo.errors`, `gpo.cse_failures` i `gpo.slow_link` uwagę, że szczegóły widzi tylko administrator, a `gpo.duration` mówi to samo o czasie uruchamiania i logowania. Rejestr `Group Policy\State` i dziennik System Anna czyta.
- Administrator domeny nie ma zasad użytkownika na tym kliencie, więc jego przebieg pokazuje głównie część komputera. Błędy zasad Anny (np. 1053) widzi tylko przebieg Anny: `gpo.errors` pokazuje komputer i bieżącego użytkownika.

Co pokazał lab (21 grudnia 2026):

- Rejestr (`State\...\Extension-List\{00000000-...}`) zapisuje `Status` 0 także po 1058 i 1053, a zdarzenia 8001/8005 mają wtedy `ErrorCode` 0. Dlatego `gpo.last_apply` sprawdza też dziennik System.
- Dziennik System dostaje 1500–1503 tylko z przetwarzania w tle i na żądanie (`ProcessingMode` 0). Logowania (4001/8001) i uruchomienia (4000/8000) są tylko w dzienniku Operational.
- Przy niedostępnym `fs01` mapowanie dysku z Preferencji zgłasza problem tylko w dzienniku Aplikacja (4098 i 4117). Operational 5016 i `Status` rozszerzenia mówią przy tym 0. Istniejąca sesja SMB trzyma Z: przy życiu po usunięciu aliasu DNS: scenariusz wymaga usunięcia Z: i ponownego logowania.
- W `gpo.duration` jako admin pojawiają się uruchomienia i logowania z czasu instalacji maszyny (konta `WIN-...$`, `defaultuser0`). Zegar maszyny był wtedy przestawiony, więc te stare zdarzenia mają późniejszą datę niż pierwsze uruchomienia w domenie. To historia labu, nie błąd checku.

Z drugiego przebiegu (21 grudnia 2026, wieczorem; w „Ksiegowosc - komputery” `SyncForegroundPolicy` 1 i odświeżanie co minutę, `GroupPolicyRefreshTime` 1 i `...Offset` 0, w „Ksiegowosc - dyski” to samo dla użytkownika, nowe GPO z jednym ustawieniem użytkownika podpięte pod OU komputerów):

- Logowanie i uruchomienie synchroniczne: 4000/4001 z `ReasonForSyncProcessing` 5 i 5340 z `PolicyApplicationMode` 1. `gpo.duration` pokazał oba jako „synchronicznie”, uruchomienie już pod nazwą `FIRMA\PC-KSIEGOWA-07$`.
- Odświeżanie okresowe zapisuje 4004/8004 (komputer) i 4005/8005 (użytkownik), tak samo jak `gpupdate`, z `PolicyApplicationMode` 0. Zdarzeń 4006/4007 i 8006/8007 Windows nie zapisał. `gpo.duration` słusznie ich nie liczy.
- GPO z ustawieniami tylko dla drugiej strony nie ma w `GPO-List` tej strony, jest tylko jego link w `GPLink-List`. `gpresult /scope computer` też go nie pokazuje, ani jako zastosowanego, ani jako odfiltrowanego, więc `gpo.applied` zgadza się z nim.
- Proces roboczy (`pcdiag-cli worker`) działa w labie: oba przebiegi dały wszystkie wyniki.

Rzeczy wciąż do sprawdzenia w labie:

- próg 30 s w `gpo.duration` na prawdziwym długim logowaniu synchronicznym (sprawdzony tylko testem jednostkowym);
- `gpo.last_apply` „nie są odświeżane”: komputer uśpiony na noc może dać fałszywe ostrzeżenie (odświeżanie w tle nie działa w czasie snu).

Odebranie odczytu folderu GPO w SYSVOL (scenariusz „brak dostępu do `gpt.ini`”; uprawnienia GPO w AD zostają bez zmian):

```powershell
Invoke-Command -VMName DC01 -Credential FIRMA\Administrator {
    $p = 'C:\Windows\SYSVOL\domain\Policies\{E2D63B14-49C6-4B82-93FD-442EA6BAD621}'
    icacls $p /inheritance:d | Out-Null
    icacls $p /remove:g '*S-1-5-11' /T | Out-Null
    icacls $p
}
```

Zrzut danych na gospodarza (dzienniki, rejestr, raport admina i raport Anny) robisz przez PowerShell Direct. Gdy DC jest wyłączony, loguj się kontem lokalnym `PC-KSIEGOWA-07\admin`, bo konto domenowe może nie przejść:

```powershell
$s = New-PSSession -VMName PC-KSIEGOWA-07 -Credential 'PC-KSIEGOWA-07\admin'
Invoke-Command -Session $s {
    $d = 'C:\pcdiag\dump'; New-Item -ItemType Directory -Force $d | Out-Null
    wevtutil qe System '/q:*[System[Provider[@Name=''Microsoft-Windows-GroupPolicy'']]]' /f:xml /e:Events | Out-File -Encoding utf8 "$d\gpo-system.xml"
    wevtutil qe Microsoft-Windows-GroupPolicy/Operational /f:xml /e:Events | Out-File -Encoding utf8 "$d\gpo-operational.xml"
    wevtutil qe Application /c:2000 /rd:true /f:xml /e:Events | Out-File -Encoding utf8 "$d\application.xml"
    reg export 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy' "$d\gp-hklm.reg" /y | Out-Null
    C:\pcdiag\pcdiag-cli.exe run --only gpo --json "$d\gpo-admin.json" 2>$null | Out-Null
    Copy-Item C:\Users\a.nowak\gpo.json $d -Force
}
Copy-Item -FromSession $s 'C:\pcdiag\dump\*' -Destination $out -Force
Remove-PSSession $s
```

Sprawdź datę `gpo.json`: jeśli jest starsza niż zdarzenie, które badasz, Anna nie uruchomiła `C:\pcdiag\gpo` po nim.

Każde nowe ID zdarzenia dopisuj do `crates/pcdiag-checks/src/gpo/gpo_events.toml` dopiero po sprawdzeniu w manifeście (`Get-WinEvent -ListProvider Microsoft-Windows-GroupPolicy`) i na zdarzeniu z labu, z opisem w polu `seen`.

### Co pokazał scenariusz „brak DC” (19 grudnia 2026)

Wynik zależy od tego, jak dawno wyłączono DC i co od tego czasu pytało o kontroler:

- Zaraz po wyłączeniu Netlogon i pamięć DNS pamiętają DC01: `nltest /sc_query` nadal mówi `NERR_Success`, nawet po 20 minutach. Zmienia się to dopiero po nieudanym wymuszonym wyszukaniu (`nltest /dsgetdc:firma.local /force`, tak samo robi `domain.dc_discovery`). Wtedy kanał ma stan `1311 ERROR_NO_LOGON_SERVERS`.
- Po wygaśnięciu pamięci DNS (DC01 jest jedynym serwerem DNS) nazwy domeny przestają się rozwiązywać i wyszukanie kontrolera trwa dłużej niż 8 s. To ten przypadek ujawnił większość błędów pcdiag. Sprawdzaj więc oba momenty: zaraz po `Stop-VM DC01` i po około 20 minutach.
- `nltest /dsgetdc /force` bez DC kończy się błędem `1355` dopiero po około 12 s.
- `Win32_QuickFixEngineering` bez DC trwa około 25 s (pyta kontroler o konta, które instalowały poprawki).

Znany, nieodtworzony przypadek: w jednym przebiegu (DC wyłączony około 20 minut, Anna bez biletów Kerberos) `domain.secure_channel` zgłosił kod `1749` („Kontekst zabezpieczeń jest nieprawidłowy”), bez przyczyny, bo check nie zna tego kodu. Później nie dało się go wywołać: zawsze był `NERR_Success` albo `1311`, także po wymuszonym wyszukaniu, z checkami uruchomionymi równolegle i po `klist purge`. Jeśli pojawi się znowu, od razu uruchom w tej samej sesji `nltest /sc_query:firma.local` i zanotuj, co działo się wcześniej.

### Co pokazał scenariusz „zepsuty kanał”

Zepsucie (okno administratora na gospodarzu):

```powershell
Invoke-Command -VMName DC01 -Credential FIRMA\Administrator {
    1..2 | ForEach-Object { Set-ADAccountPassword 'PC-KSIEGOWA-07$' -Reset -NewPassword (ConvertTo-SecureString ("Lab-" + [guid]::NewGuid() + "-9a") -AsPlainText -Force) }
}
Invoke-Command -VMName PC-KSIEGOWA-07 -Credential 'PC-KSIEGOWA-07\admin' { Restart-Service Netlogon -Force }
```

- `nltest /sc_query:firma.local` nadal mówi `NERR_Success`, także po restarcie Netlogonu. Zapytanie pokazuje tylko stan połączenia, nie sprawdza hasła komputera. Nawet `Test-ComputerSecureChannel` (bez `-Repair`) mówi `True`.
- Prawdę pokazuje dopiero `nltest /sc_verify:firma.local`: `Trust Verification Status = 86 0x56 ERROR_INVALID_PASSWORD`. Bez uprawnień administratora kończy się `ERROR_ACCESS_DENIED`.
- Dlatego `domain.secure_channel` najpierw weryfikuje (jako admin: PROBLEM z kodem 86), a bez admina wraca do zapytania i pisze, że hasła komputera nie sprawdzono. Pierwsza wersja checku używała tylko zapytania i dawała tu fałszywe OK.
- Nie wiadomo, czy wystarczy jeden reset: po pierwszym sprawdziliśmy tylko zapytanie. Dwa resety na pewno wystarczają.

Po każdym scenariuszu wróć do punktu kontrolnego. `Restore-VMCheckpoint -VMName` przyjmuje tylko jedną maszynę, więc oba punkty kontrolne przekaż przez potok. Maszyny zostają wyłączone. DC uruchamiaj pierwszy, a potem wgraj na klienta aktualny `pcdiag-cli.exe`, bo przywrócenie cofa także ten plik:

```powershell
Get-VMSnapshot -VMName DC01, PC-KSIEGOWA-07 -Name sprawny | Restore-VMSnapshot -Confirm:$false
Start-VM DC01
Start-Sleep 120
Start-VM PC-KSIEGOWA-07
```

## 6. Naprawy (M6)

Przywróć punkt kontrolny `sprawny-gpo`, zbuduj program i skopiuj okno na klienta (na gospodarzu, jako administrator, w folderze repozytorium):

```powershell
$s = New-PSSession -VMName PC-KSIEGOWA-07 -Credential FIRMA\Administrator
Invoke-Command -Session $s { New-Item -ItemType Directory -Force C:\pcdiag | Out-Null }
Copy-Item (Resolve-Path target\release\pcdiag.exe) -Destination C:\pcdiag\pcdiag.exe -ToSession $s -Force
Remove-PSSession $s
```

Zaloguj się na kliencie jako `a.nowak` i otwórz `C:\pcdiag\pcdiag.exe` zwykłym podwójnym kliknięciem. Okno UAC prosi o hasło administratora, bo Anna nim nie jest: podaj konto `FIRMA\Administrator`. To sprawdza też, czy wynik wraca z procesu innego konta do folderu danych Anny.

W „Naprawy” wykonaj po kolei: odświeżenie zasad grupy, bilety Kerberos, rejestrację w DNS i cztery restarty usług. Potem sprawdź efekt po stronie Windows (na gospodarzu):

```powershell
Invoke-Command -VMName PC-KSIEGOWA-07 -Credential FIRMA\Administrator {
    foreach ($n in 'wuauserv', 'Spooler', 'Netlogon', 'W32Time') {
        $u = Get-CimInstance Win32_Service -Filter "Name='$n'"
        $start = if ($u.ProcessId) { (Get-Process -Id $u.ProcessId).StartTime }
        '{0,-10} {1,-8} proces od {2}' -f $n, $u.State, $start
    }
    '=== zdarzenia GPO i DNS ==='
    Get-WinEvent -FilterHashtable @{ LogName = 'System'; StartTime = (Get-Date).AddMinutes(-30) } -ErrorAction SilentlyContinue |
        Where-Object ProviderName -Match 'GroupPolicy|DNS-Client|NETLOGON|Time-Service' |
        ForEach-Object { '{0:HH:mm:ss} {1} {2}' -f $_.TimeCreated, $_.Id, $_.ProviderName }
    '=== fixes.log ==='
    Get-Content C:\Users\a.nowak\AppData\Local\pcdiag\fixes.log -Encoding UTF8
    '=== pliki pośrednie (ma być 0) ==='
    @(Get-ChildItem C:\Users\a.nowak\AppData\Local\pcdiag\fix-*.json -ErrorAction SilentlyContinue).Count
}
```

Usługa we wspólnym procesie (`svchost`) może po restarcie dostać ten sam proces, więc stara godzina startu nie znaczy jeszcze, że restart się nie udał. Tak jest z Netlogon: działa w `lsass.exe`.

### Czy naprawa zadziałała

Po rejestracji w DNS, restarcie usługi i synchronizacji zegara pcdiag sprawdza w tle efekt i pokazuje go na pasku na dole okna. Trzy przypadki:

1. **Bufor wydruku**: po około 10 sekundach „Usługa Spooler działa”.
2. **Rejestracja w DNS**: po około minucie „Serwer DNS zna ten komputer”, z uwagą o wpisie odwrotnym, bo lab nie ma strefy odwrotnej (zdarzenie 8010).
3. **Odmowa serwera DNS**: wyłącz aktualizacje strefy, wykonaj rejestrację jeszcze raz (pasek ma pokazać odmowę z numerem zdarzenia), a potem włącz je z powrotem.

```powershell
Invoke-Command -VMName DC01 -Credential FIRMA\Administrator { Set-DnsServerPrimaryZone -Name firma.local -DynamicUpdate None; (Get-DnsServerZone firma.local).DynamicUpdate }
```

```powershell
Invoke-Command -VMName DC01 -Credential FIRMA\Administrator { Set-DnsServerPrimaryZone -Name firma.local -DynamicUpdate Secure; (Get-DnsServerZone firma.local).DynamicUpdate }
```

### Długie naprawy: sfc i DISM

1. **Postęp i wynik**: uruchom „Sprawdź pliki systemowe (sfc)”. Procenty mają rosnąć, a po końcu pasek na dole okna ma podać wynik z `CBS.log`.
2. **Anuluj**: uruchom sfc jeszcze raz i po kilku procentach kliknij „Anuluj”. Karta ma pokazać „Przerwane”.
3. **Zamknięcie okna**: uruchom sfc trzeci raz i po kilku procentach zamknij pcdiag.
4. **DISM**: potrzebuje źródła plików, a sieć labu nie ma internetu. Przy zdrowym magazynie i tak powinien się udać, bo nie ma czego pobierać.

Po punkcie 2 i 3 żaden proces nie może zostać (na gospodarzu):

```powershell
Invoke-Command -VMName PC-KSIEGOWA-07 -Credential FIRMA\Administrator { "procesy: $(@(Get-Process sfc, Dism, DismHost, pcdiag -ErrorAction SilentlyContinue).Name -join ', ')"; Get-ChildItem C:\Users\a.nowak\AppData\Local\pcdiag\fix-* | ForEach-Object Name }
```

Po zamknięciu okna może zostać jeden plik `fix-*.json`, bo nikt już nie odczytał wyniku. Program usuwa go przy starcie, gdy ma ponad dobę.
