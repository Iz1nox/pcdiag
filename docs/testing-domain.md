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

Zainstaluj systemy (przy pierwszym starcie naciśnij dowolny klawisz, gdy maszyna prosi o start z DVD). Na serwerze wybierz wersję z interfejsem graficznym (Desktop Experience).

## 2. Kontroler domeny (na DC01)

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

Hasło wpisujesz sam. Nie zapisuj go w repozytorium.

## 3. Klient (na PC-KSIEGOWA-07)

```powershell
New-NetIPAddress -InterfaceAlias Ethernet -IPAddress 192.0.2.50 -PrefixLength 24
Set-DnsClientServerAddress -InterfaceAlias Ethernet -ServerAddresses 192.0.2.10
Add-Computer -DomainName firma.local -NewName PC-KSIEGOWA-07 -OUPath "OU=Ksiegowosc,OU=Komputery,DC=firma,DC=local" -Restart
```

Zaloguj się jako `FIRMA\a.nowak`. Zrób punkt kontrolny obu maszyn w stanie „wszystko działa” (`Checkpoint-VM -Name DC01, PC-KSIEGOWA-07 -SnapshotName sprawny`). Każdy scenariusz z punktu 5 zaczynaj od tego punktu kontrolnego.

## 4. Program w labie

Lab nie ma dostępu do gospodarza przez sieć. Plik kopiujesz przez Hyper-V (na gospodarzu, jako administrator):

```powershell
cargo build --release -p pcdiag-cli
Copy-VMFile PC-KSIEGOWA-07 -SourcePath target\release\pcdiag-cli.exe -DestinationPath C:\pcdiag\pcdiag-cli.exe -CreateFullPath -FileSource Host
```

Na kliencie, jako `a.nowak` (bez administratora, jak zwykły użytkownik):

```powershell
C:\pcdiag\pcdiag-cli.exe run --mode desk --json C:\pcdiag\raport.json
```

Wynik porównuj z tym, co pokazuje Windows: `nltest /dsgetdc:firma.local`, `nltest /sc_query:firma.local`, `klist`, `w32tm /stripchart /computer:dc01.firma.local /samples:1`, `Get-NetConnectionProfile`, `dir \\firma.local\SYSVOL`.

Fixture'y (odpowiedzi sond w formacie mocka, nie raport) zbiera tryb nagrywania sond. Jego opis dopiszemy tutaj, gdy powstanie. Do tego czasu fixture'y domenowe są syntetyczne i opisane w `fixtures/README.md` jako „do zastąpienia nagraniem z labu”.

## 5. Scenariusze awarii

| Scenariusz | Jak zepsuć | Czego oczekujemy |
|---|---|---|
| wszystko działa | punkt kontrolny „sprawny” | checki `domain.*` OK |
| brak DC | wyłącz DC01 (`Stop-VM DC01`) | `domain.dc_discovery` Fail, pozostałe checki wymagające DC: Fail albo Warning z przyczyną „brak kontrolera” |
| zły DNS | na kliencie DNS `192.0.2.99` (nie istnieje) albo drugi serwer DNS, który nie zna strefy | `domain.dns_srv` Fail: serwer nie zna strefy domeny |
| przestawiony zegar | na kliencie wyłącz synchronizację gospodarza (`Get-VMIntegrationService PC-KSIEGOWA-07 | Where-Object Id -like '*2497F4DE-E9FA-4204-80E4-4B75C46419C0' | Disable-VMIntegrationService`, po polsku „Synchronizacja czasu”) i przestaw zegar o 3 i o 10 minut | `domain.time_skew` Warning (3 min) i Fail (10 min) |
| zepsuty kanał zabezpieczeń | na DC zmień hasło konta komputera: `Set-ADAccountPassword PC-KSIEGOWA-07$ -Reset -NewPassword (Read-Host -AsSecureString)` | `domain.secure_channel` Fail |
| zablokowany port | na DC reguła zapory blokująca TCP 389 | `domain.ports` i `domain.ldap_bind` Fail dla 389 |
| brak `fs01` | usuń alias DNS `fs01` | checki dysków (M4) |
| brak dostępu do `gpt.ini` | w SYSVOL odbierz „Authenticated Users” prawo odczytu folderu jednego GPO | `gpo.gpt_access` (M4) |
| profil sieci nie domenowy | na kliencie zablokuj LDAP do DC przed logowaniem (reguła zapory po stronie DC), zaloguj się ponownie | `domain.network_profile` Warning |

Po każdym scenariuszu wróć do punktu kontrolnego (`Restore-VMCheckpoint -Name sprawny -VMName DC01, PC-KSIEGOWA-07 -Confirm:$false`).
