# pcdiag: zasady dla Claude Code

Specyfikacja i jedyne źródło prawdy: [PLAN.md](PLAN.md). Wygląd: sekcja 8 planu i zrzuty w `docs/design/`. Realizujemy kamienie milowe po kolei (sekcja 10).

## Zasady programu (PLAN.md, sekcja 2), obowiązkowe

1. **Domyślnie tylko odczyt.** Żaden check niczego nie zmienia w systemie.
2. **Naprawy** są osobne: kliknięcie albo `pcdiag-cli fix <id>`, zawsze z potwierdzeniem i opisem skutków przed wykonaniem. Wpis w rejestrze napraw, log w `fixes.log`.
3. **Zero telemetrii.** Sieć tylko w testach diagnostycznych. Każdy nowy cel połączenia dopisz do sekcji „Ruch sieciowy” w README. Tryb `--offline` musi go wyłączać, jeśli wychodzi poza sieć lokalną i domenę.
4. **Działa bez admina.** Check wymagający admina zwraca `Skipped (wymaga uprawnień administratora)`. Manifest `asInvoker`. Naprawy podnoszą uprawnienia tylko dla siebie.
5. **Każdy check ma timeout**, trzy warstwy z sekcji 3.2. Zawieszony check nie blokuje programu.
6. **Każdy check w osobnym pliku**, implementuje trait `Check`, ma testy jednostkowe na fixture'ach przez mocki probe'ów.
7. **Natywne API** (`windows`, WMI, rejestr, Event Log). Narzędzia systemowe tylko jako fallback: z timeoutem, w Job Object, bez powłoki.
8. **Teksty dla ludzi po polsku**, jako klucze tłumaczeń (`Text`). Identyfikatory i kod po angielsku.
9. **Licencja** `MIT OR Apache-2.0`. Slint na Royalty-free 2.0, atrybucja przez `AboutSlint` w „O programie”.

## Jak pracujemy

- Rozmowa po polsku. Commity, komentarze w kodzie i opisy PR po angielsku.
- Krok po kroku: jeden problem na raz, potem pytanie, czy lecimy dalej.
- Przy każdej zmianie pokaż fragment „przed” i „po”.
- Każda poprawka = osobny, mały commit z jasnym opisem.
- Bądź szczery: błędną hipotezę lub zepsutą rzecz nazwij wprost i popraw.
- Repozytorium publiczne: nie pushuj i nie twórz niczego na GitHubie bez wyraźnej zgody.

## Weryfikacja

Po każdym kroku, a obowiązkowo po każdym kamieniu milowym:

```powershell
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace
```

- Ostrzeżenia liczymy na pełnej przebudowie (`cargo clean`, potem build). Cel: zero.
- Testuj na prawdziwym działaniu programu, nie tylko „kompiluje się”. Nie ufaj komunikatom „OK”: sprawdź efekt (np. porównaj wynik checku z tym, co pokazuje Windows).
- Nie filtruj wyjścia testów tak, żeby ukryć błędy.
- Checki domenowe testujemy w labie AD (PLAN.md, sekcja 10, „Lab AD”), nie na komputerze dewelopera.
- Naprawy na komputerze dewelopera: tylko bezpieczne (`ipconfig /flushdns`, `klist purge`, `w32tm /resync`, otwieranie okien). Reszta w labie.

## Fixture'y i prywatność

- Fixture'y domenowe tylko z labu (fikcyjne nazwy z makiet: `firma.local`, `DC01`, `fs01`, `PC-KSIEGOWA-07`, `a.nowak`). Makiety pokazują `PC-KSIEGOWOSC-07`, ale to 16 znaków, a nazwa NetBIOS komputera ma najwyżej 15: Windows obciąłby ją do `PC-KSIEGOWOSC-0`.
- Fixture'y z komputera dewelopera wyłącznie po `cargo xtask redact-fixture <plik>`, a przed commitem pokaż zawartość właścicielowi.
- Test `fixtures_are_redacted` musi przechodzić. Źródło każdego pliku opisz w `fixtures/README.md`.
