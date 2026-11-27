# Prompt: testy hvpatch na hoście z QEMU

Skopiuj tekst poniżej linii do sesji Claude Code na hoście testowym. Uruchom sesję w katalogu z klonem repozytorium `hvpatch-fork`.

---

## Rola i cel

Jesteś inżynierem testów. Pracujesz na hoście testowym x86-64 z KVM, QEMU i podman. Repozytorium `hvpatch-fork` jest w bieżącym katalogu.

Cel: potwierdź albo odrzuć zgłoszenia z audytu i przeglądu bezpieczeństwa (lista w sekcji „Zgłoszenia do sprawdzenia”). Użyj prawdziwych uruchomień: testów, buildów, maszyn wirtualnych QEMU. Sprawdź też, czy kernel Debian 13 może ładować livepatche przy Secure Boot.

Nie poprawiaj kodu. Tylko zbieraj dowody. Nowe testy, które odtwarzają błędy, możesz dodać na osobnej gałęzi `test/audit-repro`.

## Zasady bezpieczeństwa (obowiązkowe)

1. Nie ładuj żadnego modułu kernela na hoście. Ładuj moduły tylko w maszynach wirtualnych QEMU. Nie uruchamiaj `hvpatch apply` ani `hvpatch boot` na hoście.
2. Użyj tylko kluczy testowych. Utwórz je w `/srv/hvpatch-test-keys`, poza repozytorium. Nie używaj kluczy produkcyjnych.
3. Użyj tylko danych testowych. Nie kopiuj danych klientów, adresów produkcyjnych ani haseł do repozytorium, logów i raportu.
4. Nie wykonuj `git push`, nie twórz PR i nie publikuj niczego na zewnętrzne serwery bez mojej zgody.
5. Przed każdą operacją, której nie można cofnąć (usuwanie danych poza katalogiem roboczym, zmiany w konfiguracji hosta, enroll MOK na hoście), zatrzymaj się i zapytaj mnie.
6. Przy teście zgłoszenia 5 tylko pokaż, że kontener może odczytać plik klucza. Nie wysyłaj klucza przez sieć.

## Krok 0: sprawdź host

Sprawdź i zapisz w raporcie:

- `uname -a`, `/etc/os-release`, liczba CPU, RAM.
- `/dev/kvm` istnieje i jest zapisywalny. Bez KVM QEMU używa TCG i jest bardzo wolny. Zapisz to w raporcie.
- Wolne miejsce: co najmniej 60 GB na jeden kernel (jedno drzewo buildu ma około 52 GB). Na kernele 7.3 i 7.0 potrzebujesz około 130 GB.
- Zainstalowane narzędzia: `podman`, `qemu-system-x86_64`, `cargo`/`rustc` (≥ 1.88), `git`, `ovmf`, `mtools`, `shellcheck`.
- Dostęp do sieci: `git.proxmox.com`, `download.proxmox.com`, `snapshot.debian.org`, `deb.debian.org`, `salsa.debian.org`.

Jeśli czegoś brakuje, podaj mi listę i polecenia instalacji. Nie instaluj niczego bez mojej zgody.

## Krok 1: przygotowanie

```bash
git switch -c test/audit-repro
make builder-image            # obraz buildera i builder/hvpatch-tool
mkdir -p /srv/hvpatch-test-keys && cd /srv/hvpatch-test-keys
openssl req -new -x509 -newkey rsa:4096 -sha512 -days 30 -nodes \
  -subj "/CN=hvpatch TEST module signing/" \
  -keyout module.priv -outform DER -out module-cert.der
cd - && builder/hvpatch-tool keygen --secret /srv/hvpatch-test-keys/manifest.secret \
  --public /srv/hvpatch-test-keys/manifest.pub   # testowy klucz manifestu
```

Postępuj według `docs/self-hosting.md`. Jeśli ten plik i ten prompt są sprzeczne, zapisz to w raporcie i użyj `docs/self-hosting.md`.

## Krok 2: testy podstawowe

```bash
cargo test --workspace --all-features --locked
cargo clippy --workspace --all-features --all-targets -- -D warnings
shellcheck builder/*.sh
```

Zapisz wynik. Wszystkie testy muszą przejść, zanim dodasz testy z kroku 3.

## Krok 3: testy, które odtwarzają błędy (bez QEMU)

Dodaj testy z załącznika A na końcu pliku `crates/hvpatch/tests/agent.rs`. Dodaj też testy dla zgłoszeń 4, 7 i 15 (opis w tabeli). Uruchom każdy test osobno:

```bash
cargo test -p hvpatch --test agent zz_ -- --nocapture
```

Test, który **nie przechodzi**, potwierdza błąd. Zapisz wynik i fragment wyjścia.

## Krok 4: build, podpis i etap QEMU

Etap QEMU (`builder/qemu-test.sh`) uruchamia oryginalny kernel w maszynie wirtualnej i ładuje w niej moduł. Ten etap jest bezpieczny dla hosta.

```bash
KEYS=/srv/hvpatch-test-keys builder/run.sh 7.3.4-1-pve 1
KEYS=/srv/hvpatch-test-keys builder/run.sh 7.0.14-30-pve 1
```

- Pierwszy build 7.0 trwa około 3 godzin na 4 rdzeniach. Uruchom go w tle i monitoruj log.
- Dla każdego kernela zapisz: czas, wynik każdego etapu, ostatnie 30 linii logu przy błędzie.
- Dla 7.0 sprawdź zgłoszenie 3: czy Gate A zwraca błąd `original object …/1-orig/… not readable`. Wykonaj `ls build/7.0.14-30-pve/src/klp-tmp/`.
- Jeśli build 7.0 przejdzie, uruchom zgłoszenie 9 (niżej).

## Krok 5: zgłoszenia do sprawdzenia

| Nr | Zgłoszenie | Jak sprawdzić | Potwierdzenie |
|---|---|---|---|
| 1 | Drugie `hvpatch boot` po odwołaniu poziomu wysyła aktywny poziom do kwarantanny (`agent.rs:1254`, `policy.rs:126`) | Test `zz_boot_rerun_after_revocation_restore` (załącznik A). Opcjonalnie w VM PVE 9: odwołaj poziom 2, poczekaj na powrót do 1, `systemctl restart hvpatch-boot`. | Test nie przechodzi albo `hvpatch status` w VM pokazuje kwarantannę |
| 2 | `prune_cache` usuwa cache aktywnego poziomu (`agent.rs:1194`) | Test `zz_prune_deletes_restored_level` (załącznik A) | Test nie przechodzi |
| 3 | Gate A dla 7.0 szuka `klp-tmp/1-orig` (`build.sh:123`) | Krok 4, kernel 7.0 | Błąd Gate A o `1-orig` |
| 4 | Mirror może ukryć nowe odwołanie: ta sama sekwencja listy (`agent.rs:423-437`) | Nowy test w `tests/agent.rs`: opublikuj listę N, agent ją akceptuje. Podpisz listę N+1 z odwołaniem poziomu L, ale serwuj dalej listę N. Opublikuj manifest L. Wywołaj `apply`. | Agent ładuje poziom L |
| 5 | Kontener build widzi `./keys/module.priv` (`run.sh:36`, `:108`) | Utwórz `./keys` z **kluczem testowym**. Uruchom `podman run --rm -v "$PWD:/work:ro" hvpatch-builder ls -l /work/keys/` (te same montowania co etap 1 w `run.sh`). Potem usuń `./keys`. | Plik `module.priv` jest widoczny i czytelny |
| 6 | Aktualizacja pakietu uruchamia `hvpatch-boot` (`debian/rules:30`) | W kontenerze `debian:trixie` zbuduj pakiet (`Makefile`, cel deb). Przeczytaj `debian/hvpatch/DEBIAN/postinst` i `prerm`. | `postinst` wywołuje start `hvpatch-boot.service` przy upgrade |
| 7 | Fałszywy błąd `Rollback`, gdy ring wskazuje aktywny niższy poziom (`policy.rs:130`) | Test jednostkowy `policy::decide`: `active_level=1`, `highest_accepted=2`, manifest poziomu 1, tryb zwykły | Wynik `Rejected(Rollback)` zamiast `AlreadyActive` |
| 8 | `plan.sh` ponownie używa numeru poziomu po cofnięciu ringu | Lokalne repo testowe: opublikuj poziomy 1 i 2, odwołaj 2, ustaw canary na 1 (`rings.sh`), zmień katalog, uruchom `plan.sh` | Plan pokazuje poziom 2 |
| 9 | Ręczny `cve-scan.sh` bez filtra commitów | Po buildzie 7.0: `/usr/bin/time -v builder/cve-scan.sh 7.0.14-30-pve build/7.0.14-30-pve/src` | Plik `contained-*.txt` ~1 GB, max RSS > 2 GB |
| 10 | Lock klastra po awarii węzła nie wygasa (`cluster.rs:34`) | (a) Przeczytaj źródło `pve-cluster` (`src/pmxcfs/`, `PVE/Cluster.pm` `cfs_lock`): jak pmxcfs usuwa wygasły lock. (b) Jeśli mam klaster PVE w VM: `mkdir /etc/pve/priv/lock/hvpatch-load`, poczekaj 5 min, sprawdź, czy katalog nadal istnieje. Zapytaj mnie przed (b). | Lock istnieje po > 120 s bez `utime` |
| 11 | 3 drzewa w cache, 4 kernele: każdy build jest zimny | Tylko analiza: porównaj `KEEP_TREES` i `SERIES × NEWEST` w `pipeline.sh`. Nie uruchamiaj 4 buildów. | Wartości się nie zgadzają |
| 12 | `pr-list.sh` czyta tylko 50 PR | Tylko analiza kodu. Nie wywołuj API GitHub. | Brak paginacji |
| 15 | Konflikt kprobe nie działa dla nazw z `.isra.0` (`agent.rs:619`) | Test jednostkowy `trace_conflicts` z funkcją `vmlinux:tcp_foo.isra.0` i `enabled_functions` z `tcp_foo.isra.0` | Brak konfliktu |

Zgłoszenia 13, 14 i 16–19 pomiń. Nie wymagają testu na hoście.

## Krok 6: Debian 13 i Secure Boot (VM)

Cel: sprawdź, czy kernel Debian 13 ładuje moduł livepatch podpisany kluczem z MOK przy włączonym Secure Boot.

1. Utwórz VM QEMU z OVMF i Secure Boot (`OVMF_CODE_4M.secboot.fd` + `OVMF_VARS_4M.ms.fd`, maszyna `q35`, `-enable-kvm`). Zainstaluj Debian 13 (netinst, bez GUI).
2. W VM zapisz:
   - `mokutil --sb-state`, `cat /sys/kernel/security/lockdown`
   - `uname -r`, wersja pakietu `linux-image-amd64`
   - `grep -E 'LIVEPATCH|KLP_BUILD|RELIABLE_STACKTRACE|MODULE_SIG|INTEGRITY_.*KEYRING|CRYPTO_SHA512' /boot/config-$(uname -r)`
3. Zbuduj w VM przykład `samples/livepatch/livepatch-sample.c` z upstreamu wersji kernela VM, przez `linux-headers-$(uname -r)`.
4. Najpierw załaduj moduł bez podpisu: `insmod` musi zwrócić błąd (lockdown).
5. Podpisz moduł testowym kluczem z kroku 1 (`/usr/lib/linux-kbuild-*/scripts/sign-file sha512 ...`). Zrób `mokutil --import module-cert.der` **w VM**, restart, potwierdzenie w MokManager przez konsolę QEMU (VNC albo `-nographic`).
6. Załaduj podpisany moduł. Sprawdź `/sys/kernel/livepatch/*/enabled` i `cat /proc/cmdline` (przykład zmienia wynik `/proc/cmdline`). Potem wyłącz i usuń moduł.
7. Powtórz punkt 5–6 z hashem `sha256`. Zapisz, czy oba hashe działają.
8. Sprawdź, czy trixie-backports ma kernel ≥ 6.19 i czy jego `/boot/config-*` ma `CONFIG_KLP_BUILD=y`. Pobierz pakiet `apt-get download`, nie instaluj go na hoście.

## Raport

Zapisz raport w `test-report.md` w katalogu repozytorium. Pisz po polsku, w stylu ASD-STE100: krótkie zdania, strona czynna, jedno znaczenie dla każdego słowa.

Struktura raportu:

1. **Host:** wynik kroku 0.
2. **Podsumowanie:** tabela: nr zgłoszenia, wynik (`Potwierdzone` / `Niepotwierdzone` / `Nie sprawdzone`), jedno zdanie dowodu.
3. **Szczegóły dla każdego zgłoszenia:** polecenia, które uruchomiłeś, fragment wyjścia (maksymalnie 20 linii), wniosek.
4. **Debian 13 i Secure Boot:** wyniki kroku 6, punkt po punkcie.
5. **Problemy z testami:** co nie działało i dlaczego.
6. **Czego nie sprawdziłeś.**

Nie przedstawiaj przypuszczeń jako faktów. Gdy wynik nie jest pewny, napisz to. Wyniki są materiałem pomocniczym: decyzje o poprawkach podejmuje człowiek.

## Załącznik A: testy odtwarzające zgłoszenia 1 i 2

Dodaj na końcu `crates/hvpatch/tests/agent.rs`. Testy używają pomocników, które już są w tym pliku (`Env`, `kernel()`, `explicit()`, `revocations()`, `write_script()`, `KVER`).

```rust
#[test]
fn zz_boot_rerun_after_revocation_restore() {
    let env = Env::new();
    env.publish_level(1);
    let a = env.agent(kernel());
    a.apply(&explicit()).unwrap();
    let m2 = env.publish_level(2);
    a.apply(&explicit()).unwrap();
    env.publish_revocations(&revocations(&[&m2], 1));
    let _ = a.apply(&ApplyOpts::default()).unwrap();
    assert_eq!(a.kernel.active(), vec!["klp_hvp_7_3_5_1_p1"]);
    let r = a.boot();
    eprintln!("boot rerun: {r:?}");
    let st = env.state();
    eprintln!("phase {:?} quarantined {:?}", st.get(KVER).phase, st.get(KVER).quarantined);
    assert!(st.get(KVER).quarantined.is_empty(), "active level got quarantined");
}

#[test]
fn zz_prune_deletes_restored_level() {
    let env = Env::new();
    env.publish_level(1);
    let a = env.agent(kernel());
    a.apply(&explicit()).unwrap();
    std::fs::create_dir_all(&env.cfg.hooks_dir).unwrap();
    write_script(&env.cfg.hooks_dir.join("10-check"), "#!/bin/sh\n[ \"$HVPATCH_LEVEL\" = 1 ] && exit 0\nexit 3\n");
    for l in 2..=4 {
        env.publish_level(l);
        let r = a.apply(&explicit());
        eprintln!("apply {l}: {r:?}");
    }
    eprintln!("active {:?} desired {:?}", a.kernel.active(), env.state().get(KVER).desired_level);
    let c1 = env.cfg.cache_dir().join(KVER).join("1");
    eprintln!("cache of level 1 exists: {}", c1.exists());
    let b = env.agent(kernel());
    eprintln!("boot after reboot: {:?}", b.boot());
    assert!(c1.exists());
}
```
