# DeDECTive DSC / DSC2 / Solver Integration Bundle (v9)

## Enthaltene Dateien
- `.github/workflows/build.yml` — GitHub-Actions-Workflow für Linux (`ubuntu-latest`) und Windows (`MSYS2 MinGW-w64`) inkl. automatischem Lauf von `test_dsc_dsaa` und Binary-Upload.
- `CMakeLists.txt` — Mit `DEDECTIVE_WITH_DSC=ON`, `BUILD_DSC_TESTS=ON`, OpenMP-Support für `dsc_crack` & `test_dsc_dsaa`.
- `packet_decoder.h`, `packet_decoder.cpp` — `Qt`-Capabilities (`DSC`, `DSAA2`, `DSC2`), 24-Bit-`MFN`, `<<CIPHER-INFO>>`-Reassembler, `MT`-Encryption-Control (`START.CONF`/`START.GRANT`/`STOP.*`), `Ct`-Entschlüsselung, B-Feld-Formatwahl (`unprotected`/`singlesubfield`/`multisubfield`) sowie `--capture-ks`.
- `main.cpp` — CLI mit `-k`/`--dsc-key` (16/32 Hex), `--dck-key`, `--bfield-fmt <0|1|2>`, `--capture-ks <prefix>` und `MFN`/`Sec`-Spalten.
- `gui_main.cpp` — GUI mit `DSC Cipher Key` (64/128-Bit) in der Sidebar sowie `MFN`/`Sec`-Anzeige.
- `dsc_cipher.h`, `dsc_cipher.c` — Klassisches DSC (D32 & D80, `unprotected`, `singlesubfield`, `multisubfield`, `Ct`).
- `dsc2_cipher.h`, `dsc2_cipher.c` — DSC2 (AES-128-CTR nach ETSI EN 300 175-7 Annex M).
- `dsaa.h`, `dsaa.c`, `dsaa_attack.h`, `dsaa_attack.c` — DSAA-Implementierung, PIN-/AC-Prüfung (`A21->A11->A12`) sowie `vendor_A_PRNG`-Erkennung & -Suche.
- `dsc_collector.h`, `dsc_collector.c` — Mitschnitt von `_frames.bin` & `_ks.bin` (inkl. `0xFF`-Stille-Erkennung).
- `dsc_solver.h`, `dsc_solver.c` — Automatische Standard-Key-Prüfung + NTW-Clock-Guessing mit 64-Bit-Bit-Slicing & OpenMP.
- `dsc_crack_cli.c` — Offline-CLI (`solve`, `check-defaults`, `pin-sweep`, `prng-sweep`, `decrypt`).
- `test_dsc_dsaa.c` — Unit-Tests für DSAA, DSC D32/D80, DSC2 (Test Set 11), `dsaa_attack`, Default-Key-Precheck und `vendor_A_PRNG`.

## Einbau & Build
1. `.github/workflows/build.yml` und `CMakeLists.txt` ins Projekt-Root kopieren, alle `.h`/`.c`/`.cpp`-Dateien in `src/` ablegen.
2. Bauen & testen:
   ```bash
   cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
   cmake --build build -j
   ./build/test_dsc_dsaa
   ```

## Neu in v9
- **Key-Ranking im DSC-Solver (`dsc_solver.c`):** Nutzt bis zu 34 linear unabhängige Gleichungen (`2^30` Suchraum) mit 1-Bit-Flip-Ranking der schwächsten `|s_x|`-Gleichungen vor dem `2^34`-Fallback.
- **Automatisches Auth-Logging (`packet_decoder.cpp`):** Parst `{KEY-ALLOCATE}` (`0x42`), `{AUTHENTICATION-REQUEST}` (`0x40`) und `{AUTHENTICATION-REPLY}` (`0x41`) im C-Kanal und schreibt bei `--capture-ks <prefix>` fertige `dsc_crack pin-sweep`-/`prng-sweep`-Kommandos nach `<prefix>_auth.txt`.

## Live-D80 (Double-Slot, v10)
- `g722.h`, `g722_decoder.h`, `g722_private.h`, `g722_common.h`, `g722_decode.c` — Public-Domain ITU-T G.722 Decoder (SpanDSP / Steve Underwood) mit 8-kHz-PCM-Ausgabe für Live-`D80`.
- `packet_receiver.h`, `packet_receiver.cpp` — Unterstützt jetzt neben P32 (388 Bit) auch D80 (868 Bit) per `--d80` (`set_d80_enabled(true)`).
- `packet_decoder.h/.cpp` — X-CRC-Prüfung (`calc_xcrc_d80`), DSC/DSC2-Entschlüsselung (`dsc_keystream_d80` / `dsc2_keystream_d80`), Descrambling (`descramble_d80`) und `D80BfieldCallback` (Audio-Wiedergabe bleibt mangels G.722-Codec auf G.721/D32 beschränkt).
