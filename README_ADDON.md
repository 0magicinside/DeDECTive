# DeDECTive Passive Security Audit & Wireshark PCAP Add-on

Dieses Extra-Paket ergänzt den Stand aus `dedective_dsc_bundle_v11.zip` um drei passive Diagnose- und Analysefunktionen:

## Enthaltene Dateien

### Neue Module (`src/`)
- `dect_audit.h`, `dect_audit.c` — Passives Sicherheits-Audit:
  - **Call Control (`PD = 0x03`) & Late-Encryption-Erkennung:** Parst unverschlüsselte `{CC-SETUP}` (`0x05`) und `{CC-INFO}` (`0x7B`) Nachrichten im C-Kanal, extrahiert gewählte Ziffern aus `<<MULTI-KEYPAD>>` (`0x2C`) und warnt bei **Late Encryption** (wenn die Verschlüsselung erst nach der Signalisierung aktiviert wird).
  - **Level-of-Security-Bewertung (`0..3`):** Bewertet pro Gerät automatisch PT-Authentifizierung, Sprachverschlüsselung und Signalisierungsverschlüsselung (`Ct`).
  - **IV-Reuse-Erkennung:** Prüft den 35-Bit-IV bei aktiver Verschlüsselung in einem 64-Einträge-Ringpuffer je Richtung auf Wiederverwendung (`[IV-REUSE]`).
- `dect_pcap.h`, `dect_pcap.c` — **Wireshark-PCAP-Export:**
  - Schreibt Standard-libpcap-Dateien (`DLT_EN10MB = 1`, Ethernet II `0x2323` im deDECTed/Wireshark-DECT-Format) mit A-Feld, (falls Schlüssel vorhanden: entschlüsseltem) B-Feld und X-CRC.

### Angepasste Integrationsdateien (auf Basis von `v11`)
- `packet_decoder.h`, `packet_decoder.cpp` — Integration von `dect_audit` und `dect_pcap` in C-Kanal, `MT`-Encryption-Control und `decode_bfield()`.
- `main.cpp` — Neue CLI-Optionen `--pcap <datei.pcap>` und `--audit-log <datei.txt>` sowie `Lvl:0..3`, `[LATE-ENC]` und `[IV-REUSE]` in der Geräteliste.
- `CMakeLists.txt` — Bindet `src/dect_audit.c` und `src/dect_pcap.c` in `dedective_core` und `test_dsc_dsaa` ein.
- `test_dsc_dsaa.c` — Ergänzt Test 10 für `dect_audit` und `dect_pcap`.

## Einbau (auf `v11`)
1. `CMakeLists.txt` ins Projekt-Root kopieren.
2. Alle `.h`, `.c` und `.cpp`-Dateien in `src/` ablegen (bestehende `v11`-Dateien überschreiben).
3. Neu bauen und testen:
   ```bash
   cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
   cmake --build build -j
   ./build/test_dsc_dsaa
   ```

## Beispielaufruf
```bash
./build/dedective -e --pcap capture.pcap --audit-log audit.txt
```
