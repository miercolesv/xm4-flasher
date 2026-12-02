# xm4-flasher

Builds a voice-guidance pack with your own sounds and installs it on a Sony WH-1000XM4 (firmware 2.5.0) from a Linux computer, without the Sony app, iPhone or proxy.

> Status: **works on real hardware.** On 2 Dec 2026 it installed the Swedish-slot chime pack on a WH-1000XM4 (fw 2.5.0) from Debian (BlueZ, bleak), in about 95 s, and the headphones came back with the chimes.

## How it works

The Sony app installs voice packs over Bluetooth LE, using Airoha RACE commands written to the characteristic with value handle 0x53, with answers on 0x55. The iPhone had the GATT table cached, so the captures only show handles; a `--list-gatt` run on the headset (fw 2.5.0) shows them in service `dc405470-a351-4a59-97d8-2e2e3b207fbb` (write `bfd869fa-a3f2-4c2f-bcff-3eb1ec80cead`, notify `2a6b6575-faf6-418c-923f-ccd63a56d955`, CCCD 0x56). The installer still finds them by handle. `xm4_voice_install.py` sends the same commands in the same order. Its generated commands match the app's byte for byte for all three captured installs: the working Swedish chime pack (1,155 commands), the earlier failed one (1,168), and a stock French pack (3,564, including one block re-erase).

| Step | RACE id | Payload |
|---|---|---|
| Hello, partition queries | 0x0a00, 0x020d, 0x1c00, 0x1c04 | head 0x05 |
| Start FOTA | 0x1c08, 0x1c1c, 0x020d, 0x1c00 | head 0x15 from here |
| Erase | 0x0433 | `01 00` + addr u32 LE (0x510000) + size u32 LE (pack size rounded up to 4 KB) |
| Prepare | 0x1c0a, 0x0430, 0x1c06 | |
| Re-erase missed blocks | 0x0404 | `01` + len u32 (0x1000) + addr u32, one per block the erase reply's bitmap marks as not erased |
| | 0x1c06 ×2 | |
| Page writes | 0x0402 | `01 01` + CRC-8 + addr u32 LE + 256 data bytes; all-0xFF pages skipped; 3 in flight |
| Finish, apply, restart | 0x1c01, 0x1c06, 0x1c02 | |

- Erase reply (0x0433 indication): status, `01 00`, addr, size, bitmap length u16, then one bit per 4 KB block, most significant bit first; a clear bit means not erased. In the French capture block 73 (0x559000) was clear and the app erased it with 0x0404 before writing.
- Page CRC: CRC-8, poly 0x31, init 0, input not reflected, output bit-reversed, over the 256 data bytes. Checked against all 5,829 pages in three captures.
- The app concatenates 3 page frames (269 bytes each) and sends them as 239-byte ATT writes (MTU 242).
- The language is set by the pack itself, not by a command. But the Sony-protocol message `44 01 02 00` (COMMAND_2, over Classic RFCOMM) **must** be sent before the transfer: without it the headset accepts every page, then discards the pack at restart and stays on English (tested). The app also sends `44 01 02 01` after reconnecting; that one is not needed.
- The app does not pair or encrypt the LE link it uses for this.

## Safety limits

- Only the 14 RACE command IDs the app used are allowed. No flash reads, RAM access or other debug commands.
- Erase and writes must fall inside the voice partition the headset reports (0x510000). Packs over 0xdf000 bytes (the stock French pack, the largest seen installing with this sequence) are refused. Block re-erases must be 4 KB aligned and inside the erased range.
- Any non-zero status stops the install before the apply/restart step. Running it again starts with a fresh erase.
- `--probe` sends a single read-only partition query.

## Usage (Linux, BlueZ)

Reinstall from a fresh clone, in one command (builds the pack, then installs it):

```bash
python3 -I xm4_voice_install.py --build stock/VP_swedish_UPG_03.bin chimes.json --le-address XX:XX:XX:XX:XX:XX
```

Or install a ready pack, and the read-only checks first:

```bash
pip install -r requirements.txt                                # bleak, cryptography
python3 -I xm4_voice_install.py patched.bin --dry-run          # print the plan, no Bluetooth
python3 -I xm4_voice_install.py --scan                         # find the headset's LE address
python3 -I xm4_voice_install.py --le-address XX:XX:XX:XX:XX:XX --list-gatt
python3 -I xm4_voice_install.py --le-address XX:XX:XX:XX:XX:XX --probe
python3 -I xm4_voice_install.py patched.bin --le-address XX:XX:XX:XX:XX:XX
```

The headphones must be paired and connected over Bluetooth Classic on the same computer: the Sony-protocol step (`sony_mdr.py`) finds the Classic address (not the `LE_WH-1000XM4` identity), looks up the RFCOMM channel over SDP, and sends `44 01 02 00`. `--no-mdr` skips it, but then the pack is rejected at restart. Add `--debug` to print every RACE frame.

Keep the iPhone's Bluetooth off during the install. Saying "power off" at the end is normal: the restart still uses the old prompts, and the new ones play from the next boot.

## Building packs

`build_pack.py` puts your sounds into a stock language pack:

```bash
python3 -I build_pack.py build stock/VP_swedish_UPG_03.bin chimes.json patched.bin
python3 -I build_pack.py info patched.bin                  # language and slot sizes
python3 -I build_pack.py extract stock/VP_english_UPG_03.bin slots/   # every slot as MP3
python3 -I build_pack.py export patched.bin chimes.json    # refill sounds/ from a pack
```

- `chimes.json` maps the 35 voice slots to the 17 files in `sounds/`; the other slots keep the stock tones. To change a sound, replace its file (48 kHz mono MP3, about a second: `ffmpeg -i in.wav -ar 48000 -ac 1 -b:a 64k out.mp3`) and rebuild.
- Always build on a downloadable language's stock pack (Swedish here). The image's version field is the language ID and English (1) is the factory pack at 0x80000; English-based packs are discarded at restart, so the builder refuses them. Keep that language selected afterwards.
- Verified: building `stock/VP_swedish_UPG_03.bin` with `chimes.json` reproduces `patched.bin` byte for byte (sha256 `4aec333b…`), the pack that works on the headphones.

## Repository contents

| Path | What |
|---|---|
| `xm4_voice_install.py` | Installer (RACE over LE + the Sony-protocol step) |
| `build_pack.py`, `chimes.json` | Pack builder and the slot map |
| `sounds/` | The 17 sounds in the working pack (exported from it) |
| `stock/` | Sony's stock Swedish and English packs |
| `patched.bin` | The working chime pack (Swedish base, 294,336 B, sha256 `4aec333b…`) |
| `captures/` | iPhone Bluetooth captures: working chime install, English-base failure, stock French control |

## Other scripts

| File | Purpose |
|---|---|
| `race_trace.py` | Summarise RACE traffic in a BTSnoop capture (PacketLogger, Android, btmon); `--compare` two captures; refuses captures damaged by a text conversion |
| `tools/rebuild_pack.py` | Rebuild the exact pack an install wrote, from a capture |
| `tools/phases.py` | Group a `race_trace.py --json` dump into command phases |
| `tools/find_page_crc.py` | The search that found the page CRC |
| `sony_mdr.py` | Minimal Sony-protocol (MDR) client over RFCOMM |
| `tests/` | 41 tests: simulated headset, protocol framing, synthetic packs |


Run the tests with `pip install pytest && python3 -m pytest`.
