# Razer Kiyo Pro Firmware Analysis

## Device
- USB ID: 1532:0e05
- Firmware version: 1.5.0.1 (bcdDevice 8.21)
- SoC: Sigmastar SAV630D (ARM Cortex-A53, vision ISP)
- Camera module vendor: AIT (Alpha Imaging Technology → MStar → SigmaStar → MediaTek)
- Image sensor: Sony IMX327 (2MP, 1/2.8", starlight)
- SPI flash: Winbond W25N01GVZEIG (1Gbit / 128MB SPI NAND)
- Teardown: https://www.downtowndougbrown.com/2024/12/how-webcams-with-focus-control-work-razer-kiyo-pro-repair/

## The Bug

The firmware's USB descriptor table has a spec violation in the
SuperSpeed Endpoint Companion Descriptor for EP5 IN (interrupt):

- `wMaxPacketSize = 64` (correct)
- `wBytesPerInterval = 8` (WRONG — should be 64)

This causes the xHCI host controller to allocate insufficient bandwidth
for the endpoint, leading to spurious completion events and eventual
host controller death.

## UVC Extension Unit Protocol

The camera has two UVC Extension Units on interface 0:

| Unit | GUID | Controls | Purpose |
|------|------|----------|---------|
| XU2 | `{2c49d16a-32b8-4485-3ea8-643a152362f2}` | 6 (selectors 1-6) | Standard camera controls |
| XU6 | `{23e49ed0-1178-4f31-ae52-d2fb8a8d3b48}` | 15 (selectors 1-15) | AIT firmware/system control |

### XU6 Known Selectors

Reverse-engineered from `AitUVCExtApi.dll` (radare2 disassembly of exported
functions and the core KsProperty wrappers `fcn.1000a270` (SET_CUR, flag
`0x10000002`) and `fcn.1000a500` (GET_CUR, flag `0x10000001`)):

| Selector | Direction | Size | Purpose |
|----------|-----------|------|---------|
| 1 | SET_CUR | 8 | Command channel (send commands to firmware) |
| 2 | GET_CUR | 8 | Response channel (read firmware replies) |
| 3 | SET+GET* | 32 | Firmware data transfer (32-byte chunks) |
| 4 | SET+GET | 8 | System commands (ROM boot, fw size, completion) |
| 5 | GET_CUR | 8 | Status register (fw update ack, burn progress) |
| 10 | GET_CUR | 32 | ISP codename — returns ASCII "PYTHON_V2B" |
| 14 | SET_CUR | 16 | Mode/resolution reset |

\* Sel=3 is marked **GET-only** in the UVC descriptor but the DLL sends
SET_CUR to it during firmware updates. The Windows UVC minidriver ignores
descriptor capabilities. On Linux, raw USB control transfers (bypassing
uvcvideo) are required for SET_CUR on sel=3.

### XU6 Sel=5 Status Register

Sel=5 is the firmware's status/acknowledgment register (8 bytes, GET_CUR).

**Status byte meanings** (confirmed via DLL disassembly of `AITAPI_UpdateFW_842x`
at VA 0x10003f2c: `cmp al, 0x82; je success_path`):

| Context | Byte[0] | Meaning |
|---------|---------|---------|
| After sel=4 size write | `0x00` | Ready for data transfer |
| After sel=4 size write | non-zero | Error — device not ready |
| During burn (sel=5 poll) | `0x00` | Still processing (DLL waits 100ms × 10 retries) |
| During burn (sel=5 poll) | `0x81` | Intermediate — data received, burn in progress |
| During burn (sel=5 poll) | `0x82` | **Burn complete** (SPI NAND write finished) |
| Idle state | `0x80` | Idle (observed in hardware testing) |
| After sel=4 command | `0x00` | Command acknowledged/processing |

**Important:** The DLL polls in a loop (`Sleep(30)` per iteration) until
byte[0] == 0x82. Status 0x81 is an intermediate "burning in progress" state,
NOT completion. Earlier versions of kiyo-flash.py incorrectly treated 0x81 as
success and 0x82 as error — this was backwards.

In hardware testing, firmware flash reaches 0x82 after ~14 polls (~420ms).
IQ calibration file never reaches 0x82 (stuck at 0x81 indefinitely — see
Normal-Mode Flash Status below).

### Firmware Version Query

Send `{0xC0, 0x03, 0x01}` to XU6 selector 1 (SET_CUR, 8 bytes, pad with
zeros), then read XU6 selector 2 (GET_CUR, 8 bytes). Response bytes [0:4]
contain the version as four single-byte fields: `[major_lo, major_hi,
minor_lo, minor_hi]`. For firmware 1.5.0.1, response is `[0x01, 0x00, 0x05,
0x01]` → version 0.1.5.1 → display as 1.5.0.1.

Verified working on Linux via `UVCIOC_CTRL_QUERY` ioctl.

### ResetToRomBoot Protocol

Reverse-engineered from three exported functions in `AitUVCExtApi.dll`:

```
AITAPI_ResetToRomboot      @ RVA 0x6680 (VA 0x10007280) — full sequence
AITAPI_ResetToRomboot_MMP8 @ RVA 0x6730 (VA 0x10007330) — step 1 only
AITAPI_ResetToRomboot_MMP16@ RVA 0x67b0 (VA 0x100073b0) — step 3 only
```

All three use `fcn.1000a270` (VA 0x1000a270, 120+ xrefs), a DirectShow
KsProperty wrapper that sends UVC SET_CUR via `IKsControl::KsProperty`
with `KSPROPERTY_TYPE_SET | KSPROPERTY_TYPE_TOPOLOGY` (0x10000002).

**Full sequence** (`AITAPI_ResetToRomboot`):

1. **XU6 selector 4, SET_CUR, 8 bytes:** `[0x16, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]`
   - Command byte `0x16` (22 decimal) = "enter ROM boot" opcode
   - The MMP8 variant sends only this step
2. **Sleep 500ms** — device needs time to process shutdown
3. **XU6 selector 14, SET_CUR, 16 bytes:** `[0xFF, 0x03, 0x00, ...zeros]`
   - Word `0x03FF` (1023) at offset 0 = mode/resolution reset trigger
   - The MMP16 variant sends only this step

After the full sequence, the device disconnects from USB and re-enumerates
with VID/PID `114D:8200` (Alpha Imaging Technology / Sigmastar mask ROM).
The new device presents as SCSI mass storage with vendor ID "GCREADER".

**Linux implementation:** Use `UVCIOC_CTRL_QUERY` ioctl on `/dev/videoN`
with `unit=6, selector=4|14, query=UVC_SET_CUR (0x01)`. See `kiyo-flash.py`
`cmd_enter_romboot()` for the implementation.

### Normal-Mode Firmware Update Protocol

Reverse-engineered from `AITAPI_UpdateFW_842x` (VA `0x10003dd0`) and
`AITAPI_WriteFWData` (VA `0x10004850`) in `AitUVCExtApi.dll`. The call chain:

```
C# UpdateDevFW(handle, fwdata, len)
  → AITDLL.dll UpdateDeviceFlash(handle, fwdata, len)     @ 0x1005f7fa
    → AitUVCExtApi.dll AITAPI_UpdateFW_842x(ctx, data, len, cb, NULL, 0)  @ 0x10003dd0
      → AITAPI_WriteFWData(ctx, data, len, cb, NULL)      @ 0x10004850
```

All transfers target XU6 GUID `{23e49ed0-1178-4f31-ae52-d2fb8a8d3b48}`.

**Phase 1 — Size handshake:**

1. **SET_CUR XU6 sel=4** (8 bytes): command header + firmware size
   ```
   data[0..3] = command_code as LE u32
   data[4..7] = fw_length as LE u32
   ```

   Command codes differ per partition (confirmed via DLL disassembly):

   | DLL Function | Phase 1 cmd | Phase 3 cmd | Target |
   |-------------|-------------|-------------|--------|
   | `AITAPI_UpdateFW_842x` | `0x00030001` | `0x00030101` | Firmware partition |
   | `AITAPI_UpdateCaliData` | `0x05030001` | `0x05030101` | IQ calibration partition |
   | `AITAPI_UpdateFlash` | `0x00000001` | `0x00000101` | Generic flash |
   | `AITUVCEXT_UpdateFW_with_progressEx` | `0x01000001` | `0x01000101` | Extended variant |

   Firmware command confirmed via stack trace at VA 0x10003e70 (`mov dword
   [esp+0x2c], 0x30001`). IQ calibration command confirmed at VA 0x10004026
   (`mov dword [var_28h], 0x5030001`).

2. **GET_CUR XU6 sel=5** (8 bytes): read acknowledgment
   ```
   byte[0] == 0x00 → device ready for data
   byte[0] != 0x00 → error ("Firmware burning error")
   ```
   DLL RVA: `0x10003e9c` → `fcn.1000a500` (GET_CUR wrapper)

**Phase 2 — Data transfer (sel=3, 32-byte chunks):**

3. **GET_CUR XU6 sel=3** (32 bytes): initial handshake read
   DLL RVA: `0x100048db` → `fcn.1000a500`

4. **Sleep 300ms** (`Sleep(0x12c)` at `0x100048e0`)

5. **Loop: SET_CUR XU6 sel=3** (32 bytes): send firmware data
   ```
   - Zero-pad a 32-byte buffer
   - Copy min(remaining, 32) bytes from firmware
   - SET_CUR XU6 sel=3 with the 32-byte buffer
   - If HRESULT < 0 → "Send data error" (MessageBox)
   - For a 2,065,648-byte firmware: 64,552 USB control transfers
   ```
   DLL RVA: `0x10004941` → `fcn.1000a270` (SET_CUR wrapper)

**Phase 3 — Completion:**

6. **SET_CUR XU6 sel=4** (8 bytes): completion signal
   ```
   data[0..3] = phase3_command_code as LE u32
   data[4..7] = 0x00000000
   ```
   The Phase 3 command code is derived from Phase 1 by setting byte[1] to
   0x01: firmware `0x00030001` → `0x00030101`, IQ `0x05030001` → `0x05030101`.
   DLL RVA: `0x10003ee8` → `fcn.1000a270`

7. **Poll GET_CUR XU6 sel=5** (8 bytes) every 30ms:
   ```
   byte[0] == 0x82 → burn complete, SPI NAND write finished (SUCCESS)
   byte[0] == 0x81 → intermediate, data received, burn in progress (keep polling)
   byte[0] == 0x00 → still processing (DLL waits 100ms × 10 retries, then continues polling)
   ```
   DLL RVA: `0x10003f23` → `fcn.1000a500` (in a loop with `Sleep(30)`)

   The DLL's success condition is `cmp al, 0x82; je success_path` at VA
   0x10003f2c. It loops until byte[0] == 0x82 or timeout.

**Phase 4 — Device reset (DevReset):**

8. **Device reset** — full ResetToRomBoot sequence:
   ```
   Step 1: SET_CUR XU6 sel=4 (8 bytes): [0x16, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
   Step 2: Sleep 500ms
   Step 3: SET_CUR XU6 sel=14 (16 bytes): [0xFF, 0x03, 0x00, ...zeros]
   ```
   The Windows updater uses `AITDLL.dll DevReset` @ VA `0x1006e2d0` which
   sends only the bare 0x16 command (step 1). However, the full
   `AITAPI_ResetToRomboot` sequence (steps 1-3) is needed — the bare 0x16
   is accepted silently but does not trigger a device reboot.

   **Testing note (2026-04-11):** Even with the full ResetToRomBoot sequence,
   the device does not actually reboot or enter ROM boot mode (114D:8200).
   Both the UVC ioctl path (`/dev/videoN`) and raw USB control transfer path
   (`/dev/bus/usb/`) were tested. The commands are accepted without error but
   have no observable effect. Razer may have disabled soft ROM boot entry in
   production firmware.

**Key constraint:** Sel=3 is marked GET-only in the UVC descriptor. The
Windows UVC minidriver ignores this and sends SET_CUR anyway. On Linux,
`kiyo-flash.py` uses raw USB control transfers via `USBDEVFS_CONTROL`
ioctl on `/dev/bus/usb/BBB/DDD`, detaching uvcvideo first to claim the
interface.

**Estimated flash time:** 64,552 chunks × ~1ms per USB control transfer
≈ 65 seconds for the data phase. Plus handshake + burn time.

## SPI NAND Readback via FSP/RIU (Normal Mode, Verified)

`kiyo-spinand-dump.py` dumps the Winbond W25N01GVZEIG SPI NAND main data area
through normal-mode UVC XU6, without ROM boot, U-Boot, or opening the camera.
It detaches `uvcvideo`, claims interface 0, and talks raw USB control
transfers. On clean exit it reattaches `uvcvideo` (if it was attached).

### RIU command channel

XU6 selector 1 opcode `0x0a` is an ISP RIU 16-bit register read/write handler.
The same TBB subcommand table (`04 1f 34 38 3a 67 82 9b`) is present in both
old v1.05 and new v1.5.0.1:

| Subcmd | Behavior |
|---|---|
| 0 | 8-bit RIU read (`addr = 0x1f000000 + bank<<9 + off<<1`) |
| 1 | 8-bit RIU write (value in command byte 5) |
| 2, 3 | log-only / no response change |
| 4 | 128-byte 8-bit bank scan (stride 2, returns last byte) |
| 5 | 16-bit RIU read (`addr = 0x1f000000 + bank<<9 + off<<2`) |
| 6 | 16-bit RIU write (value LE in command bytes 5..6) |
| 7 | 128-word 16-bit bank scan (stride 4, returns last word) |

Only subcommands 0/5 (reads) and 1/6 (writes) are targeted; 4/7 scan whole
register banks and **can wedge the camera** because they touch PM/clock/FSP
windows with read side effects. Command bytes are:
`[0x0a, subcmd, bank_lo, bank_hi, off, val_lo, val_hi, 0]` where
`bank = (addr - 0x1f000000) >> 9` and `off = (addr & 0x1ff) >> 2` (16-bit).

### FSP SPI NAND controller

The firmware's flash-driver code selects the FSP/QSPI base from CHIPTOP
register `0x1f203d20`:

- `(value & 0x30) != 0` → FSP base `0x1f201a00`, QSPI base `0x1f201c00`
- `(value & 0x30) == 0` → FSP base `0x1f002c00`, QSPI base `0x1f002e00`

Relevant FSP register byte offsets from the selected base:

| Offset | Register |
|---|---|
| `0x180` | WRITE_BUFF (2 bytes per 4-byte slot, slots at `+0,+4,+8,...`) |
| `0x194` | READ_BUFF (2 bytes per slot, 5 slots = 10 bytes max) |
| `0x1a8` | WRITE_SIZE |
| `0x1ac` | READ_SIZE |
| `0x1b0` | CTRL (`7` = ENABLE\|RESET\|INT) |
| `0x1b4` | TRIGGER (`1`) |
| `0x1b8` | DONE (bit0 done, bit1 AUTOCHECK_ERROR) |
| `0x1bc` | CLEAR_DONE (`1`) |
| `0x1d4` | CTRL2 |
| `0x1d8` | CTRL4 |

The dump path only issues read-only SPI NAND commands:

1. `0x13` PGRD + 3-byte page address (`WRITE_SIZE=4`, `READ_SIZE=0`) to load a
   page into the NAND cache.
2. Poll `0x0F 0xC0` Get Feature (`WRITE_SIZE=2`, `READ_SIZE=1`) until status
   bit0 (OIP) clears.
3. `0x03` Read From Cache + 2-byte column address + dummy `0x00`
   (`WRITE_SIZE=4`, `READ_SIZE<=10`), read the returned bytes from FSP
   `READ_BUFF`, clear DONE, and advance the column address.

Before every `TRIGGER`, the script reads back the command byte from
`WRITE_BUFF` and verifies it is one of `0x03`, `0x0F`, `0x13`; PGRD and Get
Feature setups are read back and checked in full. No program/erase/write
command is ever constructed.

### Usage

```bash
# Full 128 MiB main data area (65536 pages × 2048 bytes) — ~5 hours at ~7.3 KiB/s
python3 kiyo-spinand-dump.py -o kiyo-spinand-128mb.bin

# Complete raw NAND dump including the 64-byte OOB/spare area:
# 2112 bytes/page (2048 data + 64 OOB), 132 MiB total — ~5h10m
python3 kiyo-spinand-dump.py --oob -o kiyo-spinand-full-raw.bin

# OOB/spare area only: 64 bytes/page, 4 MiB total — ~15 minutes
python3 kiyo-spinand-dump.py --oob-only -o kiyo-spinand.oob

# Resume after interruption; power-cycle first if the camera wedged
python3 kiyo-spinand-dump.py --oob -o kiyo-spinand-full-raw.bin --resume

# Dump old v1.05 firmware partition (~4.6 minutes)
python3 kiyo-spinand-dump.py -o fw-v105-flash.bin --start 0xfc0000 --length 0x1f8370

# Also re-read the range and verify it matches (doubles the time)
python3 kiyo-spinand-dump.py -o fw-v105-flash.bin --start 0xfc0000 --length 0x1f8370 --verify
```

`--oob` writes the standard raw-page layout: each 2048-byte page is followed
by its 64-byte spare/OOB area, so the file is 2112 bytes per page and
138,412,032 bytes (132 MiB) for the full chip. `--start` and `--length` are
still expressed in main-area bytes and must be multiples of 2048 for
`--oob`/`--oob-only`. `--oob-only` writes only the 64-byte OOB area per page
(4,194,304 bytes for the full chip), useful for pairing with an existing
main-only dump. The spare area contains raw spare bytes as returned by the
NAND cache, including ECC/bad-block marker data; it is not ECC-corrected.

### Flash layout found on the test Kiyo Pro

- Pages 0–1: MSTAR flash metadata; page 0 starts with `MSTARSEMIUSFDCIS` and
  includes the Winbond JEDEC ID `EF AA 21`.
- Blocks 10–15: `IPL_` image; blocks 16–21: `IPLC` image.
- Blocks 22–23 and 25–26: `uImage` copies (magic `27 05 19 56`).
- Block 28: U-Boot environment (`baudrate=115200...`).
- Block 30: littlefs header/data.
- Block 126, page 8064, flash byte `0xfc0000`: **v1.05 firmware RTK image**.
  Stored without the 32-byte outer updater wrapper (IVT/RTK header at the
  start of the region), length `0x1f8370` bytes, MD5
  `553976899fb4d0aed4ee40daaea11843` — identical to bytes `[0x20:]` of the
  archived old `fwimage_v105.bin`. Two full independent dumps of this region
  produced the same MD5 and compared byte-for-byte identical.

A default (main-only) dump is 128 MiB and omits the 64-byte spare/OOB area of
each page; use `--oob` for the complete 132 MiB raw-page dump or `--oob-only`
for just the 4 MiB spare area.

## Location in Firmware Binary

Found in `DeviceUpdater.resources` (11.5MB .NET resource bundle
containing the firmware image) from both:
- Official: `RazerKiyoPro_0E05_FirmwareUpdater_v1.5.0.1_r1.exe`
- Community: `ProbablyXS/razer-kiyo-pro-firmware-updater-fix`

### Exact offset

```
Offset    Byte   Field
────────────────────────────────────────
0xa18452: 07     bLength (Endpoint Descriptor)
0xa18453: 05     bDescriptorType (Endpoint)
0xa18454: 85     bEndpointAddress (EP5 IN)
0xa18455: 03     bmAttributes (Interrupt)
0xa18456: 40 00  wMaxPacketSize (64)
0xa18458: 08     bInterval

0xa18459: 06     bLength (SS EP Companion)
0xa1845a: 30     bDescriptorType (0x30)
0xa1845b: 00     bMaxBurst
0xa1845c: 00     bmAttributes
0xa1845d: 08 00  wBytesPerInterval = 8  ← BUG
          ^^
          0x08 should be 0x40 (64)
```

### In raw firmware image (fwimage.bin)

The firmware extracted from the .NET ResourceSet is a 2,065,648-byte
image. The EP5 IN descriptor appears at a different offset here:

```
Offset     Byte   Field
────────────────────────────────────────
0x1F56FF:  07     bLength (Endpoint Descriptor)
0x1F5700:  05     bDescriptorType (Endpoint)
0x1F5701:  85     bEndpointAddress (EP5 IN)
0x1F5702:  03     bmAttributes (Interrupt)
0x1F5703:  40 00  wMaxPacketSize (64)
0x1F5705:  08     bInterval

0x1F5706:  06     bLength (SS EP Companion)
0x1F5707:  30     bDescriptorType (0x30)
0x1F5708:  00     bMaxBurst
0x1F5709:  00     bmAttributes
0x1F570A:  08 00  wBytesPerInterval = 8  ← BUG
           ^^
           0x08 should be 0x40 (64)
```

### Firmware header analysis

```
Offset  Value      Meaning
──────────────────────────────────
0x00:   12 04 00 EA  ARM branch instruction (vector table)
        ...
0x10:   F0 85 1F 00  Payload size: 0x1F85F0 (2,065,904 bytes)
0x18:   A1 36 00 00  Unknown field 0x36A1 — NOT a standard checksum
```

The field at offset 0x18 (`0x36A1`) was exhaustively tested against CRC16
(AIT polynomial 0x8005), CRC32, CRC-CCITT (0x1021), byte sum, and word
sum over multiple ranges. No match. Likely not a standard checksum, or
computed over an unknown subset of the image.

### To fix

Change byte at offset `0x1F570A` in fwimage.bin (or `0xa1845d` in the
.NET ResourceSet) from `0x08` to `0x40`.

**Current status (2026-04-11):** A patched firmware image has been created
and verified (byte at 0x1F570A changed from 0x08 to 0x40). However, after
6+ flash attempts via the normal-mode UVC XU protocol, the firmware does
not persist to SPI NAND. The device accepts data and reports burn-complete
(0x82) but reverts to stock after power cycle. Soft ROM boot entry is also
locked out. Possible paths forward:

1. **Hardware ROM boot** — open the camera and ground the Sigmastar SAV630D
   boot pin to force mask ROM boot at power-on, then use the SCSI flash path
2. **Windows VM** — run the official Razer updater with USB passthrough to
   confirm whether the official tool can flash (would isolate whether the
   issue is our protocol or a device-level write lock)
3. **Accept kernel patches** — patches 2-3 (CTRL_THROTTLE) mitigate the
   bug at the kernel level without needing a firmware fix

**Recovery path**: If the flash fails but the mask ROM is intact, the
device should fall into ROM boot mode (114D:8200) on next power cycle,
allowing reflash of the original firmware via the SCSI protocol.

## Firmware Updater Components

The updater uses UVC Extension Unit commands over USB control transfers:
- `AitUVCExtApi.dll` — UVC extension API (talks to camera)
- `FWUpdaterDLL.dll` — firmware update protocol + Windows service management
- `AITDLL.dll` — low-level camera communication (P/Invoke, Cdecl calling convention)
- `KiyoProCustomerFWU.exe` — .NET Framework 4.6.1 GUI wrapper (C#)
- `DeviceUpdater.resources` — .NET ResourceSet bundle containing firmware image

### Update Protocol (from ProbablyXS source analysis)

The updater is a C# Windows Forms app decompiled/reconstructed by ProbablyXS.
Full source at https://github.com/ProbablyXS/razer-kiyo-pro-firmware-updater-fix.

**Device communication via AITDLL.dll:**
- `AITOpenDev(VID, PID)` → opens USB device handle by vendor/product ID
- `AITGetFWVersion(handle, cmd[], ver[])` → queries firmware version via UVC XU
  - For 0E05 (Kiyo Pro): command bytes `{0xC0, 0x03, 0x01}`, returns 4-byte version
- `UpdateDeviceFlash(handle, fwdata[], len)` → writes firmware blob to device flash
- `GetDevUpdateProgress()` → polls progress percentage during flash
- `ResetToRomBoot(handle)` → forces device into bootloader (ROM boot) mode
- `DevReset(handle)` → issues device reset after update

**ROM boot mode:**
- Device re-enumerates with VID/PID `114D:8200` (Sigmastar native USB ID)
- `AITOpenROMDev()` → opens device in bootloader mode (no VID/PID needed)
- `LoadUpdaterv3FW(handle, mode, path)` → loads updater firmware
- `LoadDevFWAtROMBoot(handle, mode, EraseNextArea, path)` → flashes main firmware

**Firmware extraction from .resources:**
- `DeviceUpdater.resources` is a .NET `ResourceSet` with named entries
- Firmware stored in sectors: `Device1FWSector0`, `Device1FWSector1`, ... + `Device1FWFileSize`
- Updater firmware: `UpdaterFWSector0`, ... + `UpdaterFWFileSize`
- IQ file (optional): `IQFWSector0`, ... + `IQFWFileSize`
- For PID 0E05 (Kiyo Pro): firmware written as `fwimage` (no extension)
- Updater written as `updater.bin`

**CRC16 validation:** `Common.CRC16(byte[])` computes checksum for data integrity.

**Flash sequence (normal mode — what the official updater uses):**
1. Extract firmware sectors from ResourceSet to temp files
2. Open device via `AITOpenDev(0x1532, 0x0E05)`
3. Read firmware file into byte array
4. Call `UpdateDeviceFlash(handle, fwdata, len)` — returns 1 on success
   (internally: sel=4 size → sel=5 ack → sel=3 data loop → sel=4 done → sel=5 poll)
5. Poll `GetDevUpdateProgress()` for progress percentage
6. Issue `DevReset()` after completion
7. If IQ file update needed: repeat steps 2-6 for IQ firmware
8. Verify new firmware version matches target
9. Delete temp files (`fwimage`, `updater.bin`, `iqfile.lfs`)

**ROM boot fallback** (only if device is bricked / `AITOpenDev()` fails):
1. `ResetToRomBoot()` → device re-enumerates as 114D:8200
2. `AITOpenROMDev()` → open bootloader device
3. `LoadUpdaterv3FW()` → load updater into RAM
4. `LoadDevFWAtROMBoot()` → flash firmware from bootloader mode

### Linux Flash Tool (kiyo-flash.py)

`kiyo-flash.py` implements the complete firmware update protocol on Linux:

```bash
# Check device state
sudo python3 kiyo-flash.py probe

# Enter ROM boot mode (sends UVC XU commands to camera)
sudo python3 kiyo-flash.py enter-romboot

# Flash firmware via normal mode (recommended — no ROM boot needed)
sudo python3 kiyo-flash.py flash-normal --firmware patched-fwimage.bin --iqfile iqfile.lfs

# Flash firmware via ROM boot mode (for bricked devices)
sudo python3 kiyo-flash.py flash --updater updater.bin --firmware fwimage.bin

# Interactive u-boot shell (if device reaches u-boot state)
sudo python3 kiyo-flash.py uboot-shell

# Dump SPI flash (backup before flashing)
sudo python3 kiyo-flash.py dump-flash -o backup.bin
```

**Implementation:**
- **Normal-mode flash** (`flash-normal`): Raw USB control transfers via
  `USBDEVFS_CONTROL` ioctl, detaches uvcvideo driver, sends 32-byte chunks
  through XU6 sel=3. Two-stage protocol: Stage 1 flashes main firmware,
  DevReset reboots device, Stage 2 flashes IQ calibration data (required —
  `UpdateIQFile=1` in .NET ResourceSet), second DevReset activates.
  Each stage: sel=4 (size) → sel=5 (ack) → sel=3 (data) → sel=4 (done)
  → sel=5 (poll) → sleep 1s → close → fresh open → DevReset.
- **ROM boot entry** (`enter-romboot`): `UVCIOC_CTRL_QUERY` ioctl sending
  XU6 commands
- **SCSI flash** (`flash`): `SG_IO` ioctl with vendor command `0xE8`,
  chunked via `DOWNLOAD_KEEP`/`DOWNLOAD_END` subcodes
- **Integrity:** MD5 verification via `UFU_LOADINFO` subcode
- **Shell access:** `UFU_RUN_CMD` subcode executes u-boot command strings

**Status (2026-04-11):**
- Normal-mode flash (`flash-normal`): **Does not persist firmware.** After
  6+ flash attempts with progressive bug fixes, the device accepts data
  and reports 0x82 (burn complete) for the firmware stage, but
  wBytesPerInterval remains 8 after every power cycle. The normal-mode UVC
  XU path appears to write to RAM only, not SPI NAND.
  Bugs found and fixed along the way:
  - Status byte semantics were backwards (0x82 = success, not error)
  - IQ file needs different command codes (0x05030001, not 0x00030001)
  - DevReset needs full ResetToRomBoot sequence (sel=4 + 500ms + sel=14)
  - Two-stage protocol required (firmware + IQ file, `UpdateIQFile=1`)
  - 1-second sleep after burn (matches DLL `Thread.Sleep(1000)`)
  - Fresh USB connection for DevReset (matches Windows updater behavior)
  Despite all fixes, IQ calibration stage never reaches 0x82 (stuck at
  0x81 indefinitely), and firmware stage 0x82 does not persist to flash.
- ROM boot entry (`enter-romboot`): **Does not work.** Commands are accepted
  but the device never transitions to ROM boot mode (114D:8200). Tested via
  both UVC ioctl and raw USB paths. Razer likely disabled soft ROM boot
  entry in production firmware.
- SCSI protocol (`flash`): Implemented based on DongshanPI/SigmaStar-USBDownloadTool
  and OpenIPC/u-boot-sigmastar source code. Untested — requires ROM boot
  mode which is currently inaccessible.
- **Remaining options and unexplored leads:**
  1. **Windows VM with USB passthrough** — run the official Razer updater
     against the real device to confirm whether the USB flash path works at
     all. win11 KVM VM is available with USB passthrough configured. This
     would definitively answer whether our protocol is wrong or the device
     rejects all USB flash attempts.
  2. **Hardware ROM boot** — open the camera, ground the Sigmastar SAV630D
     boot pin to force mask ROM boot at power-on, then flash via SCSI path.
  3. **Alternative DLL command codes** — only `AITAPI_UpdateFW_842x`
     (`0x00030001`) was tested. The DLL exports other flash functions with
     different Phase 1 command codes that may target different flash banks:
     - `AITAPI_UpdateFlash` uses `0x00000001` — possibly a raw flash write
     - `AITUVCEXT_UpdateFW_with_progressEx` uses `0x01000001` — unknown variant
     - `AITUVCEXT_UpdateFW_Vision` uses a 10-second fixed timeout instead
       of polling — may be the correct path for vision/camera SoCs
  4. **Trace `AITDLL.dll UpdateDeviceFlash`** — the .NET app calls through
     `AITDLL.dll` (VA `0x1005f7fa`) before reaching `AitUVCExtApi.dll`.
     AITDLL may have pre/post steps (version checks, flash unlock commands,
     bank selection) that we haven't analyzed. This is a separate DLL from
     AitUVCExtApi and may contain the missing piece.
  5. **Version/same-firmware check** — the device might reject writes when
     the incoming firmware matches the running version. We're flashing
     v1.5.0.1 over v1.5.0.1 (with one byte changed). A version header
     check could silently skip the NAND write.
  6. **Accept kernel patches** — patches 2-3 (CTRL_THROTTLE + device quirks)
     mitigate the bug at the kernel level and are already under review upstream.

**Risk:** ROM boot mode (114D:8200) provides a recovery path — the mask ROM
in the SoC presents a USB boot interface regardless of flash contents. Per
DEFCON 33 BadCam research, Sigmastar webcams generally lack firmware signature
verification, making reflash viable if the ROM boot pathway works.

## Firmware Extraction

The firmware is stored inside `DeviceUpdater.resources`, a .NET ResourceSet
(magic `0xBEEFCACE`) bundled in the updater executable. The ResourceSet
contains firmware split into 1024-byte sectors with named entries.

### Extracted images

| Entry pattern | Output file | Size | Content |
|---------------|-------------|------|---------|
| `Device1FWSector0..N` | `fwimage.bin` | 2,065,648 bytes | Main firmware (ARM, runs on SoC) |
| `UpdaterFWSector0..N` | `updater.bin` | 2,065,648 bytes | Identical to fwimage.bin |
| `IQFWSector0..N` | `iqfile.lfs` | 6,848,544 bytes | Image quality calibration data |

Note: `fwimage.bin` and `updater.bin` are byte-identical (MD5 match). This
suggests the Kiyo Pro uses a single firmware image for both the updater stage
and the main application, unlike dual-image SigmaStar designs.

The total firmware payload (fwimage + iqfile = ~8.9MB) fits within the 128MB
SPI NAND flash. The device likely has dual-bank partitions (RTOS_BACKUP +
RECOVERY) for fault tolerance during updates.

## ROM Boot Mode (SCSI Protocol)

When the SoC enters ROM boot mode (flash empty, corrupted, or forced via
ResetToRomBoot), it presents a USB mass storage device:

- **VID/PID:** `114D:8200` (Alpha Imaging Technology / Sigmastar native)
- **SCSI vendor:** "GCREADER"
- **Interface:** SCSI mass storage (Linux: `/dev/sgN`)

### SCSI Vendor Command 0xE8

All firmware operations use SCSI vendor command opcode `0xE8` with the
subcode in byte 1 of the 10-byte CDB:

| Subcode | Name | Direction | Payload | Purpose |
|---------|------|-----------|---------|---------|
| 0x01 | DOWNLOAD_KEEP | Host→Dev | Data chunk | Send data (more to follow) |
| 0x02 | GET_RESULT | Dev→Host | 4 bytes | Read status: `[0x0D, errcode, 0, 0]` |
| 0x03 | GET_STATE | Dev→Host | 4 bytes | Query device state (ROM/Updater/U-Boot) |
| 0x04 | DOWNLOAD_END | Host→Dev | Data chunk | Send final data chunk |
| 0x05 | UFU_LOADINFO | Host→Dev | 24 bytes | Load address (4) + size (4) + MD5 (16) |
| 0x06 | UFU_RUN_CMD | Host→Dev | String | Execute u-boot command (null-terminated) |

CDB format: `[0xE8, subcode, 0, 0, 0, 0, len_b3, len_b2, len_b1, len_b0]`

Error codes (from GET_RESULT byte 1):
- `0x00` = success
- `0x01` = MD5 verification failed
- `0x02` = invalid parameter
- `0x03` = runcmd failed
- `0x04` = image format error

### Flash sequence

1. Device is in ROM boot state (GCREADER, state=ROM)
2. Send `updater.bin` via DOWNLOAD_KEEP/DOWNLOAD_END (1KB chunks in ROM mode)
3. Device reboots into updater state (GCREADER, state=Updater)
4. Send LOADINFO: RAM address + firmware size + MD5 hash
5. Send `fwimage.bin` via DOWNLOAD_KEEP/DOWNLOAD_END (32KB chunks)
6. Device verifies MD5 and writes to SPI flash
7. Send `UFU_RUN_CMD("reset")` to reboot
8. (Optional) Repeat steps 4-7 for IQ file

### UFU_RUN_CMD (Interactive Shell)

Subcode 0x06 accepts any u-boot command string. This provides full
shell access to the device's u-boot environment, enabling:

- `sf probe 0` — initialize SPI flash
- `sf read <addr> <offset> <size>` — read flash to RAM
- `md.b <addr> <size>` — dump memory (hex)
- `printenv` — show u-boot environment variables
- `reset` — reboot device

This is the mechanism used by the SigmaStar USB Download Tool and
documented in the OpenIPC u-boot source (`f_firmware_update.c`).

## Sources

- Official updater: https://mysupport.razer.com/app/answers/detail/a_id/4582/
- Community fix: https://github.com/ProbablyXS/razer-kiyo-pro-firmware-updater-fix
- SigmaStar USB Download Tool: https://github.com/DongshanPI/SigmaStar-USBDownloadTool
- OpenIPC u-boot (f_firmware_update.c): https://github.com/OpenIPC/u-boot-sigmastar
- DEFCON 33 BadCam (CVE-2025-4371): https://github.com/HackingThings/LinuxInMyWebcam
- Eclypsium BadCam blog: https://eclypsium.com/blog/badcam-now-weaponizing-linux-webcams/
- Downtown Doug Brown teardown: https://www.downtowndougbrown.com/2024/12/how-webcams-with-focus-control-work-razer-kiyo-pro-repair/
- linux-chenxing.org (MStar/Sigmastar SoC): http://linux-chenxing.org/
- PSA Certified (SigmaStar SAV5xx/SAV6xx): https://products.psacertified.org/products/sigmastar-sav5xx-sav6xx-ssc37x-ssu939x-product-family
- SigmaStar USB/SD update docs: https://wx.comake.online/doc/ds82ff82j7jsd9-SSD220/customer/development/software/Px/en/sys/P3/usb%20update.html
- Sigmastar copyright string at firmware offset 0x73c5f
- AIT build path in DLLs: `D:\SampleSourceCode\0.AIT\SVN\CamAP_Windows\`
- Firmware build path: `/home/jack.zhou/dailyBuild/doRelease/Release_Build_20080603/`
