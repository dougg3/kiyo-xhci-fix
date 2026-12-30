#!/usr/bin/env python3
"""kiyo-spinand-dump.py — dump the SPI NAND flash of a Razer Kiyo Pro.

Works in normal UVC mode (1532:0e05), without opening the camera, entering
ROM boot mode, or touching U-Boot. It uses the firmware's UVC Extension Unit 6
selector 1 ISP command handler (opcode 0x0a, RIU access) to read/write the
SigmaStar SAV630D FSP SPI NAND controller registers, and issues only read-only
SPI NAND commands to the Winbond W25N01GVZEIG:

    0x13 PGRD  Page Read (loads a page into the NAND cache)
    0x0F GF    Get Feature (status / OIP busy polling)
    0x03 RFC   Read From Cache (reads bytes from the NAND cache)

No program/erase/write command is ever constructed or triggered. Before every
TRIGGER, the command byte in FSP WRITE_BUFF is read back and checked.

By default this dumps the entire 128 MiB main data area (65536 pages x
2048 bytes). Pass --oob for a complete raw-page dump (2048 main + 64 spare/OOB
bytes per page, 2112 bytes/page, 132 MiB total), or --oob-only to dump just
the 64-byte spare/OOB area (4 MiB total). Through this RIU path the read rate
is about 7.3 KiB/s, so a full 128 MiB main dump takes roughly 5 hours
(full main+OOB ~5h10m, OOB-only ~15 minutes). Use --start and --length to dump
a smaller page-aligned range, and --resume to continue after interruption.
The known v1.05 firmware partition starts at flash byte 0xfc0000 and is
0x1f8370 bytes long (about 4.6 minutes to dump).

While running, uvcvideo is detached from interface 0 and raw USB control
transfers are used. On a clean exit uvcvideo is reattached (if it was attached
when the script started). If a USB transfer fails (the camera may be wedged),
the driver is left detached; power-cycle the camera and rerun with --resume.
"""

import argparse
import ctypes
import errno
import fcntl
import glob
import hashlib
import os
import struct
import sys
import time

# Linux USBDEVFS ioctl numbers (x86_64)
USBDEVFS_CONTROL = 0xC0185500           # _IOWR('U', 0, usbdevfs_ctrltransfer)
USBDEVFS_CLAIMINTERFACE = 0x8004550F    # _IOR('U', 15, unsigned int)
USBDEVFS_RELEASEINTERFACE = 0x80045510  # _IOR('U', 16, unsigned int)
USBDEVFS_IOCTL = 0xC0105512             # _IOWR('U', 18, usbdevfs_ioctl)
USBDEVFS_DISCONNECT = 0x5516            # _IO('U', 22) sub-ioctl
USBDEVFS_CONNECT = 0x5517               # _IO('U', 23) sub-ioctl

# UVC class requests
UVC_SET_CUR = 0x01
UVC_GET_CUR = 0x81

# XU6 command/response selectors
XU6_UNIT = 6
XU6_SEL_CMD = 1
XU6_SEL_RESP = 2

# XU6 selector 1, opcode 0x0a (ISP RIU access) subcommands
RIU_SUB_READ16 = 0x05
RIU_SUB_WRITE16 = 0x06

# RIU address space
RIU_BASE = 0x1F000000
CHIPTOP_STRAP_REG = 0x1F203D20   # bits 0x30 select FSP/QSPI base
FSP_BASE_STRAPPED = 0x1F201A00   # when (strap & 0x30) != 0
FSP_BASE_DEFAULT = 0x1F002C00    # when (strap & 0x30) == 0

# FSP register byte offsets
OFF_WRITE_BUFF = 0x180
OFF_READ_BUFF = 0x194
OFF_WRITE_SIZE = 0x1A8
OFF_READ_SIZE = 0x1AC
OFF_CTRL = 0x1B0
OFF_TRIGGER = 0x1B4
OFF_DONE = 0x1B8
OFF_CLEAR_DONE = 0x1BC
OFF_CTRL2 = 0x1D4
OFF_CTRL4 = 0x1D8

# SPI NAND geometry (W25N01GVZEIG: 1 Gbit)
PAGE_SIZE = 2048
SPARE_SIZE = 64
RAW_PAGE_SIZE = PAGE_SIZE + SPARE_SIZE  # 2112 bytes: main + spare/OOB
FLASH_SIZE = 128 * 1024 * 1024          # 0x08000000 bytes main area
TOTAL_PAGES = FLASH_SIZE // PAGE_SIZE   # 65536

# Only these read-only SPI NAND opcodes may ever be placed in WRITE_BUFF
ALLOWED_NAND_OPCODES = frozenset((0x03, 0x0F, 0x13))

# ECC status bits in W25N01GV status register 0xC0
ECC_STATUS_BITFLIP = 0x10
ECC_STATUS_ERR = 0x20


class VerifyError(Exception):
    """Verification pass found a difference between dump and re-read."""


def find_kiyo():
    """Return (/dev/bus/usb/BBB/DDD, interface 0) for a Kiyo Pro, or (None, None)."""
    for dev_dir in sorted(glob.glob("/sys/bus/usb/devices/[0-9]*-[0-9]*")):
        try:
            vid = open(os.path.join(dev_dir, "idVendor")).read().strip()
            pid = open(os.path.join(dev_dir, "idProduct")).read().strip()
            if vid == "1532" and pid == "0e05":
                busnum = int(open(os.path.join(dev_dir, "busnum")).read().strip())
                devnum = int(open(os.path.join(dev_dir, "devnum")).read().strip())
                return f"/dev/bus/usb/{busnum:03d}/{devnum:03d}", 0
        except (OSError, ValueError):
            pass
    return None, None


class RawKiyo:
    """Raw UVC XU access to the Kiyo Pro, bypassing the uvcvideo driver."""

    def __init__(self, usb_path, interface=0, timeout_ms=2000):
        self.usb_path = usb_path
        self.interface = interface
        self.timeout_ms = timeout_ms
        self.detached = False
        self.closed = False
        self.fd = os.open(usb_path, os.O_RDWR)
        try:
            try:
                buf = struct.pack("@iiP", interface, USBDEVFS_DISCONNECT, 0)
                fcntl.ioctl(self.fd, USBDEVFS_IOCTL, buf)
                self.detached = True
            except OSError as e:
                if e.errno != errno.ENODATA:  # no driver attached
                    raise
            fcntl.ioctl(self.fd, USBDEVFS_CLAIMINTERFACE,
                        struct.pack("@I", interface))
        except Exception:
            if self.detached:
                try:
                    buf = struct.pack("@iiP", interface, USBDEVFS_CONNECT, 0)
                    fcntl.ioctl(self.fd, USBDEVFS_IOCTL, buf)
                except OSError:
                    pass
            os.close(self.fd)
            raise

    def _control(self, request_type, request, value, index, data):
        is_read = bool(request_type & 0x80)
        length = len(data)
        if is_read:
            data_buf = (ctypes.c_ubyte * length)()
        else:
            data_buf = (ctypes.c_ubyte * length)(*data)
        data_ptr = ctypes.cast(data_buf, ctypes.c_void_p).value
        ctrl_buf = struct.pack("@BBHHHIP", request_type, request, value,
                               index, length, self.timeout_ms, data_ptr)
        fcntl.ioctl(self.fd, USBDEVFS_CONTROL, ctrl_buf)
        if is_read:
            return bytes(data_buf)
        return None

    def send_cmd(self, data):
        """UVC SET_CUR XU6 selector 1 (8-byte command)."""
        if len(data) != 8:
            raise ValueError("XU6 command must be 8 bytes")
        self._control(0x21, UVC_SET_CUR, XU6_SEL_CMD << 8,
                      (XU6_UNIT << 8) | self.interface, data)

    def get_resp(self, size=8):
        """UVC GET_CUR XU6 selector 2 (response buffer)."""
        return self._control(0xA1, UVC_GET_CUR, XU6_SEL_RESP << 8,
                             (XU6_UNIT << 8) | self.interface, bytes(size))

    def close(self, reattach=True):
        if self.closed:
            return
        self.closed = True
        try:
            fcntl.ioctl(self.fd, USBDEVFS_RELEASEINTERFACE,
                        struct.pack("@I", self.interface))
        except OSError:
            pass
        if self.detached:
            if reattach:
                try:
                    buf = struct.pack("@iiP", self.interface,
                                      USBDEVFS_CONNECT, 0)
                    fcntl.ioctl(self.fd, USBDEVFS_IOCTL, buf)
                    print("  uvcvideo driver reattached", flush=True)
                except OSError as e:
                    print(f"  warning: could not reattach uvcvideo ({e}); "
                          f"replug or power-cycle the camera", flush=True)
            else:
                print("  note: uvcvideo left detached; replug or power-cycle "
                      "the camera to restore it", flush=True)
        os.close(self.fd)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        # If the camera may be wedged, do not attempt to rebind uvcvideo:
        # its probe would hang in USB control timeouts. Verification failures
        # are not USB failures, so it is safe to reattach in that case.
        reattach = (exc_type is None or
                    (isinstance(exc_type, type) and
                     issubclass(exc_type, VerifyError)))
        self.close(reattach=reattach)
        return False


class RIU:
    """UVC XU6 opcode 0x0a RIU 16-bit read/write helpers."""

    def __init__(self, kiyo):
        self.kiyo = kiyo

    @staticmethod
    def _encode(addr):
        rel = addr - RIU_BASE
        if rel < 0 or (rel & 3):
            raise ValueError(f"bad RIU address {addr:#x}")
        bank = rel >> 9
        off = (rel & 0x1FF) >> 2
        if bank >= 0x10000 or off >= 256:
            raise ValueError(f"bad RIU address {addr:#x}")
        return bank, off

    def read16(self, addr):
        bank, off = self._encode(addr)
        cmd = bytes([0x0A, RIU_SUB_READ16, bank & 0xFF, (bank >> 8) & 0xFF,
                     off, 0, 0, 0])
        self.kiyo.send_cmd(cmd)
        r = self.kiyo.get_resp(8)
        return r[2] | (r[3] << 8)

    def write16_checked(self, addr, val):
        """16-bit RIU write, verifying the handler's response echo."""
        if not 0 <= val <= 0xFFFF:
            raise ValueError(f"bad write value {val:#x}")
        bank, off = self._encode(addr)
        cmd = bytes([0x0A, RIU_SUB_WRITE16, bank & 0xFF, (bank >> 8) & 0xFF,
                     off, val & 0xFF, (val >> 8) & 0xFF, 0])
        self.kiyo.send_cmd(cmd)
        r = self.kiyo.get_resp(8)
        echoed = r[2] | (r[3] << 8)
        if echoed != val:
            raise RuntimeError(f"RIU write16 echo mismatch at {addr:#x}: "
                               f"sent {val:#04x}, echoed {echoed:#04x}")

    def write16_fast(self, addr, val):
        """16-bit RIU write without the trailing GET_CUR echo check."""
        if not 0 <= val <= 0xFFFF:
            raise ValueError(f"bad write value {val:#x}")
        bank, off = self._encode(addr)
        cmd = bytes([0x0A, RIU_SUB_WRITE16, bank & 0xFF, (bank >> 8) & 0xFF,
                     off, val & 0xFF, (val >> 8) & 0xFF, 0])
        self.kiyo.send_cmd(cmd)


class FSP:
    """Read-only SPI NAND access through the SigmaStar FSP controller."""

    def __init__(self, riu, fsp_base):
        self.riu = riu
        self.base = fsp_base
        self.r16 = riu.read16
        self.w16 = riu.write16_fast
        self.w16_checked = riu.write16_checked
        # FSP_CTRL: ENABLE_FSP(1) | RESET_FSP(2) | INT_FSP(4)
        self.w16_checked(self.base + OFF_CTRL, 7)
        self.w16_checked(self.base + OFF_CTRL2, 0)
        self.w16_checked(self.base + OFF_CTRL4, 0)
        if self.r16(self.base + OFF_DONE) & 1:
            self.clear_done()

    def clear_done(self):
        for _ in range(20):
            self.w16(self.base + OFF_CLEAR_DONE, 1)
            if not (self.r16(self.base + OFF_DONE) & 1):
                return
        raise RuntimeError("FSP DONE flag would not clear")

    def _trigger_wait(self):
        self.w16(self.base + OFF_TRIGGER, 1)
        for _ in range(2000):
            d = self.r16(self.base + OFF_DONE)
            if d & 1:
                if d & 2:
                    raise RuntimeError(f"FSP AUTOCHECK_ERROR set: {d:#06x}")
                return
            time.sleep(0.0002)
        raise RuntimeError("FSP DONE timeout")

    def _check_opcode(self, cmd):
        if not cmd or cmd[0] not in ALLOWED_NAND_OPCODES:
            raise RuntimeError(f"refusing non-read-only NAND opcode: "
                               f"{bytes(cmd[:1]).hex()}")
        if cmd[0] == 0x13:
            if len(cmd) != 4 or cmd[1] != 0:
                raise RuntimeError(f"bad PGRD command {bytes(cmd).hex()}")
        elif cmd[0] == 0x0F:
            if bytes(cmd) != b"\x0f\xc0":
                raise RuntimeError(f"bad Get Feature command {bytes(cmd).hex()}")
        elif cmd[0] == 0x03:
            if len(cmd) != 4 or cmd[3] != 0:
                raise RuntimeError(f"bad RFC command {bytes(cmd).hex()}")

    def _pgrd(self, page):
        if not 0 <= page <= 0xFFFF:
            raise ValueError(f"page out of range: {page}")
        cmd = bytes([0x13, (page >> 16) & 0xFF, (page >> 8) & 0xFF, page & 0xFF])
        self._check_opcode(cmd)
        w0 = cmd[0] | (cmd[1] << 8)
        w1 = cmd[2] | (cmd[3] << 8)
        self.w16(self.base + OFF_WRITE_BUFF, w0)
        self.w16(self.base + OFF_WRITE_BUFF + 4, w1)
        self.w16(self.base + OFF_WRITE_SIZE, 4)
        self.w16(self.base + OFF_READ_SIZE, 0)
        # Safety readback before TRIGGER
        rb0 = self.r16(self.base + OFF_WRITE_BUFF)
        rb1 = self.r16(self.base + OFF_WRITE_BUFF + 4)
        ws = self.r16(self.base + OFF_WRITE_SIZE)
        rs = self.r16(self.base + OFF_READ_SIZE)
        if rb0 != w0 or rb1 != w1 or ws != 4 or rs != 0:
            raise RuntimeError(f"PGRD setup verify failed: "
                               f"{rb0:#06x} {rb1:#06x} {ws} {rs}")
        if (rb0 & 0xFF) != 0x13:
            raise RuntimeError("PGRD command readback mismatch")
        self._trigger_wait()
        self.clear_done()

    def _get_feature_stat(self):
        cmd = bytes([0x0F, 0xC0])
        self._check_opcode(cmd)
        w0 = cmd[0] | (cmd[1] << 8)  # 0xc00f
        self.w16(self.base + OFF_WRITE_BUFF, w0)
        self.w16(self.base + OFF_WRITE_SIZE, 2)
        self.w16(self.base + OFF_READ_SIZE, 1)
        rb0 = self.r16(self.base + OFF_WRITE_BUFF)
        ws = self.r16(self.base + OFF_WRITE_SIZE)
        rs = self.r16(self.base + OFF_READ_SIZE)
        if rb0 != w0 or ws != 2 or rs != 1:
            raise RuntimeError(f"Get Feature setup verify failed: "
                               f"{rb0:#06x} {ws} {rs}")
        if (rb0 & 0xFF) != 0x0F:
            raise RuntimeError("Get Feature command readback mismatch")
        self._trigger_wait()
        val = self.r16(self.base + OFF_READ_BUFF) & 0xFF
        self.clear_done()
        return val

    def _wait_ready(self, max_polls=2000):
        for _ in range(max_polls):
            st = self._get_feature_stat()
            if not (st & 1):
                return st
            time.sleep(0.0002)
        raise RuntimeError("NAND stayed busy (OIP=1)")

    def _rfc_page_setup(self):
        self.w16(self.base + OFF_WRITE_SIZE, 4)
        self.w16(self.base + OFF_READ_SIZE, 10)
        ws = self.r16(self.base + OFF_WRITE_SIZE)
        rs = self.r16(self.base + OFF_READ_SIZE)
        if ws != 4 or rs != 10:
            raise RuntimeError(f"RFC page setup verify failed: ws={ws} rs={rs}")

    def _read_cache_into(self, addr, length, out, cur_rs, first):
        """Read a contiguous cache segment into out; return (cur_rs, first)."""
        while length > 0:
            n = min(10, length)
            if n != cur_rs:
                self.w16(self.base + OFF_READ_SIZE, n)
                cur_rs = n
            hi = (addr >> 8) & 0xFF
            lo = addr & 0xFF
            # RFC command + 2-byte column address + dummy byte 0x00
            w0 = 0x03 | (hi << 8)   # WRITE_BUFF bytes: 03 <col_hi>
            w1 = lo                 # WRITE_BUFF bytes: <col_lo> 00
            self.w16(self.base + OFF_WRITE_BUFF, w0)
            self.w16(self.base + OFF_WRITE_BUFF + 4, w1)
            # Safety readback before TRIGGER
            rb0 = self.r16(self.base + OFF_WRITE_BUFF)
            if rb0 != w0 or (rb0 & 0xFF) != 0x03:
                raise RuntimeError(f"RFC command verify failed: "
                                   f"{rb0:#06x} != {w0:#06x}")
            if first:
                rb1 = self.r16(self.base + OFF_WRITE_BUFF + 4)
                if rb1 != w1:
                    raise RuntimeError(f"RFC column verify failed: "
                                       f"{rb1:#06x} != {w1:#06x}")
                first = False
            self._trigger_wait()
            buf = bytearray()
            for i in range((n + 1) // 2):
                v = self.r16(self.base + OFF_READ_BUFF + 4 * i)
                buf.append(v & 0xFF)
                buf.append((v >> 8) & 0xFF)
            out += buf[:n]
            # Per-chunk DONE clear without readback; verified at page end.
            self.w16(self.base + OFF_CLEAR_DONE, 1)
            addr += n
            length -= n
        return cur_rs, first

    def read_page_partial(self, page, column, length):
        """Read bytes from one page.

        column 0..2047 is main data; column 2048..2111 is the 64-byte
        spare/OOB area. Returns (data, status_byte). Only read-only SPINAND
        opcodes are used.
        """
        if column < 0 or length <= 0 or column + length > RAW_PAGE_SIZE:
            raise ValueError("invalid page column/length")
        self._pgrd(page)
        status = self._wait_ready()
        self._rfc_page_setup()

        out = bytearray()
        cur_rs = 10
        first = True
        remaining = length
        col = column
        # Keep main data and spare reads on separate segments so an RFC chunk
        # never straddles the 2048-byte main/spare boundary.
        if col < PAGE_SIZE:
            main_len = min(remaining, PAGE_SIZE - col)
            cur_rs, first = self._read_cache_into(
                col, main_len, out, cur_rs, first)
            col += main_len
            remaining -= main_len
        if remaining:
            # Verify the column readback again for the spare segment.
            cur_rs, first = self._read_cache_into(
                col, remaining, out, cur_rs, True)
        self.clear_done()
        return bytes(out), status


def fmt_duration(seconds):
    seconds = int(max(0, seconds))
    return f"{seconds // 3600:02d}:{(seconds % 3600) // 60:02d}:{seconds % 60:02d}"


def md5_file(path):
    h = hashlib.md5()
    with open(path, "rb") as f:
        while True:
            b = f.read(1024 * 1024)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def dump_range(fsp, start, length, output, resume, force, progress_pages):
    end = start + length
    existing = os.path.getsize(output) if os.path.exists(output) else 0

    if resume and existing:
        if existing > length:
            raise RuntimeError(f"existing output {output} ({existing} bytes) "
                               f"is larger than requested range ({length} bytes)")
        if existing == length:
            print(f"  {output} already contains {length} bytes; nothing to dump")
            return 0, 0
        abs_off = start + existing
        mode = "ab"
        written = existing
        print(f"  resuming at file offset {existing} (flash {abs_off:#x})")
    else:
        if existing and not force:
            raise RuntimeError(f"output file {output} already exists; use "
                               f"--resume to continue it or --force to overwrite")
        abs_off = start
        mode = "wb"
        written = 0

    pages_read = 0
    ecc_corr = 0
    ecc_err = 0
    last_report = time.time()
    t0 = time.time()
    initial_written = written
    first_page = abs_off // PAGE_SIZE

    with open(output, mode, buffering=0) as f:
        while abs_off < end:
            page = abs_off // PAGE_SIZE
            col = abs_off % PAGE_SIZE
            n = min(PAGE_SIZE - col, end - abs_off)
            data, status = fsp.read_page_partial(page, col, n)
            f.write(data)
            written += n
            abs_off += n
            pages_read += 1
            if status & ECC_STATUS_ERR:
                ecc_err += 1
            elif status & ECC_STATUS_BITFLIP:
                ecc_corr += 1

            now = time.time()
            if (pages_read % progress_pages == 0) or abs_off >= end:
                done = written - initial_written
                elapsed = now - t0
                rate = done / elapsed if elapsed > 0 else 0
                pct = written * 100.0 / length if length else 100.0
                remaining = length - written
                eta = remaining / rate if rate > 0 else 0
                print(f"  {written}/{length} bytes ({pct:5.1f}%) "
                      f"page {page}/{first_page + (length + PAGE_SIZE - 1) // PAGE_SIZE - 1} "
                      f"rate {rate / 1024:.1f} KiB/s ETA {fmt_duration(eta)}",
                      flush=True)

    elapsed = time.time() - t0
    done = written - initial_written
    rate = done / elapsed if elapsed > 0 else 0
    print(f"  dump complete: {done} bytes in {fmt_duration(elapsed)} "
          f"({rate / 1024:.1f} KiB/s)")
    if ecc_corr or ecc_err:
        print(f"  ECC status: {ecc_corr} page(s) corrected bitflips, "
              f"{ecc_err} uncorrectable page read(s)")
    return pages_read, ecc_err


def verify_range(fsp, start, length, output, progress_pages):
    end = start + length
    if not os.path.exists(output):
        raise VerifyError(f"output file {output} not found")
    actual = os.path.getsize(output)
    if actual != length:
        raise VerifyError(f"output file size {actual} != requested range {length}")

    t0 = time.time()
    abs_off = start
    checked = 0
    pages_checked = 0
    ecc_corr = 0
    ecc_err = 0
    with open(output, "rb") as f:
        while abs_off < end:
            page = abs_off // PAGE_SIZE
            col = abs_off % PAGE_SIZE
            n = min(PAGE_SIZE - col, end - abs_off)
            data, status = fsp.read_page_partial(page, col, n)
            expected = f.read(n)
            if data != expected:
                diff = next((i for i in range(n) if data[i] != expected[i]), 0)
                raise VerifyError(
                    f"VERIFY MISMATCH at flash {abs_off + diff:#x} "
                    f"(file offset {abs_off - start + diff:#x}): "
                    f"read {data[diff:diff+16].hex()} != file "
                    f"{expected[diff:diff+16].hex()}")
            if status & ECC_STATUS_ERR:
                ecc_err += 1
            elif status & ECC_STATUS_BITFLIP:
                ecc_corr += 1
            abs_off += n
            checked += n
            pages_checked += 1
            if (pages_checked % progress_pages == 0) or abs_off >= end:
                elapsed = time.time() - t0
                rate = checked / elapsed if elapsed > 0 else 0
                pct = checked * 100.0 / length if length else 100.0
                print(f"  verify {checked}/{length} bytes ({pct:5.1f}%) "
                      f"rate {rate / 1024:.1f} KiB/s", flush=True)
    print(f"  VERIFY OK: {length} bytes match the second read")
    if ecc_corr or ecc_err:
        print(f"  ECC status: {ecc_corr} page(s) corrected bitflips, "
              f"{ecc_err} uncorrectable page read(s)")


def dump_raw_pages(fsp, start_page, num_pages, output, resume, force,
                   progress_pages, include_main):
    """Dump whole pages in either raw (main+OOB) or OOB-only form."""
    rec_size = RAW_PAGE_SIZE if include_main else SPARE_SIZE
    read_col = 0 if include_main else PAGE_SIZE
    read_len = RAW_PAGE_SIZE if include_main else SPARE_SIZE
    total_out = num_pages * rec_size
    existing = os.path.getsize(output) if os.path.exists(output) else 0

    if resume and existing:
        if existing > total_out:
            raise RuntimeError(f"existing output {output} ({existing} bytes) "
                               f"is larger than requested size ({total_out} bytes)")
        rem = existing % rec_size
        if rem:
            aligned = existing - rem
            print(f"  truncating incomplete trailing record ({rem} bytes) "
                  f"to page boundary")
            os.truncate(output, aligned)
            existing = aligned
        if existing == total_out:
            print(f"  {output} already contains {total_out} bytes; nothing to dump")
            return 0, 0
        pages_already = existing // rec_size
        page_start = start_page + pages_already
        pages_remaining = num_pages - pages_already
        mode = "ab"
        print(f"  resuming at page {page_start} "
              f"({pages_already}/{num_pages} pages)")
    else:
        if existing and not force:
            raise RuntimeError(f"output file {output} already exists; use "
                               f"--resume to continue it or --force to overwrite")
        pages_already = 0
        page_start = start_page
        pages_remaining = num_pages
        mode = "wb"

    t0 = time.time()
    pages_done = pages_already
    ecc_corr = 0
    ecc_err = 0
    last_page = start_page + num_pages - 1

    with open(output, mode, buffering=0) as f:
        for i in range(pages_remaining):
            page = page_start + i
            data, status = fsp.read_page_partial(page, read_col, read_len)
            f.write(data)
            pages_done += 1
            if status & ECC_STATUS_ERR:
                ecc_err += 1
            elif status & ECC_STATUS_BITFLIP:
                ecc_corr += 1

            if ((i + 1) % progress_pages == 0) or (i + 1 == pages_remaining):
                done_pages = pages_done - pages_already
                elapsed = time.time() - t0
                bytes_done = done_pages * rec_size
                rate = bytes_done / elapsed if elapsed > 0 else 0
                written = pages_done * rec_size
                pct = written * 100.0 / total_out if total_out else 100.0
                eta = (total_out - written) / rate if rate > 0 else 0
                print(f"  {written}/{total_out} bytes ({pct:5.1f}%) "
                      f"page {page}/{last_page} "
                      f"rate {rate / 1024:.1f} KiB/s ETA {fmt_duration(eta)}",
                      flush=True)

    elapsed = time.time() - t0
    done_pages = pages_done - pages_already
    bytes_done = done_pages * rec_size
    rate = bytes_done / elapsed if elapsed > 0 else 0
    print(f"  dump complete: {bytes_done} bytes in {fmt_duration(elapsed)} "
          f"({rate / 1024:.1f} KiB/s)")
    if ecc_corr or ecc_err:
        print(f"  ECC status: {ecc_corr} page(s) corrected bitflips, "
              f"{ecc_err} uncorrectable page read(s)")
    return pages_done, ecc_err


def verify_raw_pages(fsp, start_page, num_pages, output, progress_pages,
                     include_main):
    """Verify a raw-page or OOB-only dump by reading it again."""
    rec_size = RAW_PAGE_SIZE if include_main else SPARE_SIZE
    read_col = 0 if include_main else PAGE_SIZE
    read_len = RAW_PAGE_SIZE if include_main else SPARE_SIZE
    total_out = num_pages * rec_size
    if not os.path.exists(output):
        raise VerifyError(f"output file {output} not found")
    actual = os.path.getsize(output)
    if actual != total_out:
        raise VerifyError(f"output file size {actual} != requested size {total_out}")

    t0 = time.time()
    pages_checked = 0
    ecc_corr = 0
    ecc_err = 0
    last_page = start_page + num_pages - 1
    with open(output, "rb") as f:
        for i in range(num_pages):
            page = start_page + i
            data, status = fsp.read_page_partial(page, read_col, read_len)
            expected = f.read(rec_size)
            if data != expected:
                diff = next((j for j in range(rec_size)
                             if data[j] != expected[j]), 0)
                if include_main and diff < PAGE_SIZE:
                    where = f"page {page} main[{diff:#x}]"
                elif include_main:
                    where = f"page {page} oob[{diff - PAGE_SIZE:#x}]"
                else:
                    where = f"page {page} oob[{diff:#x}]"
                raise VerifyError(
                    f"VERIFY MISMATCH at {where}: read "
                    f"{data[diff:diff+16].hex()} != file "
                    f"{expected[diff:diff+16].hex()}")
            if status & ECC_STATUS_ERR:
                ecc_err += 1
            elif status & ECC_STATUS_BITFLIP:
                ecc_corr += 1
            pages_checked += 1
            if ((i + 1) % progress_pages == 0) or (i + 1 == num_pages):
                elapsed = time.time() - t0
                checked = pages_checked * rec_size
                rate = checked / elapsed if elapsed > 0 else 0
                pct = checked * 100.0 / total_out if total_out else 100.0
                print(f"  verify {checked}/{total_out} bytes ({pct:5.1f}%) "
                      f"page {page}/{last_page} "
                      f"rate {rate / 1024:.1f} KiB/s", flush=True)
    print(f"  VERIFY OK: {total_out} bytes match the second read")
    if ecc_corr or ecc_err:
        print(f"  ECC status: {ecc_corr} page(s) corrected bitflips, "
              f"{ecc_err} uncorrectable page read(s)")


def main():
    ap = argparse.ArgumentParser(
        description="Dump the SPI NAND flash of a Razer Kiyo Pro (1532:0e05) "
                    "in normal UVC mode using the firmware's RIU/FSP interface. "
                    "Only read-only SPI NAND commands (0x13 PGRD, 0x0F Get "
                    "Feature, 0x03 RFC) are issued.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    ap.add_argument("-o", "--output", default="kiyo-spinand-dump.bin",
                    help="output file")
    ap.add_argument("--start", type=lambda s: int(s, 0), default=0,
                    help="flash byte offset to start at (default 0)")
    ap.add_argument("--length", "-l", type=lambda s: int(s, 0), default=None,
                    help="number of bytes to dump (default: rest of 128 MiB flash)")
    ap.add_argument("--oob", action="store_true",
                    help="dump complete raw pages: 2048 main + 64 OOB bytes "
                         "per page (2112 bytes/page; --start/--length must be "
                         "multiples of 2048)")
    ap.add_argument("--oob-only", action="store_true",
                    help="dump only the 64-byte OOB/spare area per page "
                         "(--start/--length must be multiples of 2048)")
    ap.add_argument("--resume", action="store_true",
                    help="continue an existing output file from its current size")
    ap.add_argument("--force", action="store_true",
                    help="overwrite an existing output file")
    ap.add_argument("--verify", action="store_true",
                    help="after dumping, read the range again and verify it matches")
    ap.add_argument("--progress-pages", type=int, default=128,
                    help="print progress every N pages")
    args = ap.parse_args()

    if args.start < 0 or args.start >= FLASH_SIZE:
        ap.error(f"--start must be in [0, {FLASH_SIZE:#x})")
    length = args.length if args.length is not None else FLASH_SIZE - args.start
    if length <= 0 or args.start + length > FLASH_SIZE:
        ap.error(f"--length must be positive and fit within the "
                 f"{FLASH_SIZE // (1024 * 1024)} MiB flash")
    if args.progress_pages <= 0:
        ap.error("--progress-pages must be positive")
    if args.oob and args.oob_only:
        ap.error("--oob and --oob-only are mutually exclusive")
    if args.oob or args.oob_only:
        if args.start % PAGE_SIZE != 0 or length % PAGE_SIZE != 0:
            ap.error("--oob/--oob-only require --start and --length to be "
                     "multiples of 2048")

    usb_path, interface = find_kiyo()
    if not usb_path:
        print("ERROR: Razer Kiyo Pro (1532:0e05) not found on USB bus.",
              file=sys.stderr)
        return 1

    print(f"USB device: {usb_path} (interface {interface})")
    if args.oob or args.oob_only:
        num_pages = length // PAGE_SIZE
        rec_size = RAW_PAGE_SIZE if args.oob else SPARE_SIZE
        out_size = num_pages * rec_size
        mode_str = ("raw pages (2048 main + 64 OOB, 2112 bytes/page)"
                    if args.oob else "OOB only (64 bytes/page)")
        print(f"Range: flash {args.start:#x}..{args.start + length:#x} "
              f"({num_pages} pages)")
        print(f"Mode: {mode_str}; output size {out_size} bytes")
        print(f"Output: {args.output}")
        if args.oob:
            est = out_size / (7.3 * 1024)
            print(f"Estimated time: ~{fmt_duration(est)} at ~7.3 KiB/s")
        else:
            # OOB-only is dominated by per-page PGRD/GetFeature overhead.
            est = num_pages * 0.014
            if num_pages >= 1024:
                print(f"Estimated time: ~{fmt_duration(est)} "
                      f"(OOB-only per-page overhead dominates)")
    else:
        print(f"Range: flash {args.start:#x}..{args.start + length:#x} "
              f"({length} bytes, {(length + PAGE_SIZE - 1) // PAGE_SIZE} pages)")
        print(f"Output: {args.output}")
        if length >= 64 * 1024 * 1024:
            est = length / (7.3 * 1024)
            print(f"Estimated time: ~{fmt_duration(est)} at ~7.3 KiB/s")
        elif length >= 1024 * 1024:
            est = length / (7.3 * 1024)
            print(f"Estimated time: ~{fmt_duration(est)} at ~7.3 KiB/s")

    try:
        with RawKiyo(usb_path, interface) as kiyo:
            riu = RIU(kiyo)
            strap = riu.read16(CHIPTOP_STRAP_REG)
            fsp_base = (FSP_BASE_STRAPPED if (strap & 0x30)
                        else FSP_BASE_DEFAULT)
            print(f"CHIPTOP strap 0x{CHIPTOP_STRAP_REG:08x} = {strap:#06x} "
                  f"-> FSP base {fsp_base:#010x}")
            fsp = FSP(riu, fsp_base)

            print("Dumping...")
            if args.oob or args.oob_only:
                include_main = args.oob
                start_page = args.start // PAGE_SIZE
                num_pages = length // PAGE_SIZE
                dump_raw_pages(fsp, start_page, num_pages, args.output,
                               args.resume, args.force, args.progress_pages,
                               include_main)
                print(f"Output MD5: {md5_file(args.output)}")
                if args.verify:
                    print("Verifying by reading the pages a second time...")
                    verify_raw_pages(fsp, start_page, num_pages, args.output,
                                     args.progress_pages, include_main)
            else:
                _, ecc_err = dump_range(fsp, args.start, length, args.output,
                                        args.resume, args.force,
                                        args.progress_pages)
                print(f"Output MD5: {md5_file(args.output)}")

                if args.verify:
                    print("Verifying by reading the range a second time...")
                    verify_range(fsp, args.start, length, args.output,
                                 args.progress_pages)

    except VerifyError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1
    except OSError as e:
        print(f"ERROR: USB control transfer failed: {e}", file=sys.stderr)
        print(f"If the camera wedged, power-cycle it and rerun with "
              f"--resume -o {args.output}", file=sys.stderr)
        return 1
    except RuntimeError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print(f"\nInterrupted; output up to the last completed page is in "
              f"{args.output}. Power-cycle the camera if needed, then rerun "
              f"with --resume -o {args.output}.", file=sys.stderr)
        return 130

    print("Done.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
