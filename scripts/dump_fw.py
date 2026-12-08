#!/usr/bin/env python3
"""One-command PS5 firmware dumper for ps5-discord-ng.

Dumps all 6 files needed to add support for a PS5 firmware into a single .zip:
  1. /system_ex/common_ex/lib/Sce.Vsh.DiscordAccessor.dll.sprx  (via FTP)
  2. /system_ex/common_ex/lib/libmonosgen-2.0.sprx              (via FTP)
  3. /system/vsh/app/NPXS40109/eboot.bin                        (via FTP)
  4. /system_ex/app/NPXS40210/libdiscord.sprx                   (via FTP)
  5. /system/common/lib/libSceAvcap2.sprx                       (via FTP)
  6. rnps/NPXS40036.hbc (rnps-action-cards, from SceShellUI memory via ps5debug-NG)

Requirements on the PS5:
  - FTP server with SELF decryption (e.g. ftpsrv on port 2121)
  - ps5debug-NG running (port 744) for NPXS40036.hbc (open Control Center once first)

Usage:
  python scripts/dump_fw.py --host <ps5-ip> [--ftp-port 2121] [--dbg-port 744] [--out .]

Read-only: never writes anything to the console.
Do NOT post the resulting zip publicly — DM it to the maintainer.
"""
import argparse
import ftplib
import hashlib
import io
import os
import socket
import struct
import sys
import zipfile

# ---- Minimal ps5debug-NG client (protocol 1.3) ----
DBG_MAGIC = 0xFFAABBCC
ST_SUCCESS = 0x80000000
CMD_FW_VERSION = 0xBD000500
CMD_PROC_LIST = 0xBDAA0001
CMD_PROC_READ = 0xBDAA0002
CMD_PROC_MAPS = 0xBDAA0004
CMD_SCAN_AOB_MULTI = 0xBDAA0502

HBC_MAGIC = b"\xc6\x1f\xbc\x03\xc1\x03\x19\x1f"
HBC_VER = 89
FLEN_OFF = 32
MAX_REGION = 0x80000000  # 2 GB (covers SceShellUI's 1 GB SceMimalloc arena)
AC_MIN_LEN = 0x200000   # 2 MB
AC_MAX_LEN = 0x1400000  # 20 MB (13.20/13.60: ~7.9 MB)
AC_NEEDLES = [b"RealTimeCommunicationCard", b"exit-party-cta-button", b"option-cta-button"]

OV_MIN_LEN = 0x180000   # 1.5 MB
OV_MAX_LEN = 0xa00000   # 10 MB (13.20: ~2.36 MB)
OV_NEEDLES = [b"discord-speaker-list", b"ActiveSpeakersChannelWrapper", b"useSpeakerIndicatorSettings"]

FTP_FILES = [
    ("/system_ex/common_ex/lib/Sce.Vsh.DiscordAccessor.dll.sprx", "system_ex/common_ex/lib/Sce.Vsh.DiscordAccessor.dll.sprx"),
    ("/system_ex/common_ex/lib/libmonosgen-2.0.sprx",             "system_ex/common_ex/lib/libmonosgen-2.0.sprx"),
    ("/system/vsh/app/NPXS40109/eboot.bin",                       "system/vsh/app/NPXS40109/eboot.bin"),
    ("/system_ex/app/NPXS40210/libdiscord.sprx",                  "system_ex/app/NPXS40210/libdiscord.sprx"),
    ("/system/common/lib/libSceAvcap2.sprx",                      "system/common/lib/libSceAvcap2.sprx"),
]


class DbgError(Exception):
    pass


class PS5Dbg:
    def __init__(self, host, port=744, timeout=15):
        self.s = socket.create_connection((host, port), timeout=timeout)
        self.s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass

    def _recv(self, n):
        buf = bytearray()
        while len(buf) < n:
            chunk = self.s.recv(n - len(buf))
            if not chunk:
                raise DbgError("connection closed")
            buf += chunk
        return bytes(buf)

    def _send(self, cmd, body=b""):
        self.s.sendall(struct.pack("<III", DBG_MAGIC, cmd, len(body)) + body)

    def _status(self, what=""):
        st = struct.unpack("<I", self._recv(4))[0]
        if st != ST_SUCCESS:
            raise DbgError(f"{what}: status {st:#x}")

    def _u32(self):
        return struct.unpack("<I", self._recv(4))[0]

    def _u64(self):
        return struct.unpack("<Q", self._recv(8))[0]

    def fw(self):
        self._send(CMD_FW_VERSION)
        return struct.unpack("<H", self._recv(2))[0]

    def procs(self):
        self._send(CMD_PROC_LIST)
        self._status("proc_list")
        n = self._u32()
        out = []
        for _ in range(n):
            name, pid = struct.unpack("<32si", self._recv(36))
            out.append((pid, name.split(b"\0")[0].decode(errors="replace")))
        return out

    def find_pid(self, target):
        hits = [p for p, n in self.procs() if n == target]
        if not hits:
            raise DbgError(f"process {target!r} not found")
        return hits[0]

    def maps(self, pid):
        self._send(CMD_PROC_MAPS, struct.pack("<I", pid))
        self._status("proc_maps")
        n = self._u32()
        out = []
        for _ in range(n):
            name, start, end, off, prot = struct.unpack("<32sQQQH", self._recv(58))
            out.append(dict(name=name.split(b"\0")[0].decode(errors="replace"),
                            start=start, end=end, offset=off, prot=prot))
        return out

    def read(self, pid, addr, length):
        self._send(CMD_PROC_READ, struct.pack("<IQI", pid, addr, length))
        self._status("proc_read")
        return self._recv(length)

    def scan_aob_multi(self, pid, addr, length, patterns, nth=1):
        blob = b""
        for p in patterns:
            blob += struct.pack("<BI", nth, len(p)) + p + b"\x01" * len(p)
        self._send(CMD_SCAN_AOB_MULTI, struct.pack("<IQIBI", pid, addr, length, 0, len(blob)))
        self._status("aob_multi ack")
        self.s.sendall(blob)
        self._status("aob_multi")
        return [self._u64() for _ in patterns]


def read_all(d, pid, addr, length, chunk=0x40000):
    out = bytearray()
    while len(out) < length:
        n = min(chunk, length - len(out))
        out += d.read(pid, addr + len(out), n)
    return bytes(out)


def scan_hbc_hits(d, pid, start, end):
    hits = []
    cur = start
    while cur < end:
        res = d.scan_aob_multi(pid, cur, end - cur, [HBC_MAGIC])
        if not res or res[0] == 0:
            break
        hits.append(res[0])
        cur = res[0] + len(HBC_MAGIC)
    return hits


def dump_rnps_hbcs(host, port):
    d = PS5Dbg(host, port=port)
    try:
        fw = d.fw()
        pid = d.find_pid("SceShellUI")
        print(f"[ps5debug] FW {fw // 100}.{fw % 100:02d}, SceShellUI pid={pid} — scanning for NPXS40036.hbc + NPXS40297.hbc...")
        ac_data = None
        ov_data = None
        for m in d.maps(pid):
            if ac_data is not None and ov_data is not None:
                break
            if not (m["prot"] & 1):
                continue
            size = m["end"] - m["start"]
            if size < OV_MIN_LEN or size > MAX_REGION:
                continue
            for hit in scan_hbc_hits(d, pid, m["start"], m["end"]):
                if hit + FLEN_OFF + 4 > m["end"]:
                    continue
                hdr = d.read(pid, hit, FLEN_OFF + 4)
                ver = struct.unpack("<I", hdr[8:12])[0]
                flen = struct.unpack("<I", hdr[FLEN_OFF:FLEN_OFF + 4])[0]
                if ver != HBC_VER or hit + flen > m["end"]:
                    continue
                if ac_data is None and AC_MIN_LEN <= flen <= AC_MAX_LEN and all(d.scan_aob_multi(pid, hit, flen, AC_NEEDLES)):
                    print(f"[ps5debug] Found NPXS40036.hbc @ {hit:#x} ({flen:,} B); reading...")
                    data = read_all(d, pid, hit, flen)
                    if len(data) != flen or data[:8] != HBC_MAGIC:
                        raise DbgError("read-back mismatch (NPXS40036)")
                    if b"__dngVcInit" in data:
                        print("[ps5debug] Skipping already-patched NPXS40036 copy...")
                        continue
                    ac_data = data
                elif ov_data is None and OV_MIN_LEN <= flen <= OV_MAX_LEN and all(d.scan_aob_multi(pid, hit, flen, OV_NEEDLES)):
                    print(f"[ps5debug] Found NPXS40297.hbc @ {hit:#x} ({flen:,} B); reading...")
                    data = read_all(d, pid, hit, flen)
                    if len(data) != flen or data[:8] != HBC_MAGIC:
                        raise DbgError("read-back mismatch (NPXS40297)")
                    if b"__dngOvInit" in data:
                        print("[ps5debug] Skipping already-patched NPXS40297 copy...")
                        continue
                    ov_data = data
        return fw, ac_data, ov_data
    finally:
        d.close()


def classify_elf(data):
    if len(data) < 4:
        return "EMPTY"
    m = data[:4]
    if m == b"\x7fELF":
        return "OK (decrypted ELF)"
    if m in (b"\x54\x14\xf5\xee", b"\x4f\x15\x3d\x1d"):
        return "ENCRYPTED SELF (enable SELF decryption in ftpsrv / use self-dumper!)"
    return f"UNKNOWN ({m.hex()})"


def dump_ftp_files(host, port):
    out = {}
    ftp = ftplib.FTP()
    ftp.connect(host, port, timeout=10)
    ftp.login()
    # Try enabling SELF decryption if the FTP server supports it (e.g. ftpsrv)
    for cmd in ("SITE DECRYPT", "SITE SELF"):
        try:
            resp = ftp.sendcmd(cmd)
            print(f"[ftp] {cmd} -> {resp}")
            break
        except Exception:
            pass

    for remote, rel in FTP_FILES:
        buf = io.BytesIO()
        try:
            ftp.retrbinary(f"RETR {remote}", buf.write)
            data = buf.getvalue()
            status = classify_elf(data)
            sha = hashlib.sha256(data).hexdigest()[:12]
            print(f"[ftp] {os.path.basename(remote):36s} {len(data):>10,} B  sha256={sha}  {status}")
            out[rel] = (data, status)
        except Exception as e:
            print(f"[ftp] {os.path.basename(remote):36s} FAILED: {e}")
            out[rel] = (None, f"FAILED: {e}")
    try:
        ftp.quit()
    except Exception:
        pass
    return out


def main():
    ap = argparse.ArgumentParser(description="Dump all PS5 files needed to add firmware support to ps5-discord-ng")
    ap.add_argument("--host", required=True, help="PS5 IP address")
    ap.add_argument("--ftp-port", type=int, default=2121, help="FTP port (default: 2121)")
    ap.add_argument("--dbg-port", type=int, default=744, help="ps5debug-NG port (default: 744)")
    ap.add_argument("--out", default=".", help="Output directory (default: current directory)")
    ap.add_argument("--fw", default="", help="Override FW label (e.g. 12.20) if ps5debug-NG is unavailable")
    ap.add_argument("--hbc-only", action="store_true", help="Only dump rnps/NPXS40036.hbc (skip FTP)")
    args = ap.parse_args()

    fw_num = 0
    ac_data = None
    ov_data = None
    try:
        fw_num, ac_data, ov_data = dump_rnps_hbcs(args.host, args.dbg_port)
        if ac_data is None:
            print("[ps5debug] WARN: NPXS40036.hbc not found in SceShellUI memory. "
                  "Press the PS button -> open a Party / Action Card once, then re-run.", file=sys.stderr)
        if ov_data is None:
            print("[ps5debug] INFO: NPXS40297.hbc (overlay) not in SceShellUI memory "
                  "(only loaded after joining a VC with overlay enabled or launching pssocialinteraction:main).", file=sys.stderr)
    except Exception as e:
        print(f"[ps5debug] WARN: could not dump RNPS HBCs ({e})", file=sys.stderr)

    ftp_res = {}
    if not args.hbc_only:
        try:
            ftp_res = dump_ftp_files(args.host, args.ftp_port)
        except Exception as e:
            print(f"[ftp] WARN: FTP connect/dump failed ({e})", file=sys.stderr)

    fw_str = args.fw or (f"{fw_num // 100}.{fw_num % 100:02d}" if fw_num else "unknown")
    os.makedirs(args.out, exist_ok=True)
    zip_name = f"ps5_discord_hbc_{fw_str}.zip" if args.hbc_only else f"ps5_discord_fw_{fw_str}.zip"
    zip_path = os.path.join(args.out, zip_name)

    ok_count = 0
    encrypted_count = 0
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel, (data, status) in ftp_res.items():
            if data:
                zf.writestr(f"{fw_str}/{rel}", data)
                if status.startswith("OK"):
                    ok_count += 1
                elif "ENCRYPTED" in status:
                    encrypted_count += 1
        if ac_data:
            zf.writestr(f"{fw_str}/rnps/NPXS40036.hbc", ac_data)
            sha = hashlib.sha256(ac_data).hexdigest()[:12]
            print(f"[hbc] {'NPXS40036.hbc':36s} {len(ac_data):>10,} B  sha256={sha}  OK (decrypted HBC v89)")
            ok_count += 1
        if ov_data:
            zf.writestr(f"{fw_str}/rnps/NPXS40297.hbc", ov_data)
            sha = hashlib.sha256(ov_data).hexdigest()[:12]
            print(f"[hbc] {'NPXS40297.hbc':36s} {len(ov_data):>10,} B  sha256={sha}  OK (decrypted HBC v89)")

    target_count = 1 if args.hbc_only else 6
    print("\n--- Summary ---")
    print(f"Firmware : {fw_str}")
    print(f"Archive  : {zip_path}")
    print(f"Decrypted: {ok_count} / {target_count} files")
    if encrypted_count:
        print(f"WARNING  : {encrypted_count} ELF/SPRX file(s) came back ENCRYPTED (SELF).")
        print("           Use ftpsrv (with SELF decryption) or dump decrypted ELFs with a PS5 self-dumper.")
    if ac_data is None:
        print("MISSING  : rnps/NPXS40036.hbc (requires ps5debug-NG on port 744 + Control Center / Action Card opened once).")
    print("Note: Do NOT post this zip publicly — DM it to the maintainer.")
    return 0 if ok_count == target_count else 1


if __name__ == "__main__":
    sys.exit(main())
