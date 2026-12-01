#!/usr/bin/env python3
"""Control CLI for ps5-discord-ng (FTP :2121, elfldr :9021, read-only ps5dbg :744).

Usage:
  python scripts/ctl.py --host 192.168.2.122 deploy --token-file token.txt --type Bearer
  python scripts/ctl.py --host 192.168.2.122 status
  python scripts/ctl.py --host 192.168.2.122 set-token --token-file token.txt --type raw
  python scripts/ctl.py --host 192.168.2.122 log
"""
import argparse
import ftplib
import io
import os
import pathlib
import re
import socket
import struct
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "out"
ELF_PATH = OUT / "ps5-discord-ng.elf"

PS5DBG_DIR = ROOT.parent / "ps5-wh-widgets" / "scripts"
if str(PS5DBG_DIR) not in sys.path:
    sys.path.insert(0, str(PS5DBG_DIR))
from ps5dbg import PS5Dbg  # noqa: E402

FTP_PORT = 2121
ELF_PORT = 9021


def ftp_connect(host: str) -> ftplib.FTP:
    ftp = ftplib.FTP()
    ftp.connect(host, FTP_PORT, timeout=15)
    ftp.login()
    return ftp


def ftp_ensure_dir(ftp: ftplib.FTP, path: str):
    try:
        ftp.mkd(path)
    except ftplib.error_perm:
        pass


def ftp_put_bytes(ftp: ftplib.FTP, remote: str, data: bytes):
    ftp.storbinary(f"STOR {remote}", io.BytesIO(data))


def ftp_get_text(ftp: ftplib.FTP, remote: str) -> str:
    buf = io.BytesIO()
    ftp.retrbinary(f"RETR {remote}", buf.write)
    return buf.getvalue().decode("utf-8", "replace")


def parse_state(host: str) -> dict:
    ftp = ftp_connect(host)
    try:
        txt = ftp_get_text(ftp, "/data/discord_ng/state.txt")
    finally:
        ftp.quit()
    out = {}
    for line in txt.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = int(v.strip(), 0)
    return out


def cmd_deploy(args):
    if not ELF_PATH.exists():
        raise SystemExit(f"Missing {ELF_PATH} — build it first with src/build_payload.sh")
    tok_raw = pathlib.Path(args.token_file).read_text(encoding="utf-8").strip()
    if not tok_raw:
        raise SystemExit("Empty token file")

    ftp = ftp_connect(args.host)
    try:
        ftp_ensure_dir(ftp, "/data/discord_ng")
        ftp_put_bytes(ftp, "/data/discord_ng/token.txt", tok_raw.encode("ascii") + b"\n")
        ftp_put_bytes(ftp, "/data/discord_ng/mode.txt", args.type.encode("ascii") + b"\n")
    finally:
        ftp.quit()
    print(f"Uploaded token.txt + mode.txt ({args.type}) to /data/discord_ng/")

    elf_data = ELF_PATH.read_bytes()
    with socket.create_connection((args.host, ELF_PORT), timeout=15) as s:
        s.sendall(elf_data)
    print(f"Sent {ELF_PATH.name} ({len(elf_data)} bytes) to {args.host}:{ELF_PORT}")

    time.sleep(2.0)
    cmd_log(args)


def cmd_log(args):
    ftp = ftp_connect(args.host)
    try:
        print("=== /data/discord_ng/discord_ng.log ===")
        print(ftp_get_text(ftp, "/data/discord_ng/discord_ng.log").rstrip())
    finally:
        ftp.quit()


def cmd_status(args):
    st = parse_state(args.host)
    dbg = PS5Dbg(host=args.host)

    sh_hdr = dbg.read(st["shell_pid"], st["sh_cave"], 0x1a0)
    magic, da_base, _, _, _, _, _, _, last_acc, started_acc, c_sign, c_chk, c_geta, c_tok, c_snd, raw_mode = struct.unpack_from("<15QI", sh_hdr, 0)
    typ = sh_hdr[0x180:0x1a0].split(b"\x00", 1)[0].decode("ascii", "replace")
    print(f"=== ShellUI pid={st['shell_pid']} cave={hex(st['sh_cave'])} magic={magic.to_bytes(8,'little')} ===")
    print(f"  mode: token_type='{typ}' raw_mode={raw_mode}")
    print(f"  counters: IsSignin={c_sign} CheckAvail={c_chk} GetAvail={c_geta} GetToken={c_tok} SendText={c_snd}")
    print(f"  last_accessor={hex(last_acc)} started_accessor={hex(started_acc)}")
    if last_acc:
        acc = dbg.read(st["shell_pid"], last_acc + 0x1a0, 0x60)
        tok_res, _ = struct.unpack_from("<iq", acc, 0)
        b1b4 = acc[0x14]
        r1b8 = struct.unpack_from("<i", acc, 0x18)[0]
        b1bc = acc[0x1c]
        r1c0 = struct.unpack_from("<i", acc, 0x20)[0]
        b1c4 = acc[0x24]
        r1c8 = struct.unpack_from("<i", acc, 0x28)[0]
        b1cc = acc[0x2c]
        signin = struct.unpack_from("<i", acc, 0x54)[0]
        print(f"  accessor fields: tok_res={hex(tok_res)} win={b1b4} ctry_ok={b1bc}({r1b8}) linked={b1c4}({r1c0}) csus={b1cc}({r1c8}) signin={signin}")

    pd_hdr = dbg.read(st["party_pid"], st["pd_cave"], 0x50)
    pmagic, _, _, _, _, _, c_join, c_uctx, c_ptok, last_uid = struct.unpack_from("<9QI", pd_hdr, 0)
    print(f"=== PartyDaemon pid={st['party_pid']} cave={hex(st['pd_cave'])} magic={pmagic.to_bytes(8,'little')} ===")
    print(f"  counters: JoinStart={c_join} GetUserCtx={c_uctx} TokenJobRun={c_ptok} last_userId={hex(last_uid)}")


def cmd_set_token(args):
    st = parse_state(args.host)
    tok_raw = pathlib.Path(args.token_file).read_text(encoding="utf-8").strip()
    if tok_raw.lower().startswith("bearer "):
        tok_raw = tok_raw[7:].strip()
    elif tok_raw.lower().startswith("raw "):
        tok_raw = tok_raw[4:].strip()
    tok_type = "" if args.type.lower() == "raw" else "Bearer"
    raw_mode = 1 if tok_type == "" else 0

    tok_b = (tok_raw.encode("ascii") + b"\x00").ljust(256, b"\x00")
    typ_b = (tok_type.encode("ascii") + b"\x00").ljust(32, b"\x00")

    dbg = PS5Dbg(host=args.host)
    dbg.write(st["shell_pid"], st["sh_cave"] + 0x78, struct.pack("<I", raw_mode))
    dbg.write(st["shell_pid"], st["sh_cave"] + 0x80, tok_b)
    dbg.write(st["shell_pid"], st["sh_cave"] + 0x180, typ_b)
    # Reset cached tok_res on last_accessor so next StartDiscord refetches the new token
    last_acc = struct.unpack("<Q", dbg.read(st["shell_pid"], st["sh_cave"] + 0x40, 8))[0]
    if last_acc:
        dbg.write(st["shell_pid"], last_acc + 0x1a0, struct.pack("<i", -1))
    dbg.write(st["party_pid"], st["pd_cave"] + 0x50, tok_b)
    dbg.write(st["party_pid"], st["pd_cave"] + 0x150, typ_b)
    print(f"Hot-updated token in live caves (type='{tok_type}', raw_mode={raw_mode}, reset_acc={hex(last_acc)}).")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--host", default=os.environ.get("WH_HOST", "192.168.2.122"))
    sub = p.add_subparsers(dest="cmd", required=True)

    p_dep = sub.add_parser("deploy")
    p_dep.add_argument("--token-file", default=str(ROOT / "token.txt"))
    p_dep.add_argument("--type", default="Bearer", choices=["Bearer", "raw"])

    p_st = sub.add_parser("status")
    p_st.add_argument("--show-token", action="store_true")

    p_tok = sub.add_parser("set-token")
    p_tok.add_argument("--token-file", default=str(ROOT / "token.txt"))
    p_tok.add_argument("--type", default="raw", choices=["Bearer", "raw"])

    sub.add_parser("log")

    args = p.parse_args()
    {"deploy": cmd_deploy, "status": cmd_status, "set-token": cmd_set_token, "log": cmd_log}[args.cmd](args)


if __name__ == "__main__":
    main()
