#!/usr/bin/env python3
"""Small TCP -> Unix usbmuxd proxy with pair-record/BUID interception.

Needed for iphone-cli's custom usbmuxd socket, which does not implement the
ReadBUID / ReadPairRecord / SavePairRecord / DeletePairRecord messages used by
libimobiledevice's pairing layer.
"""
import argparse
import os
import plistlib
import socket
import struct
import sys
import threading

HDR = struct.Struct("<IIII")
MESSAGE_RESULT = 1
MESSAGE_PLIST = 8


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError
        buf += chunk
    return buf


def read_packet(sock):
    hdr = recv_exact(sock, 16)
    length, version, message, tag = HDR.unpack(hdr)
    if length < 16:
        raise ValueError("bad usbmuxd packet length")
    payload = recv_exact(sock, length - 16) if length > 16 else b""
    return hdr, version, message, tag, payload


def send_packet(sock, version, message, tag, payload):
    sock.sendall(HDR.pack(16 + len(payload), version, message, tag) + payload)


def send_result(sock, version, tag, result):
    send_packet(sock, version, MESSAGE_RESULT, tag, struct.pack("<I", result))


def send_plist(sock, version, tag, obj):
    send_packet(sock, version, MESSAGE_PLIST, tag, plistlib.dumps(obj, fmt=plistlib.FMT_XML))


def relay(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                s.close()
            except OSError:
                pass


def handle_client(client, unix_path, pair_path, buid):
    try:
        hdr, version, message, tag, payload = read_packet(client)
    except Exception as e:
        print(f"proxy: client read error: {e}", file=sys.stderr)
        client.close()
        return

    msg_type = None
    req = None
    if message == MESSAGE_PLIST:
        try:
            req = plistlib.loads(payload)
            msg_type = req.get("MessageType")
        except Exception as e:
            print(f"proxy: plist parse error: {e}", file=sys.stderr)

    if msg_type == "ReadBUID":
        send_plist(client, version, tag, {"BUID": buid})
        client.close()
        return
    if msg_type == "ReadPairRecord":
        try:
            data = open(pair_path, "rb").read()
            send_plist(client, version, tag, {"PairRecordData": data})
        except FileNotFoundError:
            send_result(client, version, tag, 2)  # ENOENT
        except Exception as e:
            print(f"proxy: ReadPairRecord error: {e}", file=sys.stderr)
            send_result(client, version, tag, 1)
        client.close()
        return
    if msg_type == "SavePairRecord":
        try:
            data = req.get("PairRecordData", b"")
            with open(pair_path, "wb") as f:
                f.write(data)
            print(f"proxy: saved pair record ({len(data)} bytes)", file=sys.stderr)
            send_result(client, version, tag, 0)
        except Exception as e:
            print(f"proxy: SavePairRecord error: {e}", file=sys.stderr)
            send_result(client, version, tag, 1)
        client.close()
        return
    if msg_type == "DeletePairRecord":
        try:
            os.unlink(pair_path)
        except FileNotFoundError:
            pass
        send_result(client, version, tag, 0)
        client.close()
        return

    # Everything else: forward the connection to the real VM usbmuxd.
    try:
        remote = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        remote.connect(unix_path)
        remote.sendall(hdr + payload)
    except Exception as e:
        print(f"proxy: connect/forward error: {e}", file=sys.stderr)
        client.close()
        return

    t = threading.Thread(target=relay, args=(client, remote), daemon=True)
    t.start()
    relay(remote, client)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--socket", required=True, help="VM usbmuxd Unix socket")
    ap.add_argument("--listen", default="0.0.0.0:18080")
    ap.add_argument("--pair-record", default="/tmp/iphone13-26-1-minimal.pairrecord")
    ap.add_argument("--buid", default="11111111-2222-3333-4444-555555555555")
    args = ap.parse_args()

    host, port_s = args.listen.rsplit(":", 1)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, int(port_s)))
    srv.listen(64)
    print(f"proxy: listening on {args.listen} -> {args.socket} (pair record {args.pair_record})", flush=True)
    while True:
        client, addr = srv.accept()
        threading.Thread(target=handle_client, args=(client, args.socket, args.pair_record, args.buid), daemon=True).start()


if __name__ == "__main__":
    main()
