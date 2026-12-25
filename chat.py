#!/usr/bin/env python3
import argparse
import base64
import hashlib
import hmac
import json
import os
import socket
import sys
import threading
import time
import uuid
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

DEFAULTS = {
    "relay_host": "127.0.0.1",
    "relay_port": 7788,
    "data_dir": "data",
    "queue_dir": "queue",
    "queue_ttl_hours": 168,
    "max_envelope_bytes": 262144,
    "pad_buckets": [256, 1024, 4096, 16384],
    "rekey_every": 50,
    "scrypt_n": 32768,
    "scrypt_r": 8,
    "scrypt_p": 1,
    "history_enabled": True,
    "recv_timeout": 5,
}


def load_cfg(path):
    cfg = dict(DEFAULTS)
    p = Path(path) if path else Path(os.environ.get("KILLSIS_CHAT_CONFIG", "config.json"))
    if p.exists():
        cfg.update(json.loads(p.read_text()))
    return cfg


def b64(raw):
    return base64.b64encode(raw).decode()


def ub64(text):
    return base64.b64decode(text.encode())


def pub_bytes(key):
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def priv_bytes(key):
    return key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())


def hkdf(secret, info, salt=None, length=32):
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(secret)


def fingerprint(sign_pub, dh_pub):
    digest = hashlib.sha256(sign_pub + dh_pub).hexdigest().upper()
    return " ".join(digest[i:i + 4] for i in range(0, 40, 4))


def pad(data, buckets):
    for size in sorted(buckets):
        if len(data) + 4 <= size:
            return len(data).to_bytes(4, "big") + data + os.urandom(size - len(data) - 4)
    return len(data).to_bytes(4, "big") + data


def unpad(data):
    n = int.from_bytes(data[:4], "big")
    return data[4:4 + n]


class Identity:
    def __init__(self, name, sign_key, dh_key):
        self.name = name
        self.sign_key = sign_key
        self.dh_key = dh_key

    @classmethod
    def new(cls, name):
        return cls(name, Ed25519PrivateKey.generate(), X25519PrivateKey.generate())

    def card(self):
        return {"name": self.name, "sign": b64(pub_bytes(self.sign_key)), "dh": b64(pub_bytes(self.dh_key))}

    def fingerprint(self):
        return fingerprint(pub_bytes(self.sign_key), pub_bytes(self.dh_key))

    def save(self, path, password, cfg):
        raw = json.dumps({"name": self.name, "sign": b64(priv_bytes(self.sign_key)), "dh": b64(priv_bytes(self.dh_key))}).encode()
        salt = os.urandom(16)
        key = Scrypt(salt=salt, length=32, n=cfg["scrypt_n"], r=cfg["scrypt_r"], p=cfg["scrypt_p"]).derive(password.encode())
        nonce = os.urandom(12)
        blob = {"salt": b64(salt), "nonce": b64(nonce), "data": b64(AESGCM(key).encrypt(nonce, raw, b"killsis-identity"))}
        Path(path).write_text(json.dumps(blob))

    @classmethod
    def load(cls, path, password, cfg):
        blob = json.loads(Path(path).read_text())
        key = Scrypt(salt=ub64(blob["salt"]), length=32, n=cfg["scrypt_n"], r=cfg["scrypt_r"], p=cfg["scrypt_p"]).derive(password.encode())
        raw = AESGCM(key).decrypt(ub64(blob["nonce"]), ub64(blob["data"]), b"killsis-identity")
        data = json.loads(raw)
        return cls(data["name"], Ed25519PrivateKey.from_private_bytes(ub64(data["sign"])), X25519PrivateKey.from_private_bytes(ub64(data["dh"])))


class Session:
    def __init__(self, cfg, root, i_am_initiator):
        self.cfg = cfg
        self.send_chain = hkdf(root, b"chain-a" if i_am_initiator else b"chain-b")
        self.recv_chain = hkdf(root, b"chain-b" if i_am_initiator else b"chain-a")
        self.sent = 0
        self.received = 0
        self.pending_eph = None
        self.initiator = i_am_initiator
        self.deferred = None

    @classmethod
    def start(cls, cfg, ident, peer_card):
        eph = X25519PrivateKey.generate()
        hello = {"eph": b64(pub_bytes(eph)), "from": ident.name}
        hello["sig"] = b64(ident.sign_key.sign(b"killsis-hello" + ub64(hello["eph"]) + ident.name.encode()))
        return eph, hello

    @classmethod
    def accept(cls, cfg, ident, peer_card, hello):
        peer_sign = Ed25519PublicKey.from_public_bytes(ub64(peer_card["sign"]))
        peer_sign.verify(ub64(hello["sig"]), b"killsis-hello" + ub64(hello["eph"]) + hello["from"].encode())
        eph = X25519PrivateKey.generate()
        shared = eph.exchange(X25519PublicKey.from_public_bytes(ub64(hello["eph"])))
        static = ident.dh_key.exchange(X25519PublicKey.from_public_bytes(ub64(peer_card["dh"])))
        root = hkdf(shared + static, b"killsis-session", salt=hashlib.sha256(ub64(hello["eph"]) + pub_bytes(eph)).digest())
        ack = {"eph": b64(pub_bytes(eph)), "from": ident.name}
        ack["sig"] = b64(ident.sign_key.sign(b"killsis-ack" + ub64(ack["eph"]) + ident.name.encode()))
        return cls(cfg, root, False), ack

    @classmethod
    def finish(cls, cfg, ident, peer_card, eph, ack):
        peer_sign = Ed25519PublicKey.from_public_bytes(ub64(peer_card["sign"]))
        peer_sign.verify(ub64(ack["sig"]), b"killsis-ack" + ub64(ack["eph"]) + ack["from"].encode())
        shared = eph.exchange(X25519PublicKey.from_public_bytes(ub64(ack["eph"])))
        static = ident.dh_key.exchange(X25519PublicKey.from_public_bytes(ub64(peer_card["dh"])))
        root = hkdf(shared + static, b"killsis-session", salt=hashlib.sha256(pub_bytes(eph) + ub64(ack["eph"])).digest())
        return cls(cfg, root, True)

    def _next_key(self, chain):
        msg_key = hmac.new(chain, b"msg", hashlib.sha256).digest()
        new_chain = hmac.new(chain, b"chain", hashlib.sha256).digest()
        return msg_key, new_chain

    def encrypt(self, text, extra=None):
        payload = {"t": text, "n": self.sent}
        if extra:
            payload.update(extra)
        if self.cfg["rekey_every"] and self.sent and self.sent % self.cfg["rekey_every"] == 0 and not self.pending_eph:
            self.pending_eph = X25519PrivateKey.generate()
            payload["rekey"] = b64(pub_bytes(self.pending_eph))
        key, self.send_chain = self._next_key(self.send_chain)
        nonce = os.urandom(12)
        body = AESGCM(key).encrypt(nonce, pad(json.dumps(payload).encode(), self.cfg["pad_buckets"]), b"killsis-msg")
        self.sent += 1
        if extra and "rekey_ack" in extra and self.deferred is not None:
            self._mix(self.deferred, peer_started=True)
            self.deferred = None
        return {"nonce": b64(nonce), "body": b64(body)}

    def decrypt(self, packet):
        key, new_chain = self._next_key(self.recv_chain)
        raw = AESGCM(key).decrypt(ub64(packet["nonce"]), ub64(packet["body"]), b"killsis-msg")
        self.recv_chain = new_chain
        self.received += 1
        payload = json.loads(unpad(raw))
        reply = None
        if "rekey" in payload:
            eph = X25519PrivateKey.generate()
            shared = eph.exchange(X25519PublicKey.from_public_bytes(ub64(payload["rekey"])))
            self.deferred = shared
            reply = {"rekey_ack": b64(pub_bytes(eph))}
        if "rekey_ack" in payload and self.pending_eph:
            shared = self.pending_eph.exchange(X25519PublicKey.from_public_bytes(ub64(payload["rekey_ack"])))
            self._mix(shared, peer_started=False)
            self.pending_eph = None
        return payload.get("t", ""), reply

    def _mix(self, shared, peer_started):
        mine = b"rekey-ab" if self.initiator else b"rekey-ba"
        theirs = b"rekey-ba" if self.initiator else b"rekey-ab"
        if peer_started:
            self.recv_chain = hkdf(self.recv_chain + shared, theirs)
            self.send_chain = hkdf(self.send_chain + shared, mine)
        else:
            self.send_chain = hkdf(self.send_chain + shared, mine)
            self.recv_chain = hkdf(self.recv_chain + shared, theirs)


def seal(cfg, ident, peer_card, text):
    eph = X25519PrivateKey.generate()
    shared = eph.exchange(X25519PublicKey.from_public_bytes(ub64(peer_card["dh"])))
    key = hkdf(shared, b"killsis-sealed", salt=pub_bytes(eph))
    payload = {"t": text, "from": ident.name, "card": ident.card(), "ts": int(time.time())}
    payload["sig"] = b64(ident.sign_key.sign(b"killsis-sealed" + text.encode()))
    nonce = os.urandom(12)
    body = AESGCM(key).encrypt(nonce, pad(json.dumps(payload).encode(), cfg["pad_buckets"]), b"killsis-sealed")
    return {"eph": b64(pub_bytes(eph)), "nonce": b64(nonce), "body": b64(body)}


def unseal(cfg, ident, packet):
    shared = ident.dh_key.exchange(X25519PublicKey.from_public_bytes(ub64(packet["eph"])))
    key = hkdf(shared, b"killsis-sealed", salt=ub64(packet["eph"]))
    raw = AESGCM(key).decrypt(ub64(packet["nonce"]), ub64(packet["body"]), b"killsis-sealed")
    payload = json.loads(unpad(raw))
    signer = Ed25519PublicKey.from_public_bytes(ub64(payload["card"]["sign"]))
    signer.verify(ub64(payload["sig"]), b"killsis-sealed" + payload["t"].encode())
    return payload


def send_frame(sock, obj):
    data = json.dumps(obj).encode()
    sock.sendall(len(data).to_bytes(4, "big") + data)


def recv_frame(sock, limit):
    head = b""
    while len(head) < 4:
        chunk = sock.recv(4 - len(head))
        if not chunk:
            return None
        head += chunk
    size = int.from_bytes(head, "big")
    if size > limit:
        raise ValueError("frame too large")
    data = b""
    while len(data) < size:
        chunk = sock.recv(min(65536, size - len(data)))
        if not chunk:
            return None
        data += chunk
    return json.loads(data)


class Relay:
    def __init__(self, cfg):
        self.cfg = cfg
        self.online = {}
        self.lock = threading.Lock()
        self.queue_dir = Path(cfg["queue_dir"])
        self.queue_dir.mkdir(parents=True, exist_ok=True)
        self.sock = None

    def queue_path(self, user):
        safe = "".join(c for c in user if c.isalnum() or c in "-_")
        return self.queue_dir / (safe + ".jsonl")

    def store(self, env):
        with open(self.queue_path(env["to"]), "a") as fh:
            fh.write(json.dumps(env) + "\n")

    def drain(self, user):
        path = self.queue_path(user)
        if not path.exists():
            return []
        cutoff = time.time() - self.cfg["queue_ttl_hours"] * 3600
        out = []
        for line in path.read_text().splitlines():
            try:
                env = json.loads(line)
            except ValueError:
                continue
            if env.get("ts", 0) >= cutoff:
                out.append(env)
        path.unlink()
        return out

    def handle(self, conn):
        user = None
        try:
            while True:
                frame = recv_frame(conn, self.cfg["max_envelope_bytes"])
                if frame is None:
                    break
                kind = frame.get("kind")
                if kind == "register":
                    user = frame["user"]
                    with self.lock:
                        self.online[user] = conn
                    for env in self.drain(user):
                        send_frame(conn, env)
                    send_frame(conn, {"kind": "registered", "user": user})
                elif kind in ("hello", "ack", "msg", "sealed", "presence"):
                    env = {"kind": kind, "from": frame.get("from", user), "to": frame["to"], "blob": frame.get("blob"), "ts": int(time.time()), "id": uuid.uuid4().hex}
                    with self.lock:
                        target = self.online.get(env["to"])
                    delivered = False
                    if target is not None:
                        try:
                            send_frame(target, env)
                            delivered = True
                        except OSError:
                            with self.lock:
                                self.online.pop(env["to"], None)
                    if not delivered and kind != "presence":
                        self.store(env)
                    send_frame(conn, {"kind": "receipt", "id": env["id"], "delivered": delivered})
                elif kind == "ping":
                    send_frame(conn, {"kind": "pong"})
        except (OSError, ValueError, KeyError):
            pass
        finally:
            if user:
                with self.lock:
                    if self.online.get(user) is conn:
                        self.online.pop(user, None)
            conn.close()

    def serve(self, host, port):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, port))
        self.sock.listen(64)
        print("relay listening on %s:%d" % (host, port), flush=True)
        while True:
            conn, _ = self.sock.accept()
            threading.Thread(target=self.handle, args=(conn,), daemon=True).start()

    def stop(self):
        if self.sock:
            self.sock.close()


class Client:
    def __init__(self, cfg, ident):
        self.cfg = cfg
        self.ident = ident
        self.sock = None
        self.contacts = {}
        self.sessions = {}
        self.pending = {}
        self.inbox = []
        self.lock = threading.Lock()
        self.alive = False

    def connect(self):
        self.sock = socket.create_connection((self.cfg["relay_host"], self.cfg["relay_port"]), timeout=self.cfg["recv_timeout"])
        self.sock.settimeout(None)
        send_frame(self.sock, {"kind": "register", "user": self.ident.name})
        self.alive = True
        threading.Thread(target=self._reader, daemon=True).start()

    def close(self):
        self.alive = False
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass

    def _reader(self):
        while self.alive:
            try:
                frame = recv_frame(self.sock, self.cfg["max_envelope_bytes"])
            except (OSError, ValueError):
                break
            if frame is None:
                break
            self._dispatch(frame)

    def _dispatch(self, frame):
        kind = frame.get("kind")
        sender = frame.get("from")
        try:
            if kind == "hello" and sender in self.contacts:
                sess, ack = Session.accept(self.cfg, self.ident, self.contacts[sender], frame["blob"])
                self.sessions[sender] = sess
                send_frame(self.sock, {"kind": "ack", "from": self.ident.name, "to": sender, "blob": ack})
            elif kind == "ack" and sender in self.pending:
                eph = self.pending.pop(sender)
                self.sessions[sender] = Session.finish(self.cfg, self.ident, self.contacts[sender], eph, frame["blob"])
            elif kind == "msg" and sender in self.sessions:
                text, reply = self.sessions[sender].decrypt(frame["blob"])
                if text:
                    with self.lock:
                        self.inbox.append((sender, text))
                if reply:
                    self._send_packet(sender, self.sessions[sender].encrypt("", reply))
            elif kind == "sealed":
                payload = unseal(self.cfg, self.ident, frame["blob"])
                if payload["from"] not in self.contacts:
                    self.contacts[payload["from"]] = payload["card"]
                with self.lock:
                    self.inbox.append((payload["from"], payload["t"]))
        except Exception as err:
            with self.lock:
                self.inbox.append(("!error", "%s: %s" % (sender, err)))

    def _send_raw(self, to, kind, blob):
        send_frame(self.sock, {"kind": kind, "from": self.ident.name, "to": to, "blob": blob})

    def _send_packet(self, to, packet):
        self._send_raw(to, "msg", packet)

    def open_session(self, peer):
        eph, hello = Session.start(self.cfg, self.ident, self.contacts[peer])
        self.pending[peer] = eph
        self._send_raw(peer, "hello", hello)

    def send_text(self, peer, text):
        if peer in self.sessions:
            self._send_packet(peer, self.sessions[peer].encrypt(text))
            return "session"
        self._send_raw(peer, "sealed", seal(self.cfg, self.ident, self.contacts[peer], text))
        return "sealed"


class History:
    def __init__(self, cfg, path, password):
        self.cfg = cfg
        self.path = Path(path)
        self.password = password

    def _key(self, salt):
        return Scrypt(salt=salt, length=32, n=self.cfg["scrypt_n"], r=self.cfg["scrypt_r"], p=self.cfg["scrypt_p"]).derive(self.password.encode())

    def load(self):
        if not self.path.exists():
            return []
        blob = json.loads(self.path.read_text())
        raw = AESGCM(self._key(ub64(blob["salt"]))).decrypt(ub64(blob["nonce"]), ub64(blob["data"]), b"killsis-history")
        return json.loads(raw)

    def append(self, peer, direction, text):
        rows = self.load()
        rows.append({"peer": peer, "dir": direction, "text": text, "ts": int(time.time())})
        salt = os.urandom(16)
        nonce = os.urandom(12)
        data = AESGCM(self._key(salt)).encrypt(nonce, json.dumps(rows).encode(), b"killsis-history")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps({"salt": b64(salt), "nonce": b64(nonce), "data": b64(data)}))


def ask_password(args):
    return args.password or os.environ.get("KILLSIS_CHAT_PASSWORD") or input("password: ")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="killsis-chat")
    ap.add_argument("--config")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("relay")
    p.add_argument("--host")
    p.add_argument("--port", type=int)
    p = sub.add_parser("init")
    p.add_argument("name")
    p.add_argument("--password")
    p = sub.add_parser("card")
    p.add_argument("--password")
    p = sub.add_parser("add-contact")
    p.add_argument("card_file")
    p.add_argument("--password")
    p = sub.add_parser("contacts")
    p = sub.add_parser("send")
    p.add_argument("peer")
    p.add_argument("text")
    p.add_argument("--password")
    p.add_argument("--wait", type=float, default=3)
    p = sub.add_parser("listen")
    p.add_argument("--password")
    p.add_argument("--seconds", type=float, default=0)
    args = ap.parse_args(argv)
    cfg = load_cfg(args.config)
    data = Path(cfg["data_dir"])
    data.mkdir(parents=True, exist_ok=True)
    ident_path = data / "identity.json"
    contacts_path = data / "contacts.json"

    if args.cmd == "relay":
        Relay(cfg).serve(args.host or cfg["relay_host"], args.port or cfg["relay_port"])
        return 0
    if args.cmd == "init":
        ident = Identity.new(args.name)
        ident.save(ident_path, ask_password(args), cfg)
        (data / "card.json").write_text(json.dumps(ident.card(), indent=2))
        print("identity created for", args.name)
        print("fingerprint:", ident.fingerprint())
        print("share data/card.json with contacts, verify the fingerprint out of band")
        return 0
    if args.cmd == "contacts":
        contacts = json.loads(contacts_path.read_text()) if contacts_path.exists() else {}
        for name, card in sorted(contacts.items()):
            print(name, fingerprint(ub64(card["sign"]), ub64(card["dh"])))
        return 0

    ident = Identity.load(ident_path, ask_password(args), cfg)
    if args.cmd == "card":
        print(json.dumps(ident.card(), indent=2))
        print("fingerprint:", ident.fingerprint())
        return 0
    if args.cmd == "add-contact":
        card = json.loads(Path(args.card_file).read_text())
        contacts = json.loads(contacts_path.read_text()) if contacts_path.exists() else {}
        contacts[card["name"]] = card
        contacts_path.write_text(json.dumps(contacts, indent=2))
        print("added", card["name"], fingerprint(ub64(card["sign"]), ub64(card["dh"])))
        print("compare this fingerprint with them over a channel you trust")
        return 0

    client = Client(cfg, ident)
    if contacts_path.exists():
        client.contacts = json.loads(contacts_path.read_text())
    hist = History(cfg, data / "history.json", ask_password(args)) if cfg["history_enabled"] else None
    client.connect()
    try:
        if args.cmd == "send":
            if args.peer not in client.contacts:
                print("unknown contact, add their card first")
                return 2
            client.open_session(args.peer)
            deadline = time.time() + args.wait
            while args.peer not in client.sessions and time.time() < deadline:
                time.sleep(0.05)
            mode = client.send_text(args.peer, args.text)
            if hist:
                hist.append(args.peer, "out", args.text)
            print("sent via", mode)
            time.sleep(0.3)
        elif args.cmd == "listen":
            print("listening as", ident.name, "ctrl-c to stop")
            end = time.time() + args.seconds if args.seconds else None
            seen = 0
            while end is None or time.time() < end:
                with client.lock:
                    fresh = client.inbox[seen:]
                    seen = len(client.inbox)
                for sender, text in fresh:
                    print("%s: %s" % (sender, text))
                    if hist and not sender.startswith("!"):
                        hist.append(sender, "in", text)
                time.sleep(0.1)
    except KeyboardInterrupt:
        pass
    finally:
        client.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
