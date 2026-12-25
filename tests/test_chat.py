import copy
import json
import socket
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import chat

CFG = dict(chat.DEFAULTS)
CFG["scrypt_n"] = 1024
CFG["rekey_every"] = 3


def make_pair():
    alice = chat.Identity.new("alice")
    bob = chat.Identity.new("bob")
    eph, hello = chat.Session.start(CFG, alice, bob.card())
    bob_sess, ack = chat.Session.accept(CFG, bob, alice.card(), hello)
    alice_sess = chat.Session.finish(CFG, alice, bob.card(), eph, ack)
    return alice, bob, alice_sess, bob_sess


def test_roundtrip():
    _, _, a, b = make_pair()
    text, reply = b.decrypt(a.encrypt("salut, merge?"))
    assert text == "salut, merge?" and reply is None
    text, _ = a.decrypt(b.encrypt("merge perfect"))
    assert text == "merge perfect"


def test_tamper_fails():
    _, _, a, b = make_pair()
    packet = a.encrypt("nu atinge")
    raw = bytearray(chat.ub64(packet["body"]))
    raw[10] ^= 1
    packet["body"] = chat.b64(bytes(raw))
    try:
        b.decrypt(packet)
        raise AssertionError("tampered packet accepted")
    except Exception:
        pass


def test_wrong_peer_fails():
    alice, bob, a, _ = make_pair()
    mallory = chat.Identity.new("mallory")
    eph, hello = chat.Session.start(CFG, mallory, bob.card())
    try:
        chat.Session.accept(CFG, bob, alice.card(), hello)
        raise AssertionError("forged hello accepted")
    except Exception:
        pass


def test_fingerprint_stable():
    alice = chat.Identity.new("alice")
    assert alice.fingerprint() == alice.fingerprint()
    assert len(alice.fingerprint().replace(" ", "")) == 40
    assert alice.fingerprint() != chat.Identity.new("alice").fingerprint()


def test_padding_buckets():
    _, _, a, _ = make_pair()
    sizes = set()
    for text in ("x", "y" * 100, "z" * 900):
        packet = a.encrypt(text)
        sizes.add(len(chat.ub64(packet["body"])))
    assert sizes == {272, 1040}, sizes


def test_rekey():
    _, _, a, b = make_pair()
    for i in range(3):
        text, _ = b.decrypt(a.encrypt("msg %d" % i))
        assert text == "msg %d" % i
    text, reply = b.decrypt(a.encrypt("cu rekey"))
    assert text == "cu rekey" and reply and "rekey_ack" in reply
    text, _ = a.decrypt(b.encrypt("", reply))
    assert text == ""
    text, _ = b.decrypt(a.encrypt("dupa rekey"))
    assert text == "dupa rekey"
    text, _ = a.decrypt(b.encrypt("si inapoi"))
    assert text == "si inapoi"


def test_sealed_offline():
    alice = chat.Identity.new("alice")
    bob = chat.Identity.new("bob")
    packet = chat.seal(CFG, alice, bob.card(), "offline secret")
    payload = chat.unseal(CFG, bob, packet)
    assert payload["t"] == "offline secret"
    assert payload["from"] == "alice"


def free_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def wait_for(fn, timeout=5):
    end = time.time() + timeout
    while time.time() < end:
        if fn():
            return True
        time.sleep(0.05)
    return False


def test_relay_and_offline_queue():
    with tempfile.TemporaryDirectory() as tmp:
        cfg = dict(CFG)
        cfg["queue_dir"] = str(Path(tmp) / "queue")
        cfg["relay_port"] = free_port()
        relay = chat.Relay(cfg)
        thread = threading.Thread(target=relay.serve, args=("127.0.0.1", cfg["relay_port"]), daemon=True)
        thread.start()
        time.sleep(0.2)
        alice_id = chat.Identity.new("alice")
        bob_id = chat.Identity.new("bob")
        alice = chat.Client(cfg, alice_id)
        alice.contacts["bob"] = bob_id.card()
        alice.connect()
        secret = "mesaj pe care relay-ul nu trebuie sa-l vada"
        mode = alice.send_text("bob", secret)
        assert mode == "sealed"
        time.sleep(0.4)
        stored = ""
        for path in Path(cfg["queue_dir"]).glob("*.jsonl"):
            stored += path.read_text()
        assert stored, "nothing queued"
        assert secret not in stored
        assert "salut" not in stored
        bob = chat.Client(cfg, bob_id)
        bob.contacts["alice"] = alice_id.card()
        bob.connect()
        assert wait_for(lambda: any(t == secret for _, t in bob.inbox)), bob.inbox
        alice.open_session("bob")
        assert wait_for(lambda: "bob" in alice.sessions and "alice" in bob.sessions)
        alice.send_text("bob", "acum live")
        assert wait_for(lambda: any(t == "acum live" for _, t in bob.inbox)), bob.inbox
        bob.send_text("alice", "primit")
        assert wait_for(lambda: any(t == "primit" for _, t in alice.inbox)), alice.inbox
        alice.close()
        bob.close()
        relay.stop()


def test_history_password():
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "history.json"
        hist = chat.History(CFG, path, "parola-buna")
        hist.append("bob", "out", "salut")
        hist.append("bob", "in", "hei")
        rows = chat.History(CFG, path, "parola-buna").load()
        assert [r["text"] for r in rows] == ["salut", "hei"]
        assert "salut" not in path.read_text()
        try:
            chat.History(CFG, path, "parola-gresita").load()
            raise AssertionError("wrong password accepted")
        except Exception:
            pass


def test_identity_storage():
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "identity.json"
        ident = chat.Identity.new("alice")
        ident.save(path, "pw123", CFG)
        loaded = chat.Identity.load(path, "pw123", CFG)
        assert loaded.fingerprint() == ident.fingerprint()
        try:
            chat.Identity.load(path, "nope", CFG)
            raise AssertionError("wrong password accepted")
        except Exception:
            pass


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    failed = 0
    for fn in tests:
        try:
            fn()
            print("ok", fn.__name__)
        except Exception as err:
            failed += 1
            print("FAIL", fn.__name__, err)
    print("%d/%d passed" % (len(tests) - failed, len(tests)))
    sys.exit(1 if failed else 0)
