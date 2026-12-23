"""DHT-lite placement: with peer exchange every relay learns (almost) all relays, so a mailbox / chunk
lives on the K relays whose id (sha256 of their transport key) is XOR-closest to the item's id. Sender
and receiver compute the same set independently -- no lookup traffic, nothing identity-related."""
import hashlib

def node_id(spub_hex: str) -> bytes: return hashlib.sha256(bytes.fromhex(spub_hex)).digest()

def closest(target: bytes, relays, k=3):
    """relays: iterable of (host, port, spub_hex)."""
    t = int.from_bytes(target, "big")
    return sorted(relays, key=lambda r: int.from_bytes(node_id(r[2]), "big") ^ t)[:k]
