import hashlib
from typing import Optional


def _sha256(data: bytes) -> bytes:
  return hashlib.sha256(data).digest()


def _hash_pair(left: bytes, right: bytes) -> bytes:
  return _sha256(b"\x01" + left + right)


class SparseMerkleTree:
  """Árbol de Merkle Disperso (SMT) de 256 bits con pruebas de inclusión y no-inclusión."""

  def __init__(self, depth: int = 256):
    self.depth = depth
    # Precalcular hashes por defecto desde nivel 0 (hoja vacía) hasta la raíz (nivel = depth)
    self.default_hashes: list[bytes] = [_sha256(b"\x00")]
    for lvl in range(depth):
      prev = self.default_hashes[lvl]
      self.default_hashes.append(_hash_pair(prev, prev))

    # Almacenamiento disperso: solo guarda nodos no vacíos (nivel, indice_nodo) -> digest
    self.nodes: dict[tuple[int, int], bytes] = {}
    self.leaves: dict[int, bytes] = {}

  @property
  def root(self) -> str:
    return self.nodes.get((self.depth, 0), self.default_hashes[self.depth]).hex()

  def address_to_key_index(self, address: str) -> int:
    digest = _sha256(address.lower().strip().encode("utf-8"))
    full_int = int.from_bytes(digest, byteorder="big")
    if self.depth == 256:
      return full_int
    return full_int >> (256 - self.depth)

  def get_leaf(self, address: str) -> Optional[bytes]:
    idx = self.address_to_key_index(address)
    return self.leaves.get(idx)

  def update(self, address: str, value: Optional[bytes]) -> str:
    """Inserta, actualiza o elimina una hoja en O(depth) recalculando la ruta hasta la raíz."""
    idx = self.address_to_key_index(address)

    if value is None or len(value) == 0:
      self.leaves.pop(idx, None)
      curr_hash = self.default_hashes[0]
      self.nodes.pop((0, idx), None)
    else:
      self.leaves[idx] = value
      curr_hash = _sha256(b"\x00" + value)
      self.nodes[(0, idx)] = curr_hash

    curr_idx = idx
    for lvl in range(self.depth):
      is_right = (curr_idx & 1) == 1
      sibling_idx = curr_idx - 1 if is_right else curr_idx + 1
      sibling_hash = self.nodes.get((lvl, sibling_idx), self.default_hashes[lvl])

      left_h = sibling_hash if is_right else curr_hash
      right_h = curr_hash if is_right else sibling_hash

      parent_idx = curr_idx >> 1
      parent_hash = _hash_pair(left_h, right_h)

      if parent_hash == self.default_hashes[lvl + 1]:
        self.nodes.pop((lvl + 1, parent_idx), None)
      else:
        self.nodes[(lvl + 1, parent_idx)] = parent_hash

      curr_hash = parent_hash
      curr_idx = parent_idx

    return self.root

  def generate_proof(self, address: str) -> dict:
    """Genera una prueba criptográfica de inclusión (si existe) o no-inclusión (si está vacía)."""
    idx = self.address_to_key_index(address)
    raw_val = self.leaves.get(idx, b"")
    siblings: list[str] = []

    curr_idx = idx
    for lvl in range(self.depth):
      sibling_idx = curr_idx ^ 1
      sib_hash = self.nodes.get((lvl, sibling_idx), self.default_hashes[lvl])
      siblings.append(sib_hash.hex())
      curr_idx >>= 1

    return {
        "address": address,
        "key_index": idx,
        "exists": len(raw_val) > 0,
        "value_hex": raw_val.hex(),
        "siblings": siblings,
        "root": self.root,
    }

  @staticmethod
  def verify_proof(proof: dict, expected_root: str) -> bool:
    """Verifica determinísticamente una prueba de inclusión o no-inclusión contra expected_root."""
    idx = int(proof["key_index"])
    raw_val = bytes.fromhex(proof["value_hex"])
    siblings = proof["siblings"]

    curr_hash = _sha256(b"\x00") if len(raw_val) == 0 else _sha256(b"\x00" + raw_val)

    curr_idx = idx
    for sib_hex in siblings:
      sib_hash = bytes.fromhex(sib_hex)
      if (curr_idx & 1) == 1:
        curr_hash = _hash_pair(sib_hash, curr_hash)
      else:
        curr_hash = _hash_pair(curr_hash, sib_hash)
      curr_idx >>= 1

    return curr_hash.hex() == expected_root
