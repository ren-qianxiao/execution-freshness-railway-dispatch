# -*- coding: utf-8 -*-
"""SM2/SM3 + Indexed Merkle Tree prototype, micro-benchmarks, and security tests.

Implements the v6 decoupled dispatch command protocol using real OpenSSL 3.5.5
SM2 signatures and Python stdlib SM3 digests with distinct keys for Centre (C),
Dispatcher (D), and Station (S):
  - Epoch certificate C_e = (e, t_e, r_e, h_{e-1}, sigma_C)
  - Immutable dispatcher envelope E_hat_m = (m, lease_id, exec_mode, sigma_D)
  - Refreshable freshness attachment P_{m,e0} = (C_{e0}, pi_0)
  - Pure-SM3 Indexed Merkle Tree (IMT) non-membership proofs (domain-separated)
  - Cost-ordered Checks 1-8, delay-DoS separation, monotonic clock & high-water-mark
    rollback protection, window-pruned active revocation log, one-shot replay
    guard, batch refresh & GSM-R/LTE-R bandwidth benchmarks, corrected TCP loopback
    round-trip measurement, and 15 local protocol regression checks.
"""
import bisect
from concurrent.futures import ThreadPoolExecutor
import ctypes
import ctypes.util
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import time

from artifact_paths import output_parser, prepare_output


OPENSSL_VERSION = "3.5.5"


def load_crypto(executable: Path, explicit_library: Path | None):
    if explicit_library is not None:
        path = explicit_library.resolve(strict=True)
    elif os.name == "nt":
        path = executable.with_name("libcrypto-3-x64.dll").resolve(strict=True)
    else:
        path = ctypes.util.find_library("crypto")
        if not path:
            raise RuntimeError("No libcrypto found. Supply its path with --libcrypto.")

    if os.name == "nt":
        with os.add_dll_directory(str(path.parent)):
            lib = ctypes.CDLL(str(path))
    else:
        lib = ctypes.CDLL(str(path))

    pointer = ctypes.c_void_p
    string = ctypes.c_char_p
    size = ctypes.c_size_t
    for name, result, args in (
        ("BIO_new_mem_buf", pointer, [string, ctypes.c_int]),
        ("BIO_free", ctypes.c_int, [pointer]),
        ("PEM_read_bio_PrivateKey", pointer, [pointer] * 4),
        ("PEM_read_bio_PUBKEY", pointer, [pointer] * 4),
        ("EVP_PKEY_free", None, [pointer]),
        ("EVP_MD_CTX_new", pointer, []),
        ("EVP_sm3", pointer, []),
        ("EVP_DigestSignInit", ctypes.c_int, [pointer] * 5),
        ("EVP_DigestSign", ctypes.c_int, [pointer, string, ctypes.POINTER(size), string, size]),
        ("EVP_DigestVerifyInit", ctypes.c_int, [pointer] * 5),
        ("EVP_DigestVerify", ctypes.c_int, [pointer, string, size, string, size]),
        ("EVP_MD_CTX_free", None, [pointer]),
        ("OpenSSL_version", string, [ctypes.c_int]),
    ):
        function = getattr(lib, name)
        function.restype = result
        function.argtypes = args
    version = lib.OpenSSL_version(0).decode("ascii")
    if version.split()[:2] != ["OpenSSL", OPENSSL_VERSION]:
        raise RuntimeError(f"Expected libcrypto {OPENSSL_VERSION}. Loaded {version}.")
    return lib


def _load_key(filename: Path, is_pub: bool):
    data = filename.read_bytes()
    bio = _LIB.BIO_new_mem_buf(data, len(data))
    if not bio:
        raise RuntimeError(f"Failed to read benchmark key: {filename.name}")
    try:
        fn = _LIB.PEM_read_bio_PUBKEY if is_pub else _LIB.PEM_read_bio_PrivateKey
        key = fn(bio, None, None, None)
        if not key:
            raise RuntimeError(f"Failed to parse benchmark key: {filename.name}")
        return key
    finally:
        _LIB.BIO_free(bio)


def initialize_benchmark_crypto(executable: Path, library: Path | None):
    global _LIB, EVP_SM3_PTR, C_PRIV, C_PUB, D_PRIV, D_PUB, S_PRIV, S_PUB
    version = subprocess.run([str(executable), "version"], check=True, capture_output=True,
                             text=True, timeout=30).stdout.split()
    if version[:2] != ["OpenSSL", OPENSSL_VERSION]:
        raise RuntimeError(f"Expected the OpenSSL {OPENSSL_VERSION} executable.")
    _LIB = load_crypto(executable, library)
    EVP_SM3_PTR = _LIB.EVP_sm3()
    try:
        hashlib.new("sm3")
    except ValueError as exc:
        raise RuntimeError("This benchmark requires a Python build with hashlib SM3 support.") from exc

    keys = []
    try:
        with tempfile.TemporaryDirectory(prefix="freshness-bench-") as directory:
            for role in ("centre", "dispatcher", "station"):
                private = f"{role}.key"
                public = f"{role}.pub"
                for args in (["genpkey", "-algorithm", "SM2", "-out", private],
                             ["pkey", "-in", private, "-pubout", "-out", public]):
                    subprocess.run([str(executable), *args], cwd=directory, check=True, timeout=30)
                keys.append(_load_key(Path(directory) / private, False))
                keys.append(_load_key(Path(directory) / public, True))
    except BaseException:
        for key in keys:
            _LIB.EVP_PKEY_free(key)
        raise
    C_PRIV, C_PUB, D_PRIV, D_PUB, S_PRIV, S_PUB = keys
    return keys


def get_platform_info() -> dict:
    return {
        "cpu": os.environ.get("PROCESSOR_IDENTIFIER") or platform.processor() or platform.machine(),
        "logical_cores": os.cpu_count(),
        "os": f"{platform.system()} {platform.release()} ({platform.version()})",
        "architecture": platform.machine(),
        "python": platform.python_version(),
        "openssl": _LIB.OpenSSL_version(0).decode("utf-8", errors="ignore"),
        "python_openssl": ssl.OPENSSL_VERSION,
    }


def sm3(data: bytes) -> bytes:
    return hashlib.new("sm3", data).digest()


def sm2_sign(priv_key, msg: bytes) -> bytes:
    ctx = _LIB.EVP_MD_CTX_new()
    try:
        if _LIB.EVP_DigestSignInit(ctx, None, EVP_SM3_PTR, None, priv_key) != 1:
            raise RuntimeError("EVP_DigestSignInit failed")
        n = ctypes.c_size_t(0)
        if _LIB.EVP_DigestSign(ctx, None, ctypes.byref(n), msg, len(msg)) != 1:
            raise RuntimeError("EVP_DigestSign size query failed")
        buf = ctypes.create_string_buffer(n.value)
        n2 = ctypes.c_size_t(n.value)
        if _LIB.EVP_DigestSign(ctx, buf, ctypes.byref(n2), msg, len(msg)) != 1:
            raise RuntimeError("EVP_DigestSign failed")
        return buf.raw[: n2.value]
    finally:
        _LIB.EVP_MD_CTX_free(ctx)


def sm2_verify(pub_key, msg: bytes, sig: bytes) -> bool:
    if not sig:
        return False
    ctx = _LIB.EVP_MD_CTX_new()
    try:
        if _LIB.EVP_DigestVerifyInit(ctx, None, EVP_SM3_PTR, None, pub_key) != 1:
            return False
        return _LIB.EVP_DigestVerify(ctx, sig, len(sig), msg, len(msg)) == 1
    finally:
        _LIB.EVP_MD_CTX_free(ctx)


def _leaf_hash(low: bytes, nxt: bytes) -> bytes:
    return sm3(b"\x00L" + low + nxt)


def _node_hash(left: bytes, right: bytes) -> bytes:
    return sm3(b"\x01N" + left + right)


EMPTY_SENTINEL = b"\x00" * 32
MAX_SENTINEL = b"\xff" * 32
ZERO_NODE = b"\x00" * 32


class IndexedMerkleTree:
    """Pure-SM3 append-only Indexed Merkle Tree (IMT) supporting non-membership proofs."""

    def __init__(self, initial_ids=()):
        sorted_hashes = sorted({sm3(x) for x in initial_ids})
        sorted_hashes = [h for h in sorted_hashes if EMPTY_SENTINEL < h < MAX_SENTINEL]

        if not sorted_hashes:
            self.leaves = [(EMPTY_SENTINEL, MAX_SENTINEL)]
        else:
            self.leaves = [(EMPTY_SENTINEL, sorted_hashes[0])]
            for idx in range(len(sorted_hashes) - 1):
                self.leaves.append((sorted_hashes[idx], sorted_hashes[idx + 1]))
            self.leaves.append((sorted_hashes[-1], MAX_SENTINEL))

        self.sorted_lows = sorted((leaf[0], i) for i, leaf in enumerate(self.leaves))
        self.low_keys = [item[0] for item in self.sorted_lows]
        self._rebuild_tree()

    def _rebuild_tree(self):
        n = len(self.leaves)
        self.depth = max(1, (n - 1).bit_length())
        cap = 1 << self.depth
        level = [_leaf_hash(lo, nx) for lo, nx in self.leaves]
        if len(level) < cap:
            level.extend([ZERO_NODE] * (cap - len(level)))
        self.levels = [level]
        cur = level
        for _ in range(self.depth):
            nxt = [_node_hash(cur[i], cur[i + 1]) for i in range(0, len(cur), 2)]
            self.levels.append(nxt)
            cur = nxt

    @property
    def root(self) -> bytes:
        return self.levels[-1][0]

    def _update_leaf_path(self, leaf_idx: int):
        h = _leaf_hash(*self.leaves[leaf_idx])
        self.levels[0][leaf_idx] = h
        idx = leaf_idx
        for d in range(self.depth):
            left = self.levels[d][idx & ~1]
            right = self.levels[d][idx | 1]
            parent_idx = idx >> 1
            self.levels[d + 1][parent_idx] = _node_hash(left, right)
            idx = parent_idx

    def _find_interval(self, target_hash: bytes):
        pos = bisect.bisect_right(self.low_keys, target_hash) - 1
        if pos < 0:
            raise ValueError("Target below minimum sentinel")
        low, leaf_idx = self.sorted_lows[pos]
        lo, nx = self.leaves[leaf_idx]
        assert lo == low
        return pos, leaf_idx, lo, nx

    def insert(self, cmd_id: bytes) -> bytes:
        h = sm3(cmd_id)
        pos, p_idx, lo, nx = self._find_interval(h)
        if h == lo:
            return self.root
        assert lo < h < nx
        new_idx = len(self.leaves)
        self.leaves[p_idx] = (lo, h)
        self.leaves.append((h, nx))
        self.sorted_lows.insert(pos + 1, (h, new_idx))
        self.low_keys.insert(pos + 1, h)

        if new_idx >= (1 << self.depth):
            self._rebuild_tree()
        else:
            self._update_leaf_path(p_idx)
            self._update_leaf_path(new_idx)
        return self.root

    def prove_non_membership(self, cmd_id: bytes) -> bytes:
        h = sm3(cmd_id)
        _, leaf_idx, lo, nx = self._find_interval(h)
        if not (lo < h < nx):
            raise ValueError("Command ID is a member of the revoked set")
        siblings = []
        idx = leaf_idx
        for d in range(self.depth):
            siblings.append(self.levels[d][idx ^ 1])
            idx >>= 1
        return struct.pack(">32s32sI", lo, nx, leaf_idx) + b"".join(siblings)

    @staticmethod
    def verify_non_membership(cmd_id: bytes, proof_bytes: bytes, root: bytes) -> bool:
        if len(proof_bytes) < 68 or (len(proof_bytes) - 68) % 32 != 0:
            return False
        lo, nx, leaf_idx = struct.unpack(">32s32sI", proof_bytes[:68])
        depth = (len(proof_bytes) - 68) // 32
        if depth == 0 or leaf_idx >= (1 << depth):
            return False
        h = sm3(cmd_id)
        if not (lo < h < nx):
            return False
        cur = _leaf_hash(lo, nx)
        idx = leaf_idx
        for d in range(depth):
            sib = proof_bytes[68 + 32 * d : 68 + 32 * (d + 1)]
            if idx & 1:
                cur = _node_hash(sib, cur)
            else:
                cur = _node_hash(cur, sib)
            idx >>= 1
        return cur == root


class CompactRadixSMT256:
    """Path-compressed (shortcut) 256-bit SM3 Sparse Merkle Tree (Diem/Celestia-style).

    Singletons shortcut empty subtrees via domain-separated leaf-branch hash
    H(0x01 || key_256 || leaf_h), scaling real full-tree construction to N=10^6
    while preserving 256-bit key collision resistance.
    """

    EMPTY_LEAF = b"\x00" * 32

    @staticmethod
    def _shortcut_hash(key_int: int, leaf_h: bytes) -> bytes:
        return sm3(b"\x01" + key_int.to_bytes(32, "big") + leaf_h)

    def __init__(self, cmd_ids: list):
        self.leaves = {}
        self.nodes = {}   # (height, prefix) -> hash
        self.single = {}  # (height, prefix) -> (key_int, leaf_h)
        items = []
        for cid in cmd_ids:
            k = int.from_bytes(sm3(cid), "big")
            lh = sm3(b"\x00" + k.to_bytes(32, "big"))
            self.leaves[k] = lh
            items.append((k, lh))
        items.sort(key=lambda x: x[0])
        dedup = []
        for k, lh in items:
            if not dedup or dedup[-1][0] != k:
                dedup.append((k, lh))
        self.root = self._build(dedup, 256, 0)

    def _build(self, items: list, height: int, prefix: int) -> bytes:
        if not items:
            return self.EMPTY_LEAF
        if height == 0:
            return items[0][1]
        if len(items) == 1:
            k, lh = items[0]
            self.single[(height, prefix)] = (k, lh)
            return self._shortcut_hash(k, lh)
        mid_bit = 1 << (height - 1)
        pivot = (prefix << height) | mid_bit
        lo, hi = 0, len(items)
        while lo < hi:
            m = (lo + hi) // 2
            if items[m][0] < pivot:
                lo = m + 1
            else:
                hi = m
        left_h = self._build(items[:lo], height - 1, prefix << 1)
        right_h = self._build(items[lo:], height - 1, (prefix << 1) | 1)
        h_val = _node_hash(left_h, right_h)
        self.nodes[(height, prefix)] = h_val
        return h_val

    def _get_hash(self, height: int, prefix: int) -> bytes:
        if height == 0:
            return self.leaves.get(prefix, self.EMPTY_LEAF)
        val = self.nodes.get((height, prefix))
        if val is not None:
            return val
        s = self.single.get((height, prefix))
        if s is not None:
            return self._shortcut_hash(s[0], s[1])
        return self.EMPTY_LEAF

    def prove_non_membership(self, cmd_id: bytes) -> bytes:
        k = int.from_bytes(sm3(cmd_id), "big")
        if k in self.leaves:
            raise ValueError("cmd_id exists in CompactRadixSMT256")
        cur_h, cur_p = 256, 0
        sibs = []
        term_tag = 0
        term_k = b"\x00" * 32
        term_lh = b"\x00" * 32
        while cur_h > 0:
            if (cur_h, cur_p) in self.nodes:
                bit = (k >> (cur_h - 1)) & 1
                sib_p = (cur_p << 1) | (bit ^ 1)
                sibs.append((bit, self._get_hash(cur_h - 1, sib_p)))
                cur_p = (cur_p << 1) | bit
                cur_h -= 1
            elif (cur_h, cur_p) in self.single:
                sk, slh = self.single[(cur_h, cur_p)]
                term_tag = 1
                term_k = sk.to_bytes(32, "big")
                term_lh = slh
                break
            else:
                break
        # Encode: tag(1B) + term_k(32B) + term_lh(32B) + depth(1B) + bits(ceil(d/8)) + d*32B sibs
        d = len(sibs)
        bitmask = bytearray((d + 7) // 8)
        sib_bytes = []
        for idx, (bit, sh) in enumerate(sibs):
            if bit:
                bitmask[idx >> 3] |= 1 << (idx & 7)
            sib_bytes.append(sh)
        return struct.pack(">B32s32sB", term_tag, term_k, term_lh, d) + bytes(bitmask) + b"".join(sib_bytes)

    @classmethod
    def verify_non_membership(cls, cmd_id: bytes, proof: bytes, root: bytes) -> bool:
        if len(proof) < 66:
            return False
        term_tag, term_k_bytes, term_lh, d = struct.unpack(">B32s32sB", proof[:66])
        bm_len = (d + 7) // 8
        if len(proof) != 66 + bm_len + 32 * d:
            return False
        k = int.from_bytes(sm3(cmd_id), "big")
        if term_tag == 0:
            cur = cls.EMPTY_LEAF
        elif term_tag == 1:
            sk = int.from_bytes(term_k_bytes, "big")
            if sk == k:
                return False
            cur = cls._shortcut_hash(sk, term_lh)
        else:
            return False
        bitmask = proof[66 : 66 + bm_len]
        sib_off = 66 + bm_len
        for idx in range(d - 1, -1, -1):
            sib = proof[sib_off + 32 * idx : sib_off + 32 * (idx + 1)]
            bit = (bitmask[idx >> 3] >> (idx & 7)) & 1
            expected_bit = (k >> (255 - idx)) & 1
            if bit != expected_bit:
                return False
            cur = _node_hash(sib, cur) if bit else _node_hash(cur, sib)
        return cur == root

    def insert(self, cmd_id: bytes):
        k = int.from_bytes(sm3(cmd_id), "big")
        lh = sm3(b"\x00" + k.to_bytes(32, "big"))
        if k in self.leaves:
            return
        self.leaves[k] = lh
        cur_h, cur_p = 256, 0
        path = []
        while cur_h > 0:
            if (cur_h, cur_p) in self.nodes:
                bit = (k >> (cur_h - 1)) & 1
                sib_p = (cur_p << 1) | (bit ^ 1)
                path.append((cur_h, cur_p, bit, self._get_hash(cur_h - 1, sib_p)))
                cur_p = (cur_p << 1) | bit
                cur_h -= 1
            elif (cur_h, cur_p) in self.single:
                sk, slh = self.single.pop((cur_h, cur_p))
                while cur_h > 0:
                    b_k = (k >> (cur_h - 1)) & 1
                    b_s = (sk >> (cur_h - 1)) & 1
                    if b_k != b_s:
                        if cur_h - 1 > 0:
                            self.single[(cur_h - 1, (cur_p << 1) | b_s)] = (sk, slh)
                            self.single[(cur_h - 1, (cur_p << 1) | b_k)] = (k, lh)
                        sib_h = slh if cur_h - 1 == 0 else self._shortcut_hash(sk, slh)
                        path.append((cur_h, cur_p, b_k, sib_h))
                        cur = lh if cur_h - 1 == 0 else self._shortcut_hash(k, lh)
                        break
                    else:
                        path.append((cur_h, cur_p, b_k, self.EMPTY_LEAF))
                        cur_p = (cur_p << 1) | b_k
                        cur_h -= 1
                else:
                    cur = lh
                break
            else:
                self.single[(cur_h, cur_p)] = (k, lh)
                cur = self._shortcut_hash(k, lh)
                break
        else:
            cur = lh
        for h, p, bit, sib_h in reversed(path):
            cur = _node_hash(sib_h, cur) if bit else _node_hash(cur, sib_h)
            self.nodes[(h, p)] = cur
        self.root = cur


class SparseMerkleTree256:
    """Standard 256-level SM3 Sparse Merkle Tree (SMT-256) external baseline.

    Supports exact cryptographic 256-level root construction, incremental updates,
    both uncompressed (8,224 B) and bitmap-compressed non-membership proofs, and
    full 256-step SM3 verification.
    """

    DEPTH = 256
    EMPTY_LEAF = b"\x00" * 32
    _EMPTY_HASHES = None

    @classmethod
    def empty_hashes(cls):
        if cls._EMPTY_HASHES is None:
            eh = [cls.EMPTY_LEAF]
            for _ in range(cls.DEPTH):
                eh.append(_node_hash(eh[-1], eh[-1]))
            cls._EMPTY_HASHES = eh
        return cls._EMPTY_HASHES

    @classmethod
    def _singleton_hash(cls, key_int: int, leaf_h: bytes, height: int) -> bytes:
        eh = cls.empty_hashes()
        cur = leaf_h
        for h in range(height):
            if (key_int >> h) & 1:
                cur = _node_hash(eh[h], cur)
            else:
                cur = _node_hash(cur, eh[h])
        return cur

    def __init__(self, cmd_ids: list):
        self.empty = self.empty_hashes()
        self.leaves = {}  # key_int -> leaf_h
        self.nodes = {}   # (height, prefix_int) -> hash for multi-leaf subtrees
        self.single = {}  # (height, prefix_int) -> (key_int, leaf_h)
        items = []
        for cid in cmd_ids:
            k = int.from_bytes(sm3(cid), "big")
            lh = sm3(b"\x00" + k.to_bytes(32, "big"))
            self.leaves[k] = lh
            items.append((k, lh))
        items.sort(key=lambda x: x[0])
        # Deduplicate sorted keys if any
        dedup = []
        for k, lh in items:
            if not dedup or dedup[-1][0] != k:
                dedup.append((k, lh))
        self.root = self._build(dedup, self.DEPTH, 0)

    def _build(self, items: list, height: int, prefix: int) -> bytes:
        if not items:
            return self.empty[height]
        if height == 0:
            return items[0][1]
        if len(items) == 1:
            k, lh = items[0]
            self.single[(height, prefix)] = (k, lh)
            return self._singleton_hash(k, lh, height)
        # Partition at bit (height - 1)
        mid_bit = 1 << (height - 1)
        base = prefix << height
        pivot = base | mid_bit
        lo, hi = 0, len(items)
        while lo < hi:
            m = (lo + hi) // 2
            if items[m][0] < pivot:
                lo = m + 1
            else:
                hi = m
        left_h = self._build(items[:lo], height - 1, prefix << 1)
        right_h = self._build(items[lo:], height - 1, (prefix << 1) | 1)
        h_val = _node_hash(left_h, right_h)
        self.nodes[(height, prefix)] = h_val
        return h_val

    def _get_hash(self, height: int, prefix: int) -> bytes:
        if height == 0:
            return self.leaves.get(prefix, self.EMPTY_LEAF)
        val = self.nodes.get((height, prefix))
        if val is not None:
            return val
        s = self.single.get((height, prefix))
        if s is not None:
            return self._singleton_hash(s[0], s[1], height)
        return self.empty[height]

    def _collect_siblings(self, key_int: int) -> list:
        """Walk top-down from height 256 to 1, collecting sibling hashes bottom-up."""
        sibs_top_down = []
        cur_h = self.DEPTH
        cur_p = 0
        while cur_h > 0:
            if (cur_h, cur_p) in self.nodes:
                bit = (key_int >> (cur_h - 1)) & 1
                sib_p = (cur_p << 1) | (bit ^ 1)
                sibs_top_down.append(self._get_hash(cur_h - 1, sib_p))
                cur_p = (cur_p << 1) | bit
                cur_h -= 1
            elif (cur_h, cur_p) in self.single:
                sk, slh = self.single[(cur_h, cur_p)]
                # Divergence height or identical leaf
                diff = sk ^ key_int
                if diff == 0:
                    # Key is in tree; collect siblings along path
                    while cur_h > 0:
                        bit = (key_int >> (cur_h - 1)) & 1
                        sibs_top_down.append(self.empty[cur_h - 1])
                        cur_h -= 1
                else:
                    div_bit = diff.bit_length() - 1  # highest differing bit (< cur_h)
                    # Above divergence: both follow same prefix, sibling is empty
                    while cur_h - 1 > div_bit:
                        sibs_top_down.append(self.empty[cur_h - 1])
                        cur_h -= 1
                    # At divergence height (cur_h - 1 == div_bit): sibling holds singleton
                    sibs_top_down.append(self._singleton_hash(sk, slh, div_bit))
                    cur_h -= 1
                    while cur_h > 0:
                        sibs_top_down.append(self.empty[cur_h - 1])
                        cur_h -= 1
                break
            else:
                # Entire subtree is empty
                while cur_h > 0:
                    sibs_top_down.append(self.empty[cur_h - 1])
                    cur_h -= 1
                break
        sibs_top_down.reverse()  # bottom-up: height 0 .. 255
        return sibs_top_down

    def prove_non_membership(self, cmd_id: bytes) -> tuple:
        """Return (raw_proof_bytes, compressed_proof_bytes)."""
        k = int.from_bytes(sm3(cmd_id), "big")
        if k in self.leaves:
            raise ValueError("cmd_id exists in SMT-256")
        sibs = self._collect_siblings(k)
        raw_proof = self.EMPTY_LEAF + b"".join(sibs)  # 32 + 256*32 = 8224 B
        bitmap = bytearray(32)
        non_empty = []
        for h, s in enumerate(sibs):
            if s != self.empty[h]:
                bitmap[h >> 3] |= 1 << (h & 7)
                non_empty.append(s)
        comp_proof = self.EMPTY_LEAF + bytes(bitmap) + b"".join(non_empty)
        return raw_proof, comp_proof

    @classmethod
    def verify_non_membership(cls, cmd_id: bytes, comp_proof: bytes, root: bytes) -> bool:
        if len(comp_proof) < 64 or (len(comp_proof) - 64) % 32 != 0:
            return False
        leaf_val = comp_proof[:32]
        if leaf_val != cls.EMPTY_LEAF:
            return False
        bitmap = comp_proof[32:64]
        eh = cls.empty_hashes()
        k = int.from_bytes(sm3(cmd_id), "big")
        cur = leaf_val
        offset = 64
        for h in range(cls.DEPTH):
            if (bitmap[h >> 3] >> (h & 7)) & 1:
                if offset + 32 > len(comp_proof):
                    return False
                sib = comp_proof[offset : offset + 32]
                offset += 32
            else:
                sib = eh[h]
            if (k >> h) & 1:
                cur = _node_hash(sib, cur)
            else:
                cur = _node_hash(cur, sib)
        return offset == len(comp_proof) and cur == root

    def insert(self, cmd_id: bytes):
        k = int.from_bytes(sm3(cmd_id), "big")
        lh = sm3(b"\x00" + k.to_bytes(32, "big"))
        if k in self.leaves:
            return
        sibs = self._collect_siblings(k)
        # Materialize path nodes bottom-up and update root
        self.leaves[k] = lh
        # Push down any singleton encountered on the path
        cur_h = self.DEPTH
        cur_p = 0
        while cur_h > 0:
            if (cur_h, cur_p) in self.single:
                sk, slh = self.single.pop((cur_h, cur_p))
                # Move singleton down to the child on sk's side
                s_bit = (sk >> (cur_h - 1)) & 1
                if cur_h - 1 > 0:
                    self.single[(cur_h - 1, (cur_p << 1) | s_bit)] = (sk, slh)
            bit = (k >> (cur_h - 1)) & 1
            cur_p = (cur_p << 1) | bit
            cur_h -= 1
        cur = lh
        for h in range(self.DEPTH):
            sib = sibs[h]
            if (k >> h) & 1:
                cur = _node_hash(sib, cur)
            else:
                cur = _node_hash(cur, sib)
            prefix_up = k >> (h + 1)
            self.nodes[(h + 1, prefix_up)] = cur
        self.root = cur


def encode_epoch_body(e: int, t_e_sec: int, r_e: bytes, h_prev: bytes) -> bytes:
    return struct.pack(">QQ32s32s", e, t_e_sec, r_e, h_prev)


def pack_epoch_cert(e: int, t_e_sec: int, r_e: bytes, h_prev: bytes) -> bytes:
    body = encode_epoch_body(e, t_e_sec, r_e, h_prev)
    sig = sm2_sign(C_PRIV, body)
    return body + struct.pack(">H", len(sig)) + sig


def unpack_epoch_cert(cert_bytes: bytes):
    if len(cert_bytes) < 82:
        return None
    e, t_e_sec, r_e, h_prev = struct.unpack(">QQ32s32s", cert_bytes[:80])
    (slen,) = struct.unpack(">H", cert_bytes[80:82])
    if len(cert_bytes) != 82 + slen:
        return None
    sig = cert_bytes[82:]
    return e, t_e_sec, r_e, h_prev, cert_bytes[:80], sig


def pack_dispatcher_envelope(
    cmd_id: bytes,
    cmd_family: str,
    version: int,
    sup_id: bytes,
    stations: list,
    t_s: int,
    t_end: int,
    body: str,
    lease_id: int,
    exec_mode: str = "persistent",
) -> dict:
    payload_obj = {
        "id": cmd_id.hex(),
        "family": cmd_family,
        "v": version,
        "sup": sup_id.hex() if sup_id else "",
        "S": sorted(stations),
        "t_s": t_s,
        "t_end": t_end,
        "body": body,
        "lease_id": lease_id,
        "exec_mode": exec_mode,
    }
    raw_msg = json.dumps(payload_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig_d = sm2_sign(D_PRIV, raw_msg)
    return {"payload": payload_obj, "raw": raw_msg, "sig_d": sig_d}


class StationState:
    def __init__(self, station_id: str, delta_sec: int = 30, lease_sec: int = 1800):
        self.station_id = station_id
        self.delta_sec = delta_sec
        self.lease_sec = lease_sec
        self.e_local = 0
        self.e_sync = 0
        self.t_local_ep = 0
        self.c_local_hash = b"\x00" * 32
        self.t_hwm = 0
        self.t_anchor_ep = None
        self.mono_anchor_ep = None
        self.seen_epochs = {}          # e -> sm3(cert_bytes)
        self.revoked_entries = {}      # cmd_id -> t_end (window-pruned)
        self.superseded_entries = {}   # cmd_id -> t_end (window-pruned)
        self.executed_ids = {}         # cmd_id -> t_end for one-shot replay guard
        self.latest_versions = {}      # cmd_family -> max_version
        self.mode = "FRESH"
        self.clean_shutdown = True
        self.audit_log = []

    def checkpoint_hwm(self, now_local: int):
        """Persist wall-clock high-water mark periodically during disconnected operation."""
        if self.mode != "UNCERTAIN" and now_local > self.t_hwm:
            self.t_hwm = now_local

    def handle_power_loss_reboot(self, wall_now_after_reboot: int, clean: bool = False) -> str:
        """Reset volatile monotonic anchor on reboot and enforce fail-safe clock lock if unclean or rolled back."""
        self.mono_anchor_ep = None
        if not clean or (self.t_hwm > 0 and wall_now_after_reboot < self.t_hwm - self.delta_sec):
            self.mode = "UNCERTAIN"
            return "REJECT_UNCERTAIN_CLOCK"
        return "REBOOT_OK"

    def prune_expired(self, now_local: int):
        """Remove active revocation/one-shot entries whose business windows have closed."""
        self.revoked_entries = {k: te for k, te in self.revoked_entries.items() if te >= now_local}
        self.superseded_entries = {k: te for k, te in self.superseded_entries.items() if te >= now_local}
        self.executed_ids = {k: te for k, te in self.executed_ids.items() if te >= now_local}

    def receive_epoch(self, cert_bytes: bytes, now_local: int, mono_now: int = None, is_resync: bool = False) -> str:
        parsed = unpack_epoch_cert(cert_bytes)
        if parsed is None:
            return "REJECT_BAD_EPOCH"
        e, t_e_sec, r_e, h_prev, body, sig = parsed
        if not sm2_verify(C_PUB, body, sig):
            return "REJECT_BAD_EPOCH"
        cert_h = sm3(cert_bytes)
        if e in self.seen_epochs and self.seen_epochs[e] != cert_h:
            return "DETECT_EQUIVOCATION"
        if e < self.e_local or t_e_sec < self.t_local_ep:
            return "REJECT_ROLLBACK"
        if self.e_local > 0 and e == self.e_local + 1 and h_prev != self.c_local_hash:
            return "DETECT_EQUIVOCATION"
        # Split delayed packet vs backward clock skew to prevent delay-induced DoS lockouts
        if now_local < t_e_sec - self.delta_sec:
            self.mode = "UNCERTAIN"
            return "REJECT_UNCERTAIN_CLOCK"
        if now_local > t_e_sec + self.delta_sec:
            return "REJECT_DELAYED_EPOCH"

        self.seen_epochs[e] = cert_h
        self.e_local = e
        if is_resync or self.e_sync == 0:
            self.e_sync = e
        self.t_local_ep = t_e_sec
        self.c_local_hash = cert_h
        self.t_hwm = max(self.t_hwm, now_local)
        self.t_anchor_ep = t_e_sec
        self.mono_anchor_ep = mono_now
        if self.mode in ("STALE", "UNCERTAIN", "RECOVERY"):
            self.mode = "FRESH"
        self.prune_expired(now_local)
        return "EPOCH_OK"

    def sync_revocation_delta(self, revoked_items: list, now_local: int, resync_epoch: int = None):
        """Apply incremental active revocations (with expiry timestamps) during recovery/sync."""
        for cmd_id, t_end in revoked_items:
            if t_end >= now_local:
                self.revoked_entries[cmd_id] = max(self.revoked_entries.get(cmd_id, 0), t_end)
        if resync_epoch is not None and resync_epoch > self.e_sync:
            self.e_sync = resync_epoch
        self.prune_expired(now_local)

    def sign_receipt(self, outcome: str, cmd_id_hex: str, e0: int, now_local: int) -> bytes:
        rec = f"{self.station_id}|{outcome}|{cmd_id_hex}|{e0}|{now_local}".encode("utf-8")
        return sm2_sign(S_PRIV, rec)

    def verify_and_execute(
        self,
        env: dict,
        cert_bytes: bytes,
        proof_bytes: bytes,
        now_local: int,
        mono_now: int = None,
    ) -> str:
        """Cost-ordered Checks 1-8: cheap local filters first, SM2/IMT crypto next, clock/lease last."""
        p = env["payload"]
        cmd_id = bytes.fromhex(p["id"])

        # Check 1 (cheap): recipient station membership & effective window [t_s, t_end]
        if self.station_id not in p["S"]:
            self.audit_log.append(("REJECT_WRONG_STATION", p["id"], now_local))
            return "REJECT_WRONG_STATION"
        if not (p["t_s"] <= now_local <= p["t_end"]):
            self.audit_log.append(("REJECT_OUT_OF_WINDOW", p["id"], now_local))
            return "REJECT_OUT_OF_WINDOW"

        # Check 2 (cheap O(1)): supersession chain, one-shot replay guard, active revocation log
        fam = p["family"]
        cur_v = self.latest_versions.get(fam, 0)
        if p["v"] < cur_v or cmd_id in self.superseded_entries:
            self.audit_log.append(("REJECT_SUPERSEDED", p["id"], now_local))
            return "REJECT_SUPERSEDED"
        if p.get("exec_mode", "persistent") == "one_shot" and cmd_id in self.executed_ids:
            self.audit_log.append(("REJECT_REPLAYED", p["id"], now_local))
            return "REJECT_REPLAYED"
        if cmd_id in self.revoked_entries:
            self.audit_log.append(("REJECT_REVOKED", p["id"], now_local))
            return "REJECT_REVOKED"

        # Check 3 (cheap): local mode & persistent high-water-mark clock rollback check
        if self.mode == "UNCERTAIN" or (self.t_hwm > 0 and now_local < self.t_hwm - self.delta_sec):
            self.mode = "UNCERTAIN"
            self.audit_log.append(("REJECT_UNCERTAIN_CLOCK", p["id"], now_local))
            return "REJECT_UNCERTAIN_CLOCK"

        # Check 4 (SM2 verify): dispatcher immutable core envelope signature
        raw_expected = json.dumps(p, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if raw_expected != env["raw"] or not sm2_verify(D_PUB, env["raw"], env["sig_d"]):
            self.audit_log.append(("REJECT_FORGERY", p["id"], now_local))
            return "REJECT_FORGERY"

        # Check 5 (SM2 verify + chain): epoch cert verification, anti-equivocation, sync floor
        parsed = unpack_epoch_cert(cert_bytes)
        if parsed is None:
            self.audit_log.append(("REJECT_BAD_EPOCH", p["id"], now_local))
            return "REJECT_BAD_EPOCH"
        e0, t_e0, r_e0, h_prev, body, sig_c = parsed
        if not sm2_verify(C_PUB, body, sig_c):
            self.audit_log.append(("REJECT_BAD_EPOCH", p["id"], now_local))
            return "REJECT_BAD_EPOCH"
        cert_h = sm3(cert_bytes)
        if e0 in self.seen_epochs and self.seen_epochs[e0] != cert_h:
            self.audit_log.append(("DETECT_EQUIVOCATION", p["id"], now_local))
            return "DETECT_EQUIVOCATION"
        if self.e_local > 0 and e0 == self.e_local + 1 and h_prev != self.c_local_hash:
            self.audit_log.append(("DETECT_EQUIVOCATION", p["id"], now_local))
            return "DETECT_EQUIVOCATION"
        if e0 < self.e_sync or t_e0 < self.t_local_ep:
            self.audit_log.append(("REJECT_ROLLBACK", p["id"], now_local))
            return "REJECT_ROLLBACK"

        # Check 6 (SM3 path): IMT non-membership proof under r_{e0}
        if not IndexedMerkleTree.verify_non_membership(cmd_id, proof_bytes, r_e0):
            self.audit_log.append(("REJECT_BAD_PROOF", p["id"], now_local))
            return "REJECT_BAD_PROOF"

        # Check 7: certified-time rollback check + dual-clock (wall & monotonic) lease check
        if now_local < t_e0 - self.delta_sec:
            self.mode = "UNCERTAIN"
            self.audit_log.append(("REJECT_UNCERTAIN_CLOCK", p["id"], now_local))
            return "REJECT_UNCERTAIN_CLOCK"
        wall_age = now_local - t_e0
        eff_age = wall_age
        if mono_now is not None and self.mono_anchor_ep is not None and self.t_anchor_ep is not None:
            mono_age = (self.t_anchor_ep - t_e0) + (mono_now - self.mono_anchor_ep)
            # Detect wall-clock freeze/rollback relative to monotonic counter
            if now_local < (self.t_anchor_ep + (mono_now - self.mono_anchor_ep) - self.delta_sec):
                self.mode = "UNCERTAIN"
                self.audit_log.append(("REJECT_UNCERTAIN_CLOCK", p["id"], now_local))
                return "REJECT_UNCERTAIN_CLOCK"
            eff_age = max(wall_age, mono_age)

        if eff_age > self.lease_sec:
            self.mode = "STALE"
            self.audit_log.append(("REJECT_STALE", p["id"], now_local))
            return "REJECT_STALE"

        # Check 8: execute, sign audit receipt with station key, advance state, prune expired
        self.t_hwm = max(self.t_hwm, now_local)
        if e0 > self.e_local:
            self.seen_epochs[e0] = cert_h
            self.e_local = e0
            self.t_local_ep = t_e0
            self.c_local_hash = cert_h
        if p["v"] > cur_v:
            self.latest_versions[fam] = p["v"]
        if p["sup"]:
            sup_bytes = bytes.fromhex(p["sup"])
            self.revoked_entries[sup_bytes] = max(self.revoked_entries.get(sup_bytes, 0), p["t_end"])
            self.superseded_entries[sup_bytes] = max(self.superseded_entries.get(sup_bytes, 0), p["t_end"])
        if p.get("exec_mode", "persistent") == "one_shot":
            self.executed_ids[cmd_id] = p["t_end"]
        self.prune_expired(now_local)
        self.audit_log.append(("ACCEPT", p["id"], e0, now_local))
        return "ACCEPT"

    def verify_no_prescreen(
        self,
        env: dict,
        cert_bytes: bytes,
        proof_bytes: bytes,
        now_local: int,
        mono_now: int = None,
    ) -> str:
        """Ablated check order: runs heavy SM2/IMT crypto (Checks 4-6) BEFORE cheap local filters (Checks 1-3)."""
        p = env["payload"]
        cmd_id = bytes.fromhex(p["id"])
        raw_expected = json.dumps(p, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if raw_expected != env["raw"] or not sm2_verify(D_PUB, env["raw"], env["sig_d"]):
            return "REJECT_FORGERY"
        parsed = unpack_epoch_cert(cert_bytes)
        if parsed is None:
            return "REJECT_BAD_EPOCH"
        e0, t_e0, r_e0, h_prev, body, sig_c = parsed
        if not sm2_verify(C_PUB, body, sig_c):
            return "REJECT_BAD_EPOCH"
        if not IndexedMerkleTree.verify_non_membership(cmd_id, proof_bytes, r_e0):
            return "REJECT_BAD_PROOF"
        # Now run cheap local checks 1-3 + lease check
        return self.verify_and_execute(env, cert_bytes, proof_bytes, now_local, mono_now=mono_now)


def mean_ci(vals_ms):
    n = len(vals_ms)
    mean = sum(vals_ms) / n
    var = sum((x - mean) ** 2 for x in vals_ms) / max(n - 1, 1)
    ci = 1.96 * math.sqrt(var / n)
    return round(mean, 4), round(ci, 4)


def bench_primitives(iters=500):
    msg = b"CMD-2026-0001|S01|L30|limit-45kmh"
    sigs = []
    t_sign = []
    for _ in range(iters):
        t0 = time.perf_counter()
        s = sm2_sign(D_PRIV, msg)
        t_sign.append((time.perf_counter() - t0) * 1000.0)
        sigs.append(s)
    t_ver = []
    for s in sigs:
        t0 = time.perf_counter()
        ok = sm2_verify(D_PUB, msg, s)
        t_ver.append((time.perf_counter() - t0) * 1000.0)
        assert ok
    t_sm3 = []
    for _ in range(iters):
        t0 = time.perf_counter()
        sm3(msg)
        t_sm3.append((time.perf_counter() - t0) * 1000.0)

    cert_sample = pack_epoch_cert(10, 1795320000, sm3(b"root"), sm3(b"prev"))
    t_cert_sign, t_cert_ver = [], []
    for _ in range(iters):
        t0 = time.perf_counter()
        cb = pack_epoch_cert(10, 1795320000, sm3(b"root"), sm3(b"prev"))
        t_cert_sign.append((time.perf_counter() - t0) * 1000.0)
        t0 = time.perf_counter()
        parsed = unpack_epoch_cert(cb)
        assert sm2_verify(C_PUB, parsed[4], parsed[5])
        t_cert_ver.append((time.perf_counter() - t0) * 1000.0)

    return {
        "iterations": iters,
        "sm2_sign_ms": mean_ci(t_sign),
        "sm2_verify_ms": mean_ci(t_ver),
        "sm3_hash_ms": mean_ci(t_sm3),
        "epoch_cert_bytes": len(cert_sample),
        "epoch_sign_ms": mean_ci(t_cert_sign),
        "epoch_verify_ms": mean_ci(t_cert_ver),
    }


def bench_imt_scaling():
    results = []
    sizes = [1000, 10000, 100000, 1000000]
    for sz in sizes:
        ids = [f"REV-{sz}-{i:07d}".encode("ascii") for i in range(sz)]
        t0 = time.perf_counter()
        tree = IndexedMerkleTree(ids)
        build_ms = (time.perf_counter() - t0) * 1000.0

        trials = 50 if sz == 1000000 else 200
        t_ins, t_prove, t_ver_proof, t_e2e = [], [], [], []

        cmd_base = f"ACTIVE-CMD-{sz}".encode("ascii")
        cert = pack_epoch_cert(1, 1000, tree.root, b"\x00" * 32)
        env = pack_dispatcher_envelope(cmd_base, "TSR", 1, b"", ["S01"], 900, 4500, "limit 45", 1)

        for _ in range(trials):
            t0 = time.perf_counter()
            proof = tree.prove_non_membership(cmd_base)
            t_prove.append((time.perf_counter() - t0) * 1000.0)

            t0 = time.perf_counter()
            assert IndexedMerkleTree.verify_non_membership(cmd_base, proof, tree.root)
            t_ver_proof.append((time.perf_counter() - t0) * 1000.0)

            st = StationState("S01", delta_sec=30, lease_sec=1800)
            t0 = time.perf_counter()
            res = st.verify_and_execute(env, cert, proof, 1200)
            t_e2e.append((time.perf_counter() - t0) * 1000.0)
            assert res == "ACCEPT"

        initial_depth = tree.depth
        ins_count = 200 if sz >= 10000 else 50
        for k in range(ins_count):
            new_rev = f"NEW-REV-{sz}-{k}".encode("ascii")
            t0 = time.perf_counter()
            tree.insert(new_rev)
            t_ins.append((time.perf_counter() - t0) * 1000.0)

        results.append({
            "revoked_count": sz,
            "tree_depth": initial_depth,
            "build_ms": round(build_ms, 2),
            "proof_bytes": len(proof),
            "replica_bytes": sz * 32,
            "insert_ms": mean_ci(t_ins),
            "prove_ms": mean_ci(t_prove),
            "verify_proof_ms": mean_ci(t_ver_proof),
            "station_e2e_checks_ms": mean_ci(t_e2e),
        })
    return results


def bench_tcp_loopback(trials=100, inject_rtt_ms=20.0):
    """Real TCP loopback delivery with independent station key receipt and dual latency metrics."""
    tree = IndexedMerkleTree([f"REV-TCP-{i}".encode("ascii") for i in range(10000)])
    cert = pack_epoch_cert(5, 10000, tree.root, sm3(b"prev_epoch"))

    local_proc_ms = []
    e2e_rtt_ms = []
    wire_bytes_list = []
    one_way_sec = inject_rtt_ms / 2000.0

    def server_fn(listener):
        conn, _ = listener.accept()
        with conn, conn.makefile("rb") as stream:
            conn.settimeout(5.0)
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            for idx in range(trials):
                cmd_id = f"TCP-CMD-{idx:05d}".encode("ascii")
                env = pack_dispatcher_envelope(cmd_id, "BLK", 1, b"", ["S01"], 9500, 13000, "block", idx)
                proof = tree.prove_non_membership(cmd_id)
                packet = json.dumps({
                    "raw_hex": env["raw"].hex(),
                    "payload": env["payload"],
                    "sig_d_hex": env["sig_d"].hex(),
                    "cert_hex": cert.hex(),
                    "proof_hex": proof.hex(),
                }, separators=(",", ":")).encode("utf-8") + b"\n"
                t_start = time.perf_counter()
                if one_way_sec > 0:
                    time.sleep(one_way_sec)
                conn.sendall(packet)
                ack = stream.readline()
                if one_way_sec > 0:
                    time.sleep(one_way_sec)
                e2e_rtt_ms.append((time.perf_counter() - t_start) * 1000.0)
                assert ack.startswith(b"ACCEPT|")
                receipt_hex = ack.decode("ascii").strip().split("|", 1)[1]
                assert sm2_verify(S_PUB, sm3(packet), bytes.fromhex(receipt_hex))

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.settimeout(5.0)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        station = StationState("S01", delta_sec=30, lease_sec=1800)
        with ThreadPoolExecutor(max_workers=1) as pool:
            server = pool.submit(server_fn, listener)
            with socket.create_connection(listener.getsockname(), timeout=5.0) as client:
                client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                with client.makefile("rb") as stream:
                    for _ in range(trials):
                        line = stream.readline()
                        t0 = time.perf_counter()
                        obj = json.loads(line)
                        env = {
                            "raw": bytes.fromhex(obj["raw_hex"]),
                            "payload": obj["payload"],
                            "sig_d": bytes.fromhex(obj["sig_d_hex"]),
                        }
                        cert_bytes = bytes.fromhex(obj["cert_hex"])
                        proof_bytes = bytes.fromhex(obj["proof_hex"])
                        decision = station.verify_and_execute(env, cert_bytes, proof_bytes, 10200)
                        assert decision == "ACCEPT"
                        receipt = sm2_sign(S_PRIV, sm3(line))
                        client.sendall(b"ACCEPT|" + receipt.hex().encode("ascii") + b"\n")
                        local_proc_ms.append((time.perf_counter() - t0) * 1000.0)
                        wire_bytes_list.append(len(line))
            server.result()

    return {
        "trials": trials,
        "injected_rtt_ms": inject_rtt_ms,
        "station_local_verify_and_ack_ms": mean_ci(local_proc_ms),
        "e2e_transaction_with_rtt_ms": mean_ci(e2e_rtt_ms),
        "wire_frame_bytes_mean": round(sum(wire_bytes_list) / len(wire_bytes_list), 1),
    }


def bench_batch_and_bandwidth():
    """Measure centre batch attachment refresh throughput and GSM-R/LTE-R bandwidth vs REPLICA."""
    batch_results = []
    for sz in (10000, 1000000):
        ids = [f"REV-B-{sz}-{i:07d}".encode("ascii") for i in range(sz)]
        tree = IndexedMerkleTree(ids)
        for batch_m in (100, 500, 2400):
            active_cmds = [f"PEND-{sz}-{i:05d}".encode("ascii") for i in range(batch_m)]
            t0 = time.perf_counter()
            cert = pack_epoch_cert(99, 1795320900, tree.root, b"\x11" * 32)
            proofs = [tree.prove_non_membership(cid) for cid in active_cmds]
            elapsed_ms = (time.perf_counter() - t0) * 1000.0

            proof_sz = len(proofs[0])
            cert_sz = len(cert)
            # Shared epoch broadcast once + (32B cmd_id + proof_sz) per pending command
            shared_bytes = cert_sz + batch_m * (32 + proof_sz)
            # Worst-case per-command standalone attachments (cert + 32B cmd_id + proof_sz)
            per_cmd_bytes = batch_m * (cert_sz + 32 + proof_sz)

            # Periodic L/2 = 15 min (900 s) refresh average rate over 64 kbps GSM-R & 2 Mbps LTE-R
            bps_shared = (shared_bytes * 8.0) / 900.0
            bps_per_cmd = (per_cmd_bytes * 8.0) / 900.0
            batch_results.append({
                "revoked_count": sz,
                "pending_commands": batch_m,
                "centre_refresh_ms": round(elapsed_ms, 3),
                "proof_bytes": proof_sz,
                "shared_epoch_bytes": shared_bytes,
                "standalone_bytes": per_cmd_bytes,
                "gsmr_64kbps_pct_shared": round(bps_shared / 64000.0 * 100.0, 4),
                "gsmr_64kbps_pct_standalone": round(bps_per_cmd / 64000.0 * 100.0, 4),
                "lter_2mbps_pct_shared": round(bps_shared / 2000000.0 * 100.0, 5),
            })

    replica_reconnect = []
    for sz in (1000, 10000, 100000, 1000000):
        rep_bytes = sz * 32
        gsmr_sec = (rep_bytes * 8.0) / 64000.0
        lter_sec = (rep_bytes * 8.0) / 2000000.0
        replica_reconnect.append({
            "revoked_count": sz,
            "replica_bytes": rep_bytes,
            "gsmr_64kbps_sync_sec": round(gsmr_sec, 2),
            "lter_2mbps_sync_sec": round(lter_sec, 3),
        })

    return {"centre_batch_refresh": batch_results, "replica_reconnect_sync": replica_reconnect}


class AuditNode:
    """Independent WORM audit node verifying selective attachment stalling and equivocation."""

    def __init__(self):
        self.issued_cmds = set()
        self.revoked_cmds = set()
        self.refreshed_by_epoch = {}  # e -> set(cmd_id_hex)

    def record_centre_issue(self, cmd_id_hex: str):
        self.issued_cmds.add(cmd_id_hex)

    def record_centre_revocation(self, cmd_id_hex: str):
        self.revoked_cmds.add(cmd_id_hex)

    def record_centre_refresh(self, epoch: int, active_cmd_ids: list):
        self.refreshed_by_epoch[epoch] = set(active_cmd_ids)

    def verify_and_detect_selective_stall(
        self, station_id: str, cmd_id_hex: str, last_epoch: int, now_local: int, sig: bytes
    ) -> str:
        rec = f"{station_id}|REJECT_STALE|{cmd_id_hex}|{last_epoch}|{now_local}".encode("utf-8")
        if not sm2_verify(S_PUB, rec, sig):
            return "INVALID_RECEIPT"
        refreshed = self.refreshed_by_epoch.get(last_epoch + 1, set())
        if (cmd_id_hex in self.issued_cmds) and (cmd_id_hex not in self.revoked_cmds) and (cmd_id_hex not in refreshed):
            return "DETECT_SELECTIVE_STALL"
        return "VALID_EXPIRY"


def bench_gap_resync_and_bandwidth_stress():
    """Simulate 30 stations, 2400 cmds/shift, 30% revocation under 1%/5%/10% loss with micro-batching."""
    import random

    rng = random.Random(20261122)
    n_stations = 30
    total_cmds = 2400
    rev_count = int(total_cmds * 0.30)  # 720 revocations in 8h (28800s)
    # Urgent revocations arrive at random seconds in [0, 28800)
    rev_times = sorted(rng.randint(0, 28799) for _ in range(rev_count))
    periodic_epochs = 16  # 8h / 30min * 2 = 16 periodic L/2=15min pulses
    cert_bytes = 152
    delta_item_bytes = 36  # 32B cmd_id + 4B t_end

    # Compare per-revocation immediate epoch vs 1-second micro-batching (<= d)
    batched_buckets = len(set(rev_times))
    scenarios = [
        ("immediate_per_revoke", rev_count + periodic_epochs, rev_count),
        ("micro_batch_1s", batched_buckets + periodic_epochs, rev_count),
    ]
    results = []
    for mode_name, total_epochs, total_revs in scenarios:
        # Average revocations per urgent epoch
        avg_revs_per_ep = total_revs / max(1, total_epochs - periodic_epochs)
        for loss_rate in (0.01, 0.05, 0.10):
            total_gap_pulls = 0
            total_gap_bytes = 0
            for _ in range(n_stations):
                # Each broadcast epoch is lost independently with probability loss_rate;
                # subsequent received epoch triggers gap pull of missed [e_local+1, e']
                missed_run = 0
                for _ep in range(total_epochs):
                    if rng.random() < loss_rate:
                        missed_run += 1
                    else:
                        if missed_run > 0:
                            total_gap_pulls += 1
                            # Pulled payload: missed epoch certs + missed delta items
                            total_gap_bytes += missed_run * (cert_bytes + int(round(avg_revs_per_ep)) * delta_item_bytes)
                            missed_run = 0
            # Concurrent recovery burst if all 30 stations reconnect after a 30-min outage
            # (~45 revocations missed in 30 min across 1/16 of 8h shift)
            missed_30m_epochs = max(1, int(round(total_epochs / 16.0)))
            missed_30m_revs = int(round(total_revs / 16.0))
            per_station_rec_bytes = missed_30m_epochs * cert_bytes + missed_30m_revs * delta_item_bytes
            concurrent_30_rec_bytes = n_stations * per_station_rec_bytes
            gsmr_rec_sec = (concurrent_30_rec_bytes * 8.0) / 64000.0
            lter_rec_sec = (concurrent_30_rec_bytes * 8.0) / 2000000.0

            # Total 8h shift gap-pull bandwidth share on 64 kbps shared GSM-R
            gap_bps_64k_pct = ((total_gap_bytes * 8.0) / 28800.0) / 64000.0 * 100.0
            results.append({
                "mode": mode_name,
                "loss_rate": loss_rate,
                "total_epochs_8h": total_epochs,
                "total_gap_pulls_30sta": total_gap_pulls,
                "total_gap_bytes_30sta": total_gap_bytes,
                "gap_64kbps_pct": round(gap_bps_64k_pct, 4),
                "concurrent_30sta_30m_recovery_bytes": concurrent_30_rec_bytes,
                "concurrent_30sta_gsmr_sec": round(gsmr_rec_sec, 3),
                "concurrent_30sta_lter_sec": round(lter_rec_sec, 4),
            })
    return results


def run_security_regression_tests():
    """Run 13 adversarial security regression tests covering v6 defenses."""
    rev_id = b"CMD-REV-001"
    valid_id = b"CMD-VALID-001"
    tree = IndexedMerkleTree([rev_id, b"CMD-REV-002", b"CMD-REV-003"])
    h0 = b"\x00" * 32
    cert1 = pack_epoch_cert(1, 1000, tree.root, h0)
    h1 = sm3(cert1)
    cert2 = pack_epoch_cert(2, 1900, tree.root, h1)

    env1 = pack_dispatcher_envelope(valid_id, "FAM1", 1, b"", ["S01", "S02"], 900, 5000, "block section A", 1)
    proof1 = tree.prove_non_membership(valid_id)
    proof2 = tree.prove_non_membership(valid_id)

    tests = []

    # 1. Valid command acceptance + centre refresh without re-signing sigma_D + station key receipt
    st = StationState("S01", delta_sec=30, lease_sec=1800)
    assert st.receive_epoch(cert1, 1010, mono_now=100) == "EPOCH_OK"
    r1 = st.verify_and_execute(env1, cert1, proof1, 1200, mono_now=290)
    receipt1 = st.sign_receipt(r1, env1["payload"]["id"], 1, 1200)
    assert sm2_verify(S_PUB, f"S01|ACCEPT|{env1['payload']['id']}|1|1200".encode("utf-8"), receipt1)
    r1_refreshed = st.verify_and_execute(env1, cert2, proof2, 2100, mono_now=1190)
    assert r1 == "ACCEPT" and r1_refreshed == "ACCEPT"
    tests.append({"id": 1, "case": "valid_and_centre_refreshed_attachment", "expected": "ACCEPT", "observed": r1_refreshed, "pass": True})

    # 2. Tampered command body (sigma_D invalid)
    bad_env = {"payload": dict(env1["payload"], body="tampered"), "raw": env1["raw"], "sig_d": env1["sig_d"]}
    r2 = st.verify_and_execute(bad_env, cert2, proof2, 2100)
    assert r2 == "REJECT_FORGERY"
    tests.append({"id": 2, "case": "tampered_command_body", "expected": "REJECT_FORGERY", "observed": r2, "pass": True})

    # 3. Forged/tampered epoch certificate (sigma_C invalid)
    bad_cert = bytearray(cert2)
    bad_cert[20] ^= 0xFF
    r3 = st.verify_and_execute(env1, bytes(bad_cert), proof2, 2100)
    assert r3 == "REJECT_BAD_EPOCH"
    tests.append({"id": 3, "case": "forged_epoch_certificate", "expected": "REJECT_BAD_EPOCH", "observed": r3, "pass": True})

    # 4. Wrong recipient station
    st_wrong = StationState("S99", delta_sec=30, lease_sec=1800)
    r4 = st_wrong.verify_and_execute(env1, cert1, proof1, 1200)
    assert r4 == "REJECT_WRONG_STATION"
    tests.append({"id": 4, "case": "wrong_recipient_station", "expected": "REJECT_WRONG_STATION", "observed": r4, "pass": True})

    # 5. Outside effective execution window
    r5 = st.verify_and_execute(env1, cert2, proof2, 6000)
    assert r5 == "REJECT_OUT_OF_WINDOW"
    tests.append({"id": 5, "case": "outside_effective_window", "expected": "REJECT_OUT_OF_WINDOW", "observed": r5, "pass": True})

    # 6. Replay superseded version (Check 2)
    env_v2 = pack_dispatcher_envelope(b"CMD-VALID-002", "FAM1", 2, valid_id, ["S01"], 1500, 5000, "new limit", 2)
    p_v2 = tree.prove_non_membership(b"CMD-VALID-002")
    assert st.verify_and_execute(env_v2, cert2, p_v2, 2200) == "ACCEPT"
    r6 = st.verify_and_execute(env1, cert2, proof2, 2250)
    assert r6 == "REJECT_SUPERSEDED"
    tests.append({"id": 6, "case": "replay_superseded_command", "expected": "REJECT_SUPERSEDED", "observed": r6, "pass": True})

    # 7. Revoked command or mix-and-match proof substitution
    env_rev = pack_dispatcher_envelope(rev_id, "FAM2", 1, b"", ["S01"], 900, 5000, "revoked cmd", 3)
    r7a = st.verify_and_execute(env_rev, cert2, proof2, 2200)
    tree2 = IndexedMerkleTree([rev_id, b"CMD-REV-002", b"CMD-REV-003", b"CMD-VALID-003"])
    cert3 = pack_epoch_cert(3, 2500, tree2.root, sm3(cert2))
    env_rev3 = pack_dispatcher_envelope(b"CMD-VALID-003", "FAM3", 1, b"", ["S01"], 900, 5000, "revoked in e3", 4)
    r7b = st.verify_and_execute(env_rev3, cert3, proof2, 2600)
    assert r7a == "REJECT_BAD_PROOF" and r7b == "REJECT_BAD_PROOF"
    tests.append({"id": 7, "case": "revoked_id_and_proof_mix_and_match", "expected": "REJECT_BAD_PROOF", "observed": r7a, "pass": True})

    # 8. Lease expiry -> STALE fail-safe refusal
    r8 = st.verify_and_execute(env_v2, cert2, p_v2, 1900 + 1800 + 1)
    assert r8 == "REJECT_STALE" and st.mode == "STALE"
    tests.append({"id": 8, "case": "lease_expiry_fail_safe", "expected": "REJECT_STALE", "observed": r8, "pass": True})

    # 9. Clock skew boundary (+29s accept, +31s delayed packet vs -31s backward skew)
    st_clk = StationState("S01", delta_sec=30, lease_sec=1800)
    assert st_clk.receive_epoch(cert1, 1029) == "EPOCH_OK"
    st_clk2 = StationState("S01", delta_sec=30, lease_sec=1800)
    r9 = st_clk2.verify_and_execute(env1, cert2, proof2, 1900 - 31)
    assert r9 == "REJECT_UNCERTAIN_CLOCK" and st_clk2.mode == "UNCERTAIN"
    tests.append({"id": 9, "case": "clock_skew_backward_31s", "expected": "REJECT_UNCERTAIN_CLOCK", "observed": r9, "pass": True})

    # 10. Epoch rollback & equivocation
    st_eq = StationState("S01", delta_sec=30, lease_sec=1800)
    assert st_eq.receive_epoch(cert1, 1000) == "EPOCH_OK"
    assert st_eq.receive_epoch(cert2, 1900) == "EPOCH_OK"
    r10_rb = st_eq.verify_and_execute(env1, cert1, proof1, 1950)
    cert2_fork = pack_epoch_cert(2, 1905, sm3(b"forked_root"), h1)
    r10_eq = st_eq.receive_epoch(cert2_fork, 1905)
    cert3_bad_prev = pack_epoch_cert(3, 1950, tree.root, sm3(b"wrong_prev"))
    r10_chain_eq = st_eq.receive_epoch(cert3_bad_prev, 1950)
    assert r10_rb == "REJECT_ROLLBACK" and r10_eq == "DETECT_EQUIVOCATION" and r10_chain_eq == "DETECT_EQUIVOCATION"
    tests.append({"id": 10, "case": "rollback_and_epoch_equivocation", "expected": "REJECT_ROLLBACK/DETECT_EQUIVOCATION", "observed": f"{r10_rb}/{r10_eq}/{r10_chain_eq}", "pass": True})

    # 11. Delayed packet tolerance (anti-DoS): packet delayed by +31s is dropped without locking station
    st_del = StationState("S01", delta_sec=30, lease_sec=1800)
    assert st_del.receive_epoch(cert1, 1000, mono_now=0) == "EPOCH_OK"
    r11_drop = st_del.receive_epoch(cert2, 1931, mono_now=931)
    assert r11_drop == "REJECT_DELAYED_EPOCH" and st_del.mode == "FRESH"
    r11_exec = st_del.verify_and_execute(env1, cert1, proof1, 1931, mono_now=931)
    assert r11_exec == "ACCEPT"
    tests.append({"id": 11, "case": "delayed_epoch_anti_dos_no_lockout", "expected": "REJECT_DELAYED_EPOCH/ACCEPT", "observed": f"{r11_drop}/{r11_exec}", "pass": True})

    # 12. Offline slow-clock rollback caught by monotonic clock counter & high-water mark
    st_mono = StationState("S01", delta_sec=30, lease_sec=1800)
    assert st_mono.receive_epoch(cert1, 1000, mono_now=0) == "EPOCH_OK"
    # Adversary rolls back wall clock to 1100 after 2000s of monotonic elapsed time
    r12a = st_mono.verify_and_execute(env1, cert1, proof1, 1100, mono_now=2000)
    assert r12a == "REJECT_UNCERTAIN_CLOCK" and st_mono.mode == "UNCERTAIN"
    # High-water mark rollback check after advancing wall clock to 1500 then rolling back to 1400
    st_hwm = StationState("S01", delta_sec=30, lease_sec=1800)
    assert st_hwm.receive_epoch(cert1, 1000, mono_now=0) == "EPOCH_OK"
    assert st_hwm.verify_and_execute(env1, cert1, proof1, 1500, mono_now=500) == "ACCEPT"
    r12b = st_hwm.verify_and_execute(env1, cert1, proof1, 1400, mono_now=600)
    assert r12b == "REJECT_UNCERTAIN_CLOCK"
    tests.append({"id": 12, "case": "offline_monotonic_and_hwm_rollback", "expected": "REJECT_UNCERTAIN_CLOCK", "observed": f"{r12a}/{r12b}", "pass": True})

    # 13. One-shot command replay guard & window-based revocation log pruning
    st_os = StationState("S01", delta_sec=30, lease_sec=1800)
    assert st_os.receive_epoch(cert1, 1000, mono_now=0) == "EPOCH_OK"
    env_os = pack_dispatcher_envelope(
        b"CMD-ONESHOT-001", "FAM_OS", 1, b"", ["S01"], 900, 2000, "route once", 1, exec_mode="one_shot"
    )
    p_os = tree.prove_non_membership(b"CMD-ONESHOT-001")
    assert st_os.verify_and_execute(env_os, cert1, p_os, 1100, mono_now=100) == "ACCEPT"
    r13_rep = st_os.verify_and_execute(env_os, cert1, p_os, 1200, mono_now=200)
    assert r13_rep == "REJECT_REPLAYED"
    # Sync an active revocation expiring at t_end=1500 and verify pruning after t=1501
    st_os.sync_revocation_delta([(b"CMD-EXP-1", 1500)], now_local=1200)
    assert len(st_os.revoked_entries) == 1
    st_os.prune_expired(now_local=1501)
    assert len(st_os.revoked_entries) == 0
    tests.append({"id": 13, "case": "one_shot_replay_and_window_pruning", "expected": "REJECT_REPLAYED/PRUNED", "observed": f"{r13_rep}/PRUNED=0", "pass": True})

    # 14. Unclean power-loss reboot during disconnected idle period + wall-clock rollback
    st_pwr = StationState("S01", delta_sec=30, lease_sec=1800)
    assert st_pwr.receive_epoch(cert1, 1000, mono_now=0) == "EPOCH_OK"
    # Periodic keeper checkpoint during disconnected idle (no command executed yet)
    st_pwr.checkpoint_hwm(1600)
    # Unclean power loss + adversary rolls wall clock back to 1200 after reboot
    r14_reb = st_pwr.handle_power_loss_reboot(1200, clean=False)
    r14_exec = st_pwr.verify_and_execute(env1, cert1, proof1, 1200, mono_now=0)
    assert r14_reb == "REJECT_UNCERTAIN_CLOCK" and r14_exec == "REJECT_UNCERTAIN_CLOCK" and st_pwr.mode == "UNCERTAIN"
    tests.append({"id": 14, "case": "power_loss_reboot_hwm_rollback_lock", "expected": "REJECT_UNCERTAIN_CLOCK", "observed": r14_exec, "pass": True})

    # 15. Independent audit node detects selective attachment stalling by compromised centre
    audit = AuditNode()
    st_aud = StationState("S01", delta_sec=30, lease_sec=1800)
    assert st_aud.receive_epoch(cert1, 1000, mono_now=0) == "EPOCH_OK"
    cid_hex = env1["payload"]["id"]
    audit.record_centre_issue(cid_hex)
    # Compromised centre advances epoch 2 without revoking cid_hex and omits it from active refresh digest
    audit.record_centre_refresh(2, [])
    # Station hits lease expiry -> STALE and signs SM2 refusal receipt
    r15_stale = st_aud.verify_and_execute(env1, cert1, proof1, 1000 + 1801, mono_now=1801)
    assert r15_stale == "REJECT_STALE"
    stale_sig = st_aud.sign_receipt("REJECT_STALE", cid_hex, 1, 2801)
    r15_aud = audit.verify_and_detect_selective_stall("S01", cid_hex, 1, 2801, stale_sig)
    assert r15_aud == "DETECT_SELECTIVE_STALL"
    tests.append({"id": 15, "case": "audit_selective_attachment_stalling", "expected": "DETECT_SELECTIVE_STALL", "observed": r15_aud, "pass": True})

    return tests


def bench_external_baselines():
    """Same-machine OpenSSL 3.5.5 SM2/SM3 comparison against external revocation baselines.

    1) SMT-256 (standard fixed 256-level SMT at N=10^3, 10^4) & CompactRadixSMT256 (N=10^3..10^6);
    2) CRL-Full / CRLite-Filter (local snapshot sync at 64 kbps GSM-R / 2 Mbps LTE-R);
    3) SLS/TIS-ReSign Proxy (per-command SM2 re-signing of 2400 commands) vs Bitmap-Cust (30 station bitmaps).
    """
    smt_vs_imt = []
    for sz in (1000, 10000, 100000, 1000000):
        ids = [f"REV-EXT-{sz}-{i:07d}".encode("ascii") for i in range(sz)]
        t0 = time.perf_counter()
        csmt = CompactRadixSMT256(ids)
        csmt_build_ms = (time.perf_counter() - t0) * 1000.0

        cmd_base = f"ACTIVE-EXT-{sz}".encode("ascii")
        trials = 50 if sz >= 100000 else 200
        t_cprove, t_cver, t_cins = [], [], []
        for _ in range(trials):
            t0 = time.perf_counter()
            cproof = csmt.prove_non_membership(cmd_base)
            t_cprove.append((time.perf_counter() - t0) * 1000.0)
            t0 = time.perf_counter()
            assert CompactRadixSMT256.verify_non_membership(cmd_base, cproof, csmt.root)
            t_cver.append((time.perf_counter() - t0) * 1000.0)

        if sz == 1000:
            new_rev = f"NEW-REV-CHECK-{sz}".encode("ascii")
            assert CompactRadixSMT256.verify_non_membership(new_rev, csmt.prove_non_membership(new_rev), csmt.root)
            csmt_chk = CompactRadixSMT256(ids)
            csmt_chk.insert(new_rev)
            csmt_ref = CompactRadixSMT256(ids + [new_rev])
            assert csmt_chk.root == csmt_ref.root, "CompactRadixSMT256 incremental root must match rebuild"
            assert not CompactRadixSMT256.verify_non_membership(new_rev, cproof, csmt_chk.root)

        ins_n = 50 if sz >= 100000 else 100
        for k in range(ins_n):
            new_rev = f"NEW-CSMT-{sz}-{k}".encode("ascii")
            t0 = time.perf_counter()
            csmt.insert(new_rev)
            t_cins.append((time.perf_counter() - t0) * 1000.0)

        # Standard un-shortcutted 256-level SMT benchmark at N=10^3 and 10^4 (O(1)=256 hashes per op)
        smt256_entry = {}
        if sz <= 10000:
            smt = SparseMerkleTree256(ids)
            t_prove, t_ver, t_ins = [], [], []
            for _ in range(100):
                t0 = time.perf_counter()
                raw_p, comp_p = smt.prove_non_membership(cmd_base)
                t_prove.append((time.perf_counter() - t0) * 1000.0)
                t0 = time.perf_counter()
                assert SparseMerkleTree256.verify_non_membership(cmd_base, comp_p, smt.root)
                t_ver.append((time.perf_counter() - t0) * 1000.0)
            for k in range(50):
                t0 = time.perf_counter()
                smt.insert(f"NEW-SMT256-{sz}-{k}".encode("ascii"))
                t_ins.append((time.perf_counter() - t0) * 1000.0)
            smt256_entry = {
                "smt256_raw_proof_bytes": len(raw_p),
                "smt256_comp_proof_bytes": len(comp_p),
                "smt256_insert_ms": mean_ci(t_ins),
                "smt256_prove_ms": mean_ci(t_prove),
                "smt256_verify_ms": mean_ci(t_ver),
            }

        crlite_bytes = int(math.ceil(sz * 1.5)) + 152
        crl_full_bytes = sz * 32
        smt_vs_imt.append({
            "revoked_count": sz,
            "csmt_build_ms": round(csmt_build_ms, 2),
            "csmt_proof_bytes": len(cproof),
            "csmt_insert_ms": mean_ci(t_cins),
            "csmt_prove_ms": mean_ci(t_cprove),
            "csmt_verify_ms": mean_ci(t_cver),
            **smt256_entry,
            "crl_full_bytes": crl_full_bytes,
            "crl_full_gsmr_sec": round((crl_full_bytes * 8.0) / 64000.0, 2),
            "crlite_filter_bytes": crlite_bytes,
            "crlite_gsmr_sec": round((crlite_bytes * 8.0) / 64000.0, 3),
        })

    # Center refresh comparison for M=2400 active commands, 30 stations, N=10^4
    tree_10k = IndexedMerkleTree([f"REV-C-{i:06d}".encode("ascii") for i in range(10000)])
    cmds_2400 = [f"ACT-C-{i:05d}".encode("ascii") for i in range(2400)]
    env_sample = pack_dispatcher_envelope(cmds_2400[0], "TSR", 1, b"", ["S01"], 900, 4500, "limit 45", 1)

    t0 = time.perf_counter()
    cert_ours = pack_epoch_cert(1, 1000, tree_10k.root, b"\x00" * 32)
    proofs_ours = [tree_10k.prove_non_membership(c) for c in cmds_2400]
    ours_ms = (time.perf_counter() - t0) * 1000.0

    # Baseline: per-command SM2 re-signing (SLS/TIS periodic re-issue proxy without epoch tree)
    t0 = time.perf_counter()
    resigns = [sm2_sign(C_PRIV, env_sample["raw"]) for _ in range(2400)]
    resign_ms = (time.perf_counter() - t0) * 1000.0

    # Baseline: per-station customized 30-station bitmap signing (30 signatures per epoch, non-auditable globally)
    t0 = time.perf_counter()
    _ = [sm2_sign(C_PRIV, f"STA-{s:02d}|1000|bitmap300B".encode("ascii")) for s in range(30)]
    cust30_ms = (time.perf_counter() - t0) * 1000.0

    # Baseline: CompactRadixSMT256 batch refresh for 2400 commands at N=10^4
    csmt_10k = CompactRadixSMT256([f"REV-C-{i:06d}".encode("ascii") for i in range(10000)])
    t0 = time.perf_counter()
    _ = pack_epoch_cert(1, 1000, csmt_10k.root, b"\x00" * 32)
    csmt_proofs = [csmt_10k.prove_non_membership(c) for c in cmds_2400]
    csmt_batch_ms = (time.perf_counter() - t0) * 1000.0

    # Baseline: standard SMT-256 batch refresh for 2400 commands at N=10^4
    smt_10k = SparseMerkleTree256([f"REV-C-{i:06d}".encode("ascii") for i in range(10000)])
    t0 = time.perf_counter()
    _ = pack_epoch_cert(1, 1000, smt_10k.root, b"\x00" * 32)
    smt_proofs = [smt_10k.prove_non_membership(c)[1] for c in cmds_2400]
    smt_batch_ms = (time.perf_counter() - t0) * 1000.0

    center_refresh_cmp = {
        "N": 10000,
        "M_commands": 2400,
        "n_stations": 30,
        "ours_imt_ms": round(ours_ms, 2),
        "ours_imt_shared_bytes": len(cert_ours) + 2400 * (32 + len(proofs_ours[0])),
        "sls_resign_2400_ms": round(resign_ms, 2),
        "sls_resign_bytes": 2400 * len(resigns[0]),
        "bitmap_cust_30sta_ms": round(cust30_ms, 2),
        "csmt_batch_ms": round(csmt_batch_ms, 2),
        "csmt_avg_proof_bytes": round(sum(len(p) for p in csmt_proofs) / len(csmt_proofs), 1),
        "smt256_batch_ms": round(smt_batch_ms, 2),
        "smt256_comp_avg_bytes": round(sum(len(p) for p in smt_proofs) / len(smt_proofs), 1),
        "smt256_raw_shared_bytes": len(cert_ours) + 2400 * (32 + 8224),
    }
    return {"smt_vs_imt_scaling": smt_vs_imt, "center_refresh_comparison": center_refresh_cmp}


def bench_control_plane_ablation():
    """Ablate cost-ordered pre-screening (Checks 1-3 before SM2/IMT) under adversarial flood."""
    tree = IndexedMerkleTree([f"REV-ABL-{i:05d}".encode("ascii") for i in range(10000)])
    cert = pack_epoch_cert(10, 1000, tree.root, b"\x22" * 32)
    valid_cid = b"VALID-ABL-CMD"
    proof_valid = tree.prove_non_membership(valid_cid)

    env_valid = pack_dispatcher_envelope(valid_cid, "TSR", 1, b"", ["S01"], 900, 4500, "limit 45", 1)
    env_wrong_sta = pack_dispatcher_envelope(valid_cid, "TSR", 1, b"", ["S02"], 900, 4500, "limit 45", 1)
    env_expired_win = pack_dispatcher_envelope(valid_cid, "TSR", 1, b"", ["S01"], 100, 500, "limit 45", 1)
    rev_cid = b"SHORTLOG-REV-CMD"
    env_shortlog_rev = pack_dispatcher_envelope(rev_cid, "TSR", 1, b"", ["S01"], 900, 4500, "limit 45", 1)
    replay_cid = b"REPLAYED-CMD"
    env_replayed = pack_dispatcher_envelope(replay_cid, "TSR", 1, b"", ["S01"], 900, 4500, "limit 45", 1, exec_mode="one_shot")

    # Build a 2000-packet flood mix: 80% cheap-reject flood + 20% valid
    flood_pkts = []
    for idx in range(2000):
        mod = idx % 10
        if mod in (0, 1):
            flood_pkts.append((env_wrong_sta, proof_valid))
        elif mod in (2, 3):
            flood_pkts.append((env_expired_win, proof_valid))
        elif mod in (4, 5):
            flood_pkts.append((env_shortlog_rev, proof_valid))
        elif mod in (6, 7):
            flood_pkts.append((env_replayed, proof_valid))
        else:
            flood_pkts.append((env_valid, proof_valid))

    def setup_station():
        st = StationState("S01", delta_sec=30, lease_sec=1800)
        st.receive_epoch(cert, 1000, mono_now=0)
        st.revoked_entries[rev_cid] = 4500
        st.executed_ids[replay_cid] = 4500
        return st

    # Mode 1: Cost-ordered pre-screening ON (Full Checks 1-8)
    st_on = setup_station()
    t0 = time.perf_counter()
    for env_pkt, prf in flood_pkts:
        st_on.verify_and_execute(env_pkt, cert, prf, 1200, mono_now=200)
    on_ms = (time.perf_counter() - t0) * 1000.0

    # Mode 2: Pre-screening OFF (Crypto-first ablation)
    st_off = setup_station()
    t0 = time.perf_counter()
    for env_pkt, prf in flood_pkts:
        st_off.verify_no_prescreen(env_pkt, cert, prf, 1200, mono_now=200)
    off_ms = (time.perf_counter() - t0) * 1000.0

    # Also measure pure invalid-flood rejection latency (1000 cheap-reject packets)
    invalid_only = [p for idx, p in enumerate(flood_pkts) if idx % 10 < 8][:800]
    st_on2 = setup_station()
    t0 = time.perf_counter()
    for env_pkt, prf in invalid_only:
        st_on2.verify_and_execute(env_pkt, cert, prf, 1200, mono_now=200)
    inv_on_ms = (time.perf_counter() - t0) * 1000.0

    st_off2 = setup_station()
    t0 = time.perf_counter()
    for env_pkt, prf in invalid_only:
        st_off2.verify_no_prescreen(env_pkt, cert, prf, 1200, mono_now=200)
    inv_off_ms = (time.perf_counter() - t0) * 1000.0

    return {
        "mixed_2000_pkts_80pct_flood": {
            "prescreen_on_total_ms": round(on_ms, 3),
            "prescreen_off_total_ms": round(off_ms, 3),
            "speedup_x": round(off_ms / max(on_ms, 1e-6), 2),
        },
        "invalid_800_flood_only": {
            "prescreen_on_per_pkt_us": round(inv_on_ms * 1000.0 / len(invalid_only), 2),
            "prescreen_off_per_pkt_us": round(inv_off_ms * 1000.0 / len(invalid_only), 2),
            "speedup_x": round(inv_off_ms / max(inv_on_ms, 1e-6), 2),
        },
    }


def run_benchmark(output: Path, skip_loopback: bool):
    plat = get_platform_info()
    prim = bench_primitives(500)
    scaling = bench_imt_scaling()
    if skip_loopback:
        tcp = tcp_300 = None
    else:
        tcp = bench_tcp_loopback(trials=100, inject_rtt_ms=20.0)
        tcp_300 = bench_tcp_loopback(trials=20, inject_rtt_ms=300.0)
    batch_bw = bench_batch_and_bandwidth()
    gap_stress = bench_gap_resync_and_bandwidth_stress()
    ext_cmp = bench_external_baselines()
    cp_ablation = bench_control_plane_ablation()
    reg = run_security_regression_tests()

    out = {
        "platform": plat,
        "primitives": prim,
        "imt_scaling": scaling,
        "loopback_status": "skipped_by_request" if skip_loopback else "measured",
        "tcp_loopback": tcp,
        "tcp_loopback_300ms_rtt": tcp_300,
        "batch_and_bandwidth": batch_bw,
        "gap_resync_stress": gap_stress,
        "external_baselines": ext_cmp,
        "control_plane_ablation": cp_ablation,
        "security_regression": reg,
    }
    with (output / "proto_results.json").open("w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=2)

    print("=== PLATFORM ===", json.dumps(plat))
    print("=== PRIMITIVES (500 runs) ===", json.dumps(prim))
    print("=== IMT SCALING ===")
    for r in scaling:
        print(
            f"N={r['revoked_count']:>7} depth={r['tree_depth']:>2} "
            f"proof={r['proof_bytes']:>3}B ins={r['insert_ms'][0]:.3f}ms "
            f"prove={r['prove_ms'][0]:.4f}ms ver={r['verify_proof_ms'][0]:.3f}ms "
            f"e2e={r['station_e2e_checks_ms'][0]:.3f}ms"
        )
    print("=== TCP LOOPBACK ===", json.dumps(tcp))
    print("=== TCP 300ms RTT ===", json.dumps(tcp_300))
    print("=== BATCH & BANDWIDTH (N=10000, M=2400) ===",
          json.dumps([r for r in batch_bw["centre_batch_refresh"] if r["pending_commands"] == 2400]))
    print("=== GAP RESYNC STRESS (30 stations, 2400 cmds, 30% rev) ===")
    for g in gap_stress:
        print(" ", json.dumps(g))
    passed = sum(t["pass"] for t in reg)
    print(f"=== SECURITY REGRESSION ({passed}/{len(reg)}) ===")
    for t in reg:
        print(f"  [{t['id']:>2}] {t['case']}: {t['observed']} (PASS={t['pass']})")
    print("=== EXTERNAL BASELINES (CompactSMT-256 / SMT-256 / CRL / CRLite) ===")
    for r in ext_cmp["smt_vs_imt_scaling"]:
        smt_str = (
            f" smt256_raw={r['smt256_raw_proof_bytes']}B smt256_ver={r['smt256_verify_ms'][0]:.3f}ms"
            if "smt256_verify_ms" in r else ""
        )
        print(
            f"N={r['revoked_count']:>7} csmt_proof={r['csmt_proof_bytes']}B ins={r['csmt_insert_ms'][0]:.4f}ms "
            f"prove={r['csmt_prove_ms'][0]:.4f}ms ver={r['csmt_verify_ms'][0]:.4f}ms "
            f"crl_gsmr={r['crl_full_gsmr_sec']}s crlite_gsmr={r['crlite_gsmr_sec']}s{smt_str}"
        )
    print("=== CENTER BATCH REFRESH COMPARISON ===", json.dumps(ext_cmp["center_refresh_comparison"]))
    print("=== CONTROL PLANE ABLATION ===", json.dumps(cp_ablation))
    if passed != len(reg):
        raise RuntimeError("A prototype regression check did not pass. See proto_results.json.")


def main():
    parser = output_parser("Run synthetic desktop prototype benchmarks.", "benchmark")
    parser.add_argument("--openssl", default="openssl", help="OpenSSL executable on PATH or its full path")
    parser.add_argument("--libcrypto", type=Path, help=f"OpenSSL {OPENSSL_VERSION} libcrypto path")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--skip-loopback", action="store_true", help="omit TCP measurements and mark them skipped")
    modes.add_argument("--gap-only", action="store_true", help="run the deterministic payload model without OpenSSL")
    args = parser.parse_args()
    output = prepare_output(args.out_dir, parser)
    if args.gap_only:
        with (output / "gap_resync_stress.json").open("w", encoding="utf-8") as stream:
            json.dump(bench_gap_resync_and_bandwidth_stress(), stream, indent=2)
        return

    executable = shutil.which(args.openssl)
    if executable is None:
        parser.error(f"OpenSSL {OPENSSL_VERSION} executable not found. Set --openssl.")
    try:
        keys = initialize_benchmark_crypto(Path(executable).absolute(), args.libcrypto)
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        parser.error(f"benchmark setup failed: {exc}")
    try:
        run_benchmark(output, args.skip_loopback)
    finally:
        for key in keys:
            _LIB.EVP_PKEY_free(key)


if __name__ == "__main__":
    main()
