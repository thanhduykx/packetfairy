# Copyright (c) Thanh Duy-Steve Author (@thanhduykx) - original contributions. https://github.com/thanhduykx
"""Per-flow TCP sequence-number accounting.

Coordinate systems
------------------
* O-space ("original"): what the endpoints themselves think — every packet
  we RECEIVE carries seq/ack in O-space, because endpoints never learn
  about our rewrites.
* T-space ("transformed"): what actually goes on the wire after we edit
  payloads. T = O + sum(delta_i for edits with boundary_i <= O).

Rule of thumb:
* seq of an outgoing packet: shift O -> T with `shift_seq`.
* ack of an outgoing packet: it lives in T-space of the *reverse* stream
  (the receiver counted the bytes it actually got), so map it back to
  O-space with `shift_ack` before forwarding (it resolves the reverse
  tuple internally).

Keys are exact 4-tuples as seen on the wire:
    flow key = (src_ip, sport, dst_ip, dport)
An edit recorded under tuple K shifts seq of later packets with tuple K,
and acks of packets carrying the reverse tuple.
"""
from __future__ import annotations

from threading import Lock

MAX_EDITS_PER_DIRECTION = 128


class FlowTable:
    def __init__(self) -> None:
        # key -> list[(boundary_in_O, delta)] in chronological order
        self._edits: dict[tuple, list[tuple[int, int]]] = {}
        self._lock = Lock()

    def shift_seq(self, key: tuple, seq: int) -> int:
        """O-space seq -> T-space seq."""
        with self._lock:
            edits = self._edits.get(key)
            if not edits:
                return seq
            return seq + sum(delta for boundary, delta in edits if seq >= boundary)

    def shift_ack(self, key: tuple, ack: int) -> int:
        """T-space ack (as counted by the receiver of this stream) -> O-space ack.

        `key` is the tuple of the packet *carrying* the ack; edits live under
        the reverse tuple (the stream being acknowledged). Inverse of
        shift_seq, applied greedily: for each edit (b, d) in order, an ack
        beyond the transformed end of the edit (b + d) is rewound by d.
        """
        rev_key = (key[2], key[3], key[0], key[1])
        with self._lock:
            edits = self._edits.get(rev_key)
            if not edits:
                return ack
            out = ack
            for boundary, delta in edits:
                if out >= boundary + delta:
                    out -= delta
            return out

    def record(self, key: tuple, boundary: int, delta: int) -> None:
        """Record that stream `key` changed by `delta` bytes from `boundary` (O-space) on."""
        if delta == 0:
            return
        with self._lock:
            edits = self._edits.setdefault(key, [])
            edits.append((boundary, delta))
            if len(edits) > MAX_EDITS_PER_DIRECTION:
                # Keep the most recent edits; old ones are virtually never
                # referenced again on a live web flow.
                del edits[: len(edits) - MAX_EDITS_PER_DIRECTION]

    def clear(self) -> None:
        with self._lock:
            self._edits.clear()
