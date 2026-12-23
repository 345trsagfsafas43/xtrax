"""Control-flow deflattening for dispatcher-flattened methods.

Targets one shape: a method whose body is a dispatcher loop (switch on a
state local, case blocks ending in const-state-store + goto dispatcher).

v1 linearized only acyclic state graphs. v2 (``DEFLATTEN_VERSION = 2``)
reconstructs cycles as real CFG edges: the dispatcher/state machinery is
removed and each block's successor edge becomes an explicit goto (or
fallthrough when the successor is emitted next), so loop backedges —
including conditional exits expressed as state stores — survive as
ordinary branches. Conditional branches *inside* a block are still
refused (they are not dispatcher edges), as are interior targets,
misaligned handlers, StackMapTables, and inconsistent stack depths at
any block start across all incoming edges. Anything refused is counted
with a reason — never partially rewritten.

Preconditions (any failure refuses the whole method):
* method has no StackMapTable (frames at offsets would misalign);
* unique state slot (written at block ends, read by the dispatcher);
* every branch target is a block start or the dispatcher;
* no branch target strictly inside a block;
* exception handler ranges align to block boundaries;
* consistent stack depth at every block start across incoming edges
  (checked over the full successor graph, cycles included);
* every block reachable from the entry block.
"""

from __future__ import annotations

import struct
import time
import zipfile
from pathlib import Path
from typing import Any, Optional

from . import patch, transforms

DEFLATTEN_VERSION = 2

_BRANCH_OPS = set(range(0x99, 0xA9)) | {0xC6, 0xC7}
_GOTO_OPS = {0xA7, 0xC8}
_SWITCH_OPS = {0xAA, 0xAB}
_RETURN_OPS = set(range(0xAC, 0xB2)) | {0xBF}
_STORE_OPS = set(range(0x36, 0x3B)) | {0x84}  # istore*, iinc (approx)


def _stack_effect(op: int, ln: int) -> tuple[int, int]:
    """(pop, push) counts for the straight-line ops we simulate.
    Returns (-1, -1) for ops outside the simulation subset."""
    # loads
    if op in (0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x10, 0x11, 0x12, 0x13):
        return (0, 1)
    if op == 0x14:  # ldc2_w
        return (0, 2)
    if 0x1A <= op <= 0x1D or 0x2A <= op <= 0x2D or op in (0x15, 0x19):
        return (0, 1)
    if op == 0x15:
        return (0, 1)
    # stores consume one
    if 0x3B <= op <= 0x3E or op in (0x36, 0x3A) or 0x4B <= op <= 0x4E:
        return (1, 0)
    # int arithmetic
    if op in (0x60, 0x64, 0x68, 0x6C, 0x70, 0x78, 0x7A, 0x7C, 0x80, 0x82, 0x7E):
        return (2, 1)
    if op in (0x74, 0x92, 0x93, 0x91):  # ineg/i2b/i2c/i2s
        return (1, 1)
    if op == 0x84:  # iinc
        return (0, 0)
    if op == 0x59:  # dup
        return (0, 1)
    if op == 0x57:  # pop
        return (1, 0)
    if op == 0x58:  # pop2 (approx as 2 slots; category-2 unmodelled)
        return (2, 0)
    if op == 0x00:  # nop
        return (0, 0)
    if op == 0xBC:  # newarray
        return (1, 1)
    if op == 0xBD:  # anewarray
        return (1, 1)
    if op == 0xBE:  # arraylength
        return (1, 1)
    if op in (0x2E, 0x2F, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35):  # xaload
        return (2, 1)
    if op in (0x4F, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56):  # xastore
        return (3, 0)
    if op == 0xBB:  # new
        return (0, 1)
    if op in (0xB2,):  # getstatic (field; category-2 approx as 1)
        return (0, 1)
    if op in (0xB3,):  # putstatic
        return (1, 0)
    if op in (0xB4,):  # getfield
        return (1, 1)
    if op in (0xB5,):  # putfield
        return (2, 0)
    if op in (0xB6, 0xB7, 0xB8, 0xB9, 0xBA):
        # Call depth needs descriptor arity — handled by caller via
        # _call_stack_effect; returning (-1,-1) here would refuse.
        # Conservative fallback used only when caller lacks the pool:
        # treat as (1, 0)... callers in this module always use the
        # descriptor-aware path, so this is unreachable in practice.
        return (-1, -1)
    return (-1, -1)


def _call_stack_effect(code: bytes, off: int, op: int, pool: dict[int, Any]) -> tuple[int, int]:
    """(pop, push) for invoke* using the method descriptor arity.

    Category-2 (J/D) params count 2 slots; return J/D pushes 2.
    """
    from . import transforms as _t

    idx = struct.unpack_from(">H", code, off + 1)[0]
    _owner, _name, desc = _t._resolve_ref(pool, idx)
    if op == 0xB8:  # invokestatic: no receiver
        nargs = _arg_slots_width(desc, True)
        recv = 0
    else:
        nargs = _arg_slots_width(desc, True)
        recv = 1
    ret = _return_type(desc)
    push = 2 if ret in ("J", "D") else 0 if ret == "V" else 1
    return (recv + nargs, push)


def _arg_slots_width(desc: str, is_static: bool) -> int:
    slots = _arg_slots(desc, is_static)
    width = 0
    for s in slots:
        width += 2 if s in ("J", "D") else 1
    return width


def _arg_slots(desc: str, is_static: bool) -> list[str]:
    if not desc.startswith("("):
        return []
    params = desc[1:].split(")", 1)[0]
    slots: list[str] = []
    i = 0
    while i < len(params):
        ch = params[i]
        if ch == "[":
            j = i
            while j < len(params) and params[j] == "[":
                j += 1
            if j < len(params) and params[j] == "L":
                k = params.index(";", j) + 1
            else:
                k = j + 1
            slots.append(params[i:k])
            i = k
        elif ch == "L":
            k = params.index(";", i) + 1
            slots.append(params[i:k])
            i = k
        else:
            slots.append(ch)
            i += 1
    if not is_static:
        slots.insert(0, "<this>")
    return slots


def _return_type(desc: str) -> str:
    if ")" not in desc:
        return "V"
    return desc.split(")", 1)[1] or "V"


def _load_slot(code: bytes, off: int, op: int) -> Optional[int]:
    if 0x1A <= op <= 0x1D or 0x2A <= op <= 0x2D:
        return op - 0x1A if op <= 0x1D else op - 0x2A
    if op in (0x15, 0x19):
        return code[off + 1] if off + 1 < len(code) else None
    return None


def _const_at(code: bytes, off: int, op: int) -> Optional[int]:
    if 0x02 <= op <= 0x08:
        return op - 0x03
    if op == 0x10 and off + 1 < len(code):
        return struct.unpack_from(">b", code, off + 1)[0]
    if op == 0x11 and off + 2 < len(code):
        return struct.unpack_from(">h", code, off + 1)[0]
    return None


def deflatten_method(
    code: bytes,
    handlers: list[tuple[int, int, int, int]],
    has_stackmap: bool,
    pool: Optional[dict[int, Any]] = None,
) -> tuple[Optional[bytes], Optional[list[tuple[int, int, int, int]]], dict[str, Any]]:
    """Try to linearize one dispatcher-flattened method.

    handlers: (start_pc, end_pc, handler_pc, catch_type) tuples.
    pool: constant pool of the owning class (needed for call stack
    effects); when None, invoke depths are unmodelled and any method
    containing invokes is refused as depth_unmodelled_opcode.
    Returns (new_code, new_handlers, info); new_code None means refused
    with info["reason"] set. On success info["blocks"] counts blocks.
    """
    info: dict[str, Any] = {"reason": None, "blocks": 0}
    if has_stackmap:
        info["reason"] = "stackmap_present"
        return None, None, info
    try:
        insns = transforms._decode_code(code)
    except Exception:
        info["reason"] = "decode_failed"
        return None, None, info
    if not insns:
        info["reason"] = "empty"
        return None, None, info
    by_off = {off: i for i, (off, _op, _tg, _ln) in enumerate(insns)}

    # Find dispatcher switches: switch whose previous insn is a load.
    dispatchers: list[tuple[int, int, list[int]]] = []  # (insn idx, state slot, targets)
    for idx, (_off, op, tg, _ln) in enumerate(insns):
        if op in _SWITCH_OPS:
            if idx == 0:
                continue
            poff, pop_, _pt, _pl = insns[idx - 1]
            slot = _load_slot(code, poff, pop_)
            if slot is not None and tg:
                dispatchers.append((idx, slot, list(tg)))
    if not dispatchers:
        info["reason"] = "no_dispatcher"
        return None, None, info
    if len(dispatchers) > 1:
        info["reason"] = "multiple_dispatchers"
        return None, None, info
    disp_idx, state_slot, switch_targets = dispatchers[0]
    disp_off = insns[disp_idx][0]

    # State values per target: need the switch keys. Re-decode switch.
    state_of_target = _switch_state_map(code, insns[disp_idx])
    if state_of_target is None:
        info["reason"] = "switch_unparsed"
        return None, None, info
    case_targets = set(state_of_target.values())  # block start offsets
    if disp_off not in case_targets and len(case_targets) < 3:
        info["reason"] = "too_few_cases"
        return None, None, info

    # The dispatcher block itself (header) sits before the switch; entry
    # code up to dispatcher is the prologue. Blocks are case targets.
    case_blocks = sorted(case_targets)

    # Validate: every branch target anywhere is a case start, the
    # dispatcher load (header), the switch itself, or 0 (entry).
    # Interior targets refuse.
    disp_load_off = insns[disp_idx - 1][0] if disp_idx > 0 else disp_off
    allowed_targets = set(case_targets) | {disp_off, disp_load_off, 0}
    for _off, op, tg, _ln in insns:
        if op in _BRANCH_OPS or op in _GOTO_OPS or op in _SWITCH_OPS:
            for t in tg:
                if t not in allowed_targets:
                    info["reason"] = "interior_branch_target"
                    return None, None, info
    # Handler ranges must align to block boundaries / dispatcher.
    for hs, he, hp, _ct in handlers:
        for p in (hs, he, hp):
            if p not in allowed_targets and p != len(code):
                info["reason"] = "handler_misaligned"
                return None, None, info

    # Map each insn idx to its block start offset (or None for non-case regions).
    def _block_of(idx: int) -> Optional[int]:
        off = insns[idx][0]
        # walk back to nearest start <= off that is a case start
        cand = max((s for s in case_blocks if s <= off), default=None)
        return cand

    # Successor analysis per case block (lists: conditional terminators
    # have two edges — branch target + state successor).
    successors: dict[int, list[int]] = {}
    block_end_idx: dict[int, int] = {}  # last insn idx belonging to block (exclusive end)
    for bstart in case_blocks:
        bidx = by_off.get(bstart)
        if bidx is None:
            info["reason"] = "block_missing"
            return None, None, info
        # block extent: until next case start / dispatcher / end
        nxt = min([s for s in case_blocks if s > bstart] + [disp_off], default=len(code))
        _succ, end_idx, reason = _block_successor(
            insns, by_off, bidx, nxt, state_slot, state_of_target, disp_off, code
        )
        if reason is not None:
            info["reason"] = reason
            return None, None, info
        successors[bstart] = _succ
        block_end_idx[bstart] = end_idx

    # Entry successor: code before dispatcher initializes state then
    # falls into dispatcher. Find initial state: last const-store to
    # state_slot before dispatcher.
    entry_state = _initial_state(insns, disp_idx, state_slot, code)
    if entry_state is None or entry_state not in state_of_target:
        info["reason"] = "no_initial_state"
        return None, None, info
    entry_block = state_of_target[entry_state]

    # v2: full successor graph (cycles allowed). Reachability from the
    # entry block must cover every case block; emit order is DFS pre-order
    # so backedges become backward gotos and forward edges short hops.
    info["cyclic"] = False
    order: list[int] = []
    seen: set[int] = set()
    stack: list[int] = [entry_block]
    # Iterative DFS preserving successor-first order (push reversed so the
    # first-listed successor is visited first).
    while stack:
        cur = stack.pop()
        if cur in seen:
            continue
        seen.add(cur)
        order.append(cur)
        for succ in reversed(successors.get(cur, [])):
            if succ in seen:
                info["cyclic"] = True
            stack.append(succ)
    if set(order) != set(case_blocks):
        # Unreached blocks (dead states) — refuse: they may be reachable
        # via handlers we aligned but did not trace.
        info["reason"] = "unreached_blocks"
        return None, None, info
    # Detect any backedge (successor emitted before this block).
    for b in case_blocks:
        for succ in successors.get(b, []):
            if order.index(succ) < order.index(b):
                info["cyclic"] = True

    # Stack-depth consistency over the full graph: every block must start
    # at the same depth from every incoming edge. Propagate in DFS order;
    # a block revisited with a different entry depth refuses the method.
    entry_depth: dict[int, int] = {entry_block: 0}
    for bstart in order:
        if bstart not in entry_depth:
            info["reason"] = "depth_inconsistent"
            return None, None, info
        bidx = by_off[bstart]
        end_idx = block_end_idx[bstart]
        d = entry_depth[bstart]
        for j in range(bidx, end_idx):
            _o, op, _t, _l = insns[j]
            if op in _RETURN_OPS or op in _GOTO_OPS:
                # Terminators were stripped/validated by successor
                # analysis; they do not participate in depth flow.
                break
            if op in _BRANCH_OPS:
                # Conditional terminator (v2 two-edge shape): pops its
                # operands (2 for if_icmp*, 1 for if*) and ends the block's
                # straight-line flow — both edges inherit the depth after
                # the pop, exactly like the fallthrough state tail would.
                d -= 2 if 0x9F <= op <= 0xA4 else 1
                if d < 0:
                    info["reason"] = "depth_underflow"
                    return None, None, info
                break
            if op in (0xB6, 0xB7, 0xB8, 0xB9, 0xBA):
                if pool is None:
                    info["reason"] = "depth_unmodelled_opcode"
                    return None, None, info
                try:
                    pop, push = _call_stack_effect(code, _o, op, pool)
                except Exception:
                    info["reason"] = "depth_unmodelled_opcode"
                    return None, None, info
            else:
                pop, push = _stack_effect(op, _l)
            if pop < 0:
                info["reason"] = "depth_unmodelled_opcode"
                return None, None, info
            d -= pop
            if d < 0:
                info["reason"] = "depth_underflow"
                return None, None, info
            d += push
            if op in _RETURN_OPS:
                break
        for succ in successors.get(bstart, []):
            if succ in entry_depth and entry_depth[succ] != d:
                info["reason"] = "depth_inconsistent"
                return None, None, info
            entry_depth.setdefault(succ, d)

    new_code, new_handlers = _emit_cfg(
        code,
        insns,
        by_off,
        order,
        block_end_idx,
        successors,
        state_slot,
        disp_off,
        entry_block,
        handlers,
    )
    if new_code is None:
        # Fall back to the v1 linearizer for acyclic graphs (it handles
        # the fallthrough-tail shapes the CFG emitter also covers, and
        # keeps the proven path for straight chains).
        if not info.get("cyclic"):
            new_code, new_handlers = _emit_linear(
                code,
                insns,
                by_off,
                order,
                block_end_idx,
                successors,
                state_slot,
                disp_off,
                entry_block,
                handlers,
            )
    if new_code is None:
        info["reason"] = "emit_failed"
        return None, None, info
    info["blocks"] = len(order)
    return new_code, new_handlers, info


def _switch_state_map(
    code: bytes, insn: tuple[int, int, list[int], int]
) -> Optional[dict[int, int]]:
    """{state_value: target_offset} for a switch insn (default excluded)."""
    off, op, tg, _ln = insn
    pos = off + 1
    while pos % 4:
        pos += 1
    out: dict[int, int] = {}
    if op == 0xAA:  # tableswitch
        if pos + 12 > len(code):
            return None
        _default, low, high = struct.unpack_from(">iii", code, pos)
        if high - low > 100_000:
            return None
        for i in range(high - low + 1):
            rel = struct.unpack_from(">i", code, pos + 12 + 4 * i)[0]
            out[low + i] = off + rel
    else:  # lookupswitch
        if pos + 8 > len(code):
            return None
        _default, npairs = struct.unpack_from(">ii", code, pos)
        if npairs < 0 or npairs > 100_000:
            return None
        for i in range(npairs):
            match, rel = struct.unpack_from(">ii", code, pos + 8 + 8 * i)
            out[match] = off + rel
    return out


def _block_successor(
    insns: list[tuple[int, int, list[int], int]],
    by_off: dict[int, int],
    bidx: int,
    block_end_off: int,
    state_slot: int,
    state_of_target: dict[int, int],
    disp_off: int,
    code: bytes,
) -> tuple[list[int], int, Optional[str]]:
    """(successor_blocks, end_insn_idx_exclusive, refuse_reason).

    End hunt: const(K); istore state; goto disp  |  goto target |
    return/athrow | fallthrough (next insn is a block start) |
    conditional terminator: [cmp-expr] if* -> EXIT; const(K); istore
    state; goto disp  (two edges: branch target + state successor — the
    real loop-exit shape flatteners emit).
    """
    idx = bidx
    while idx < len(insns):
        off, op, tg, ln = insns[idx]
        if off >= block_end_off and insns[idx][0] != off:
            pass
        # Terminal?
        if op in _RETURN_OPS:
            return [], idx + 1, None
        # Conditional terminator (v2): if* at the tail whose fallthrough is
        # exactly [const(K), istore state, goto disp]. Edges: branch target
        # block + state successor. Anything else conditional refuses.
        if op in _BRANCH_OPS:
            if tg and tg[0] in state_of_target.values() and idx + 3 < len(insns):
                c_off, c_op, _ct, _cl = insns[idx + 1]
                s_off, s_op, _st, _sl = insns[idx + 2]
                g_off, g_op, g_tg, _gl = insns[idx + 3]
                kval = _const_at(code, c_off, c_op)
                if (
                    s_op == 0x36
                    and code[s_off + 1] == state_slot
                    and g_op in _GOTO_OPS
                    and g_tg
                    and g_tg[0] in (disp_off, disp_off - 2)
                    and kval is not None
                    and kval in state_of_target
                ):
                    return [tg[0], state_of_target[kval]], idx + 4, None
            return [], idx, "conditional_branch_in_block"
        # const + istore state + goto disp (3-insn tail, checked at istore)
        if op == 0x36 and code[off + 1] == state_slot and idx >= 1:
            prev_off, prev_op, _t, _l = insns[idx - 1]
            kval = _const_at(code, prev_off, prev_op)
            # next must be goto dispatcher (load insn before the switch,
            # or the switch itself — both are the dispatcher head)
            if idx + 1 < len(insns):
                noff, nop_, ntg, _nl = insns[idx + 1]
                if nop_ in _GOTO_OPS and ntg and ntg[0] in (disp_off, disp_off - 2):
                    if kval is None or kval not in state_of_target:
                        return [], idx, "unknown_next_state"
                    return [state_of_target[kval]], idx + 1, None
            return [], idx, "state_store_no_goto"
        if op in _GOTO_OPS:
            if tg and tg[0] == disp_off:
                return [], idx, "goto_dispatcher_without_state"
            if tg and tg[0] in state_of_target.values():
                return [tg[0]], idx + 1, None
            return [], idx, "goto_outside_blocks"
        if op in _SWITCH_OPS:
            return [], idx, "nested_switch"
        # fallthrough into next block?
        nxt_off = off + ln
        if nxt_off == block_end_off and nxt_off in state_of_target.values():
            return [nxt_off], idx + 1, None
        idx += 1
        if idx < len(insns) and insns[idx][0] >= block_end_off and block_end_off != disp_off:
            # ran past block end without terminator
            if insns[idx][0] == block_end_off and block_end_off in state_of_target.values():
                return [block_end_off], idx, None
            return [], idx, "block_fallthrough_unmodelled"
    return [], idx, "block_unterminated"


def _initial_state(
    insns: list[tuple[int, int, list[int], int]],
    disp_idx: int,
    state_slot: int,
    code: bytes,
) -> Optional[int]:
    # Last const+istore state before dispatcher.
    for idx in range(disp_idx - 1, 0, -1):
        off, op, _t, _l = insns[idx]
        if op == 0x36 and code[off + 1] == state_slot:
            prev_off, prev_op, _pt, _pl = insns[idx - 1]
            return _const_at(code, prev_off, prev_op)
    # istore_N shortcuts
    for idx in range(disp_idx - 1, 0, -1):
        off, op, _t, _l = insns[idx]
        if 0x3B <= op <= 0x3E and (op - 0x3B) == state_slot:
            prev_off, prev_op, _pt, _pl = insns[idx - 1]
            return _const_at(code, prev_off, prev_op)
    return None


def _emit_linear(
    code: bytes,
    insns: list[tuple[int, int, list[int], int]],
    by_off: dict[int, int],
    order: list[int],
    block_end_idx: dict[int, int],
    successors: dict[int, list[int]],
    state_slot: int,
    disp_off: int,
    entry_block: int,
    handlers: list[tuple[int, int, int, int]],
) -> tuple[Optional[bytes], Optional[list[tuple[int, int, int, int]]]]:
    """Assemble linearized code (acyclic, single-edge blocks only).

    Returns (None, None) on any inconsistency, including a two-edge
    conditional-terminator block (the CFG emitter owns those).

    Layout: [entry insns from 0 .. entry_block start, excluding dispatcher
    and its state-store tail] — actually entry insns are everything before
    the dispatcher except the tail const+istore. Then blocks in chain
    order, each stripped of its tail (const+istore+goto) or goto.
    Branch offsets inside blocks: only goto-to-block / conditional-to-block
    exist by precondition; conditional branches were refused in blocks, so
    remaining branches are gotos we strip or keep (goto to successor block
    becomes fallthrough => dropped). Handler pcs remapped via block map.
    """
    if any(len(v) > 1 for v in successors.values()):
        return None, None
    disp_idx = by_off[disp_off]
    # Dispatcher region spans the load feeding the switch through the
    # switch end. Gotos target the load offset. Everything before the
    # load is prologue except the entry goto into the load and the
    # initial const+istore state tail.
    disp_slot = state_slot
    # Find dispatcher load insn index (the insn immediately before switch).
    disp_load_idx = disp_idx - 1 if disp_idx > 0 else disp_idx
    # Prologue insns: [0 .. disp_load_idx), minus trailing
    # (const, istore state, goto disp) triple at the end.
    prologue_end = disp_load_idx
    # strip trailing goto-to-dispatcher if present
    if prologue_end > 0:
        _poff, pop_, _t, _l = insns[prologue_end - 1]
        if pop_ in _GOTO_OPS:
            prologue_end -= 1
    if prologue_end >= 2:
        poff, pop_, _t, _l = insns[prologue_end - 1]
        if pop_ == 0x36 and code[poff + 1] == disp_slot:
            prologue_end -= 2  # const + istore
        elif 0x3B <= pop_ <= 0x3E and (pop_ - 0x3B) == disp_slot:
            prologue_end -= 2
    pieces: list[tuple[int, int]] = []  # (old_start_off, old_end_off) kept ranges, in emit order
    if prologue_end > 0:
        pieces.append((0, insns[prologue_end - 1][0] + insns[prologue_end - 1][3]))
    for bstart in order:
        bidx = by_off[bstart]
        end_idx = block_end_idx[bstart]
        # Detect tail shape from the last insns of the block:
        #  - [const, istore state, goto disp]: strip all 3
        #  - [goto]: strip 1
        #  - [return]: keep (terminator stays)
        keep_end = end_idx
        if end_idx - bidx >= 3 and end_idx >= 3:
            t_off, t_op, _t, _l = insns[end_idx - 1]
            m_off, m_op, _t2, _l2 = insns[end_idx - 2]
            p_off, p_op, _t3, _l3 = insns[end_idx - 3]
            if (
                t_op in _GOTO_OPS
                and (m_op == 0x36 and code[m_off + 1] == disp_slot)
                and _const_at(code, p_off, p_op) is not None
            ):
                keep_end = end_idx - 3
        if keep_end == end_idx and end_idx > bidx:
            _lo, lop, _t, _l = insns[end_idx - 1]
            if lop in _GOTO_OPS:
                keep_end = end_idx - 1
        if keep_end <= bidx:
            continue
        ks = insns[bidx][0]
        ke = insns[keep_end - 1][0] + insns[keep_end - 1][3]
        pieces.append((ks, ke))
    # Offset map: old block start -> new offset (for handler remap).
    new_offset_of: dict[int, int] = {}
    pos_new = 0
    for ks, ke in pieces:
        new_offset_of[ks] = pos_new
        pos_new += ke - ks
    total = pos_new
    # Handler remap: every handler boundary must be a piece start or piece end.
    new_handlers: list[tuple[int, int, int, int]] = []
    for hs, he, hp, ct in handlers:

        def _map_pc(pc: int) -> Optional[int]:
            if pc in new_offset_of:
                return new_offset_of[pc]
            # range end may be a piece end: map to new end of that piece
            for ks, ke in pieces:
                if pc == ke:
                    return new_offset_of[ks] + (ke - ks)
            return None

        nhs, nhe, nhp = _map_pc(hs), _map_pc(he), _map_pc(hp)
        if nhs is None or nhe is None or nhp is None:
            return None, None
        new_handlers.append((nhs, nhe, nhp, ct))
    out = bytearray()
    for ks, ke in pieces:
        chunk = bytearray(code[ks:ke])
        # Rewrite branch offsets inside chunk that target block starts.
        # (Only gotos-to-successor were stripped as tails; any surviving
        # branch targets a block start by precondition validation.)
        _rewrite_chunk_branches(chunk, ks, insns, by_off, pieces, new_offset_of)
        out += chunk
    if len(out) != total:
        return None, None
    return bytes(out), new_handlers


def _emit_cfg(
    code: bytes,
    insns: list[tuple[int, int, list[int], int]],
    by_off: dict[int, int],
    order: list[int],
    block_end_idx: dict[int, int],
    successors: dict[int, list[int]],
    state_slot: int,
    disp_off: int,
    entry_block: int,
    handlers: list[tuple[int, int, int, int]],
) -> tuple[Optional[bytes], Optional[list[tuple[int, int, int, int]]]]:
    """CFG emitter (v2): blocks in DFS order, dispatcher machinery removed.

    Each block's tail is stripped: [const, istore, goto] for a plain edge,
    or [const, istore, goto] after a conditional terminator (the ``if*``
    itself is KEPT — it becomes the block's real conditional branch, its
    offset rewritten to the branch-target block; the fallthrough edge
    becomes the appended goto or fallthrough). A successor emitted next
    falls through; otherwise an explicit ``goto`` (wide when needed) is
    appended. Returns (None, None) on any inconsistency.
    """
    disp_idx = by_off[disp_off]
    disp_load_idx = disp_idx - 1 if disp_idx > 0 else disp_idx
    prologue_end = disp_load_idx
    if prologue_end > 0:
        _poff, pop_, _t, _l = insns[prologue_end - 1]
        if pop_ in _GOTO_OPS:
            prologue_end -= 1
    if prologue_end >= 2:
        poff, pop_, _t, _l = insns[prologue_end - 1]
        if pop_ == 0x36 and code[poff + 1] == state_slot:
            prologue_end -= 2
        elif 0x3B <= pop_ <= 0x3E and (pop_ - 0x3B) == state_slot:
            prologue_end -= 2

    # Kept ranges per block: (old_start, old_end, fallthrough_successor).
    # For a two-edge (conditional-terminator) block the kept range ends at
    # the if* insn (branch kept, offsets rewritten later); the appended
    # goto serves the fallthrough/state edge (successors[block][1]).
    # For a plain block the kept range excludes the whole tail and the
    # appended goto serves successors[block][0].
    block_ranges: list[tuple[int, int, Optional[int]]] = []
    if prologue_end > 0:
        block_ranges.append(
            (0, insns[prologue_end - 1][0] + insns[prologue_end - 1][3], entry_block)
        )
    for bstart in order:
        bidx = by_off[bstart]
        end_idx = block_end_idx[bstart]
        succs = successors.get(bstart, [])
        keep_end = end_idx
        if len(succs) == 2:
            # Conditional terminator: ... if*; const; istore; goto.
            # Keep through the if* (end_idx-3), drop the 3-insn tail half.
            keep_end = end_idx - 3
            fall_succ: Optional[int] = succs[1]
        else:
            stripped = False
            if end_idx - bidx >= 3 and end_idx >= 3:
                t_off, t_op, _t, _l = insns[end_idx - 1]
                m_off, m_op, _t2, _l2 = insns[end_idx - 2]
                p_off, p_op, _t3, _l3 = insns[end_idx - 3]
                if (
                    t_op in _GOTO_OPS
                    and (m_op == 0x36 and code[m_off + 1] == state_slot)
                    and _const_at(code, p_off, p_op) is not None
                ):
                    keep_end = end_idx - 3
                    stripped = True
            if not stripped and end_idx > bidx:
                _lo, lop, _t, _l = insns[end_idx - 1]
                if lop in _GOTO_OPS:
                    keep_end = end_idx - 1
                    stripped = True
            fall_succ = succs[0] if succs else None
        ks = insns[bidx][0]
        ke = insns[keep_end - 1][0] + insns[keep_end - 1][3] if keep_end > bidx else ks
        block_ranges.append((ks, ke, fall_succ))

    # First pass: sizes. A goto edge to a non-next successor costs 3 bytes
    # (or 5 wide); fallthrough/terminal costs 0. Wide-ness needs distances,
    # which need sizes — iterate to a fixed point, widening as needed.
    wide: dict[int, bool] = {}
    for _ in range(8):
        offsets: dict[int, int] = {}
        pos = 0
        for idx, (ks, ke, _succ) in enumerate(block_ranges):
            offsets[ks] = pos
            pos += ke - ks
            succ = block_ranges[idx][2]
            nxt = block_ranges[idx + 1][0] if idx + 1 < len(block_ranges) else None
            if succ is not None and succ != nxt:
                pos += 5 if wide.get(idx, False) else 3
        changed = False
        for idx, (_ks, _ke, succ) in enumerate(block_ranges):
            if succ is None:
                continue
            nxt = block_ranges[idx + 1][0] if idx + 1 < len(block_ranges) else None
            if succ == nxt:
                continue
            goto_pos = offsets[_ks] + (_ke - _ks)
            target_pos = offsets.get(succ)
            if target_pos is None:
                return None, None
            rel = target_pos - goto_pos if not wide.get(idx, False) else target_pos - goto_pos
            if not wide.get(idx, False) and not (-32768 <= rel <= 32767):
                wide[idx] = True
                changed = True
        if not changed:
            break

    # Handler remap over kept ranges (same rule as _emit_linear).
    new_handlers: list[tuple[int, int, int, int]] = []
    for hs, he, hp, ct in handlers:

        def _map_pc(pc: int) -> Optional[int]:
            if pc in offsets:
                return offsets[pc]
            for ks, ke, _s in block_ranges:
                if pc == ke:
                    return offsets[ks] + (ke - ks)
            return None

        nhs, nhe, nhp = _map_pc(hs), _map_pc(he), _map_pc(hp)
        if nhs is None or nhe is None or nhp is None:
            return None, None
        new_handlers.append((nhs, nhe, nhp, ct))

    out = bytearray()
    for idx, (ks, ke, succ) in enumerate(block_ranges):
        chunk = bytearray(code[ks:ke])
        _rewrite_chunk_branches(
            chunk, ks, insns, by_off, [(a, b) for a, b, _s in block_ranges], offsets
        )
        # The prologue range's "successor" is a fallthrough into the entry
        # block only when the entry block is emitted next; otherwise the
        # prologue needs an explicit goto too (handled uniformly below).
        nxt = block_ranges[idx + 1][0] if idx + 1 < len(block_ranges) else None
        if succ is not None and succ != nxt:
            target_pos = offsets.get(succ)
            if target_pos is None:
                return None, None
            goto_pos = len(out) + len(chunk)
            rel = target_pos - goto_pos
            if wide.get(idx, False):
                chunk += b"\xc8" + struct.pack(">i", rel)
            else:
                if not (-32768 <= rel <= 32767):
                    return None, None
                chunk += b"\xa7" + struct.pack(">h", rel)
        out += chunk
    return bytes(out), new_handlers


def _rewrite_chunk_branches(
    chunk: bytearray,
    chunk_start_old: int,
    insns: list[tuple[int, int, list[int], int]],
    by_off: dict[int, int],
    pieces: list[tuple[int, int]],
    new_offset_of: dict[int, int],
) -> None:
    """Fix branch offsets in one emitted chunk in place.

    Branch targets are block starts (validated). New target offset =
    new_offset_of[old_target]; new branch offset = that minus the new
    offset of the branch insn. Wide branches (goto_w) keep width.
    """
    # new offset of chunk start:
    new_base = new_offset_of.get(chunk_start_old)
    if new_base is None:
        return
    for off, op, tg, _ln in insns:
        if not (chunk_start_old <= off < chunk_start_old + len(chunk)):
            continue
        if op not in _BRANCH_OPS and op not in _GOTO_OPS:
            continue
        if not tg:
            continue
        target_old = tg[0]
        target_new = new_offset_of.get(target_old)
        if target_new is None:
            continue
        rel = target_new - (new_base + (off - chunk_start_old))
        local = off - chunk_start_old
        if op in (0xC8, 0xC9):  # goto_w / jsr_w (jsr refused earlier anyway)
            if local + 5 <= len(chunk):
                struct.pack_into(">i", chunk, local + 1, rel)
        else:
            if local + 3 <= len(chunk):
                struct.pack_into(">h", chunk, local + 1, rel)


def _pool_as_dict(pool_list: list[Optional[tuple[int, Any]]]) -> dict[int, Any]:
    """Convert patch's list pool to the transforms dict shape.

    patch entries are (tag, value) with tag ints; transforms entries are
    (kind_str, ...) with kinds utf8/num/class/string/ref/nat. Only the
    ref resolution path (_call_stack_effect via _resolve_ref) is used
    here, which needs class + nat entries in transforms shape.
    """
    out: dict[int, Any] = {}
    for idx, entry in enumerate(pool_list):
        if entry is None or idx == 0:
            continue
        tag, value = entry
        if tag == patch.CP_UTF8:
            try:
                out[idx] = ("utf8", patch._decode_mutf8(value))
            except Exception:
                out[idx] = ("utf8", "")
        elif tag == patch.CP_CLASS:
            out[idx] = ("class", value)
        elif tag == patch.CP_STRING:
            out[idx] = ("string", value)
        elif tag in (patch.CP_FIELDREF, patch.CP_METHODREF, patch.CP_INTERFACE_METHODREF):
            if isinstance(value, tuple) and len(value) == 2:
                out[idx] = ("ref", value[0], value[1])
        elif tag == patch.CP_NAME_AND_TYPE:
            if isinstance(value, tuple) and len(value) == 2:
                out[idx] = ("nat", value[0], value[1])
        elif tag in (patch.CP_INTEGER, patch.CP_FLOAT):
            out[idx] = ("num", value)
        elif tag in (patch.CP_LONG, patch.CP_DOUBLE):
            out[idx] = ("long", value)
        else:
            out[idx] = ("misc", value)
    return out


def _has_stackmap(cls: patch._ClassFile, member: patch._Member, code_attr: patch._CodeAttr) -> bool:
    for a in code_attr.attrs:
        if isinstance(a, patch._RawAttr):
            entry = cls.pool[a.name_index] if 0 < a.name_index < len(cls.pool) else None
            if entry is not None and entry[0] == patch.CP_UTF8:
                try:
                    if patch._decode_mutf8(entry[1]) == "StackMapTable":
                        return True
                except Exception:
                    continue
    return False


def deflatten_jar(jar: Path, out_jar: Path) -> dict[str, Any]:
    """Deflatten every eligible method in ``jar`` into ``out_jar``.

    Report: {version, stage: "deflatten", jar, out_jar, methods_seen,
    flattened_candidates, rewritten, refused: {reason: count},
    classes_touched, seconds}.
    """
    started = time.monotonic()
    jar = Path(jar).resolve()
    out_jar = Path(out_jar).resolve()
    report: dict[str, Any] = {
        "version": DEFLATTEN_VERSION,
        "stage": "deflatten",
        "jar": str(jar),
        "out_jar": str(out_jar),
        "methods_seen": 0,
        "flattened_candidates": 0,
        "rewritten": 0,
        "refused": {},
        "classes_touched": 0,
        "seconds": 0.0,
    }
    if jar == out_jar:
        report["error"] = "out_jar must differ from input jar"
        return report
    if not jar.is_file():
        report["error"] = f"jar not found: {jar}"
        return report

    def _refuse(reason: str) -> None:
        report["refused"][reason] = report["refused"].get(reason, 0) + 1

    with zipfile.ZipFile(jar) as zin:
        entries = zin.infolist()
        if out_jar.parent:
            out_jar.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(out_jar, "w", zipfile.ZIP_DEFLATED) as zout:
            for info in entries:
                if info.is_dir():
                    zout.writestr(info, b"")
                    continue
                try:
                    with zin.open(info, "r") as fh:
                        data = fh.read()
                except Exception:
                    report["error"] = f"unreadable entry: {info.filename}"
                    return report
                name = info.filename.replace("\\", "/")
                if not name.endswith(".class") or not data.startswith(b"\xca\xfe\xba\xbe"):
                    zout.writestr(info, data)
                    continue
                try:
                    cls = patch._parse_class(data)
                except Exception:
                    zout.writestr(info, data)
                    continue
                changed = False
                for member in cls.methods:
                    report["methods_seen"] += 1
                    code_attr = next(
                        (a for a in member.attrs if isinstance(a, patch._CodeAttr)), None
                    )
                    if code_attr is None:
                        continue
                    new_code, new_handlers, minfo = deflatten_method(
                        code_attr.code,
                        list(code_attr.exception_table),
                        _has_stackmap(cls, member, code_attr),
                        pool=_pool_as_dict(cls.pool),
                    )
                    if minfo.get("reason") == "no_dispatcher":
                        continue
                    report["flattened_candidates"] += 1
                    if new_code is None:
                        _refuse(str(minfo.get("reason") or "unknown"))
                        continue
                    code_attr.code = new_code
                    if new_handlers is not None:
                        code_attr.exception_table = list(new_handlers)
                    report["rewritten"] += 1
                    changed = True
                if changed:
                    report["classes_touched"] += 1
                    zout.writestr(info, patch._write_class(cls))
                else:
                    zout.writestr(info, data)
    report["seconds"] = round(time.monotonic() - started, 3)
    return report
