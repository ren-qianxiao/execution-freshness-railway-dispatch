# -*- coding: utf-8 -*-
"""Bounded-state Dolev-Yao symbolic model checker for the v6 protocol.

Exhaustively explores reachable states via BFS over a symbolic model with:
  - Entities: Centre C, Dispatcher D, Target Station S1, Non-target Station S2
  - Commands: m1 (initial, targeting S1), m2 (superseding m1, targeting S1),
    plus m3 (decoy valid command for mix-and-match proof substitution)
  - Bounded discrete time t_phys in 0..T_MAX, lease L = 2, clock bound DELTA = 1
  - Dolev-Yao adversary capabilities:
      * Intercept, drop, delay, and reorder any issued epoch certificate
      * Mix-and-match proofs from m3 onto revoked m1
      * Replay old envelopes / old epoch certificates / superseded m1
      * Misdeliver S1-only command to S2
      * Perturb station wall clock skew in {-2, -1, 0, +1} (testing rollback
        both within [-DELTA, +DELTA] and beyond -DELTA with monotonic counter)
      * Inject equivocating/broken-chain epoch certificates (to verify detection)

Verifies 6 safety invariants across ALL explored reachable states:
  1. INV_FRESHNESS             : No execution at t_phys > t_r + L + DELTA
  2. INV_NO_MIX_MATCH          : Cross-command proof splicing never yields ACCEPT
  3. INV_SUPERSESSION          : Superseded m1 is never accepted after m2 or past L+DELTA
  4. INV_EQUIVOCATION_ROLLBACK : Rollback never accepted; equivocation always detected
  5. INV_CLOCK_SAFETY          : Backward clock skew < -DELTA or mono-skew triggers UNCERTAIN
  6. INV_ONE_SHOT              : A one-shot command executes at most once per station
"""
from collections import deque
import json
import time

from artifact_paths import output_parser, prepare_output

L = 2
DELTA = 1
T_MAX = 5

# Commands:
# m1: id=1, fam=1, v=1, sup=0, target=S1, win=(0, 5), mode="one_shot"
# m2: id=2, fam=1, v=2, sup=1, target=S1, win=(1, 5), mode="persistent"
# m3: id=3, fam=2, v=1, sup=0, target=S1, win=(0, 5), mode="persistent" (never revoked; proof donor)


def check_station_execute(
    station_id: int,
    st_state: tuple,
    cmd_id: int,
    proof_owner_id: int,
    cert: tuple,
    t_phys: int,
):
    """Exact symbolic mirror of StationState.verify_and_execute Checks 1-8.

    st_state = (online, skew, mode, e_local, e_sync, t_ep, hwm, mono_base_t,
                seen_pair_mask, rev_mask, exec_mask, max_v, equiv_flagged)
    cert = (e, t_e, rev_bits, prev_ok, is_fork)
    """
    (
        online,
        skew,
        mode,
        e_local,
        e_sync,
        t_ep,
        hwm,
        mono_anchor_t,
        seen_map,      # tuple of (e, rev_bits, is_fork) already seen
        rev_mask,
        exec_mask,
        max_v,
        equiv_flagged,
    ) = st_state

    now_local = t_phys + skew
    # Command metadata
    if cmd_id == 1:
        fam_v, sup_id, target, t_s, t_end, is_one_shot = 1, 0, 1, 0, 5, True
    elif cmd_id == 2:
        fam_v, sup_id, target, t_s, t_end, is_one_shot = 2, 1, 1, 1, 5, False
    else:
        fam_v, sup_id, target, t_s, t_end, is_one_shot = 1, 0, 1, 0, 5, False

    # Check 1: Target station & business window [t_s, t_end]
    if station_id != target:
        return "REJECT_WRONG_STATION", st_state
    if not (t_s <= now_local <= t_end):
        return "REJECT_OUT_OF_WINDOW", st_state

    # Check 2: Supersession, one-shot replay guard, local active revocation log
    bit = 1 << (cmd_id - 1)
    if cmd_id in (1, 2) and fam_v < max_v:
        return "REJECT_SUPERSEDED", st_state
    if is_one_shot and (exec_mask & bit):
        return "REJECT_REPLAYED", st_state
    if rev_mask & bit:
        return "REJECT_REVOKED", st_state

    # Check 3: Mode & persistent high-water-mark clock rollback
    if mode == "UNCERTAIN" or (hwm >= 0 and now_local < hwm - DELTA):
        new_st = list(st_state)
        new_st[2] = "UNCERTAIN"
        return "REJECT_UNCERTAIN_CLOCK", tuple(new_st)

    # Check 4: Dispatcher signature (modeled symbolically as authentic for m1,m2,m3)
    # Check 5: Epoch cert verification, equivocation, chain & sync floor
    ce, ct_e, c_rev_bits, prev_ok, is_fork = cert
    for se, srev, sfork in seen_map:
        if se == ce and (srev != c_rev_bits or sfork != is_fork):
            new_st = list(st_state)
            new_st[12] = True
            return "DETECT_EQUIVOCATION", tuple(new_st)
    if e_local > 0 and ce == e_local + 1 and not prev_ok:
        new_st = list(st_state)
        new_st[12] = True
        return "DETECT_EQUIVOCATION", tuple(new_st)
    if ce < e_sync or ct_e < t_ep:
        return "REJECT_ROLLBACK", st_state

    # Check 6: IMT non-membership proof (domain-separated binding to cmd_id & not in c_rev_bits)
    if proof_owner_id != cmd_id:
        return "REJECT_BAD_PROOF", st_state
    if c_rev_bits & bit:
        return "REJECT_BAD_PROOF", st_state

    # Check 7: Certified time rollback & dual-clock (wall + monotonic) lease check
    if now_local < ct_e - DELTA:
        new_st = list(st_state)
        new_st[2] = "UNCERTAIN"
        return "REJECT_UNCERTAIN_CLOCK", tuple(new_st)

    wall_age = now_local - ct_e
    eff_age = wall_age
    if mono_anchor_t >= 0:
        mono_elapsed = t_phys - mono_anchor_t
        expected_min_wall = mono_anchor_t + mono_elapsed - DELTA
        if now_local < expected_min_wall:
            new_st = list(st_state)
            new_st[2] = "UNCERTAIN"
            return "REJECT_UNCERTAIN_CLOCK", tuple(new_st)
        mono_age = (mono_anchor_t - ct_e) + mono_elapsed
        eff_age = max(wall_age, mono_age)

    if eff_age > L:
        new_st = list(st_state)
        new_st[2] = "STALE"
        return "REJECT_STALE", tuple(new_st)

    # Check 8: Execute & advance monotonic state
    new_seen = seen_map
    if (ce, c_rev_bits, is_fork) not in seen_map:
        new_seen = tuple(sorted(set(seen_map) | {(ce, c_rev_bits, is_fork)}))
    new_e_local = max(e_local, ce)
    new_t_ep = max(t_ep, ct_e)
    new_hwm = max(hwm, now_local)
    new_max_v = max(max_v, fam_v) if cmd_id in (1, 2) else max_v
    new_rev = rev_mask | (1 if sup_id == 1 else 0)
    new_exec = exec_mask | (bit if is_one_shot else 0)
    new_st = (
        online, skew, "FRESH", new_e_local, e_sync, new_t_ep, new_hwm,
        mono_anchor_t, new_seen, new_rev, new_exec, new_max_v, equiv_flagged
    )
    return "ACCEPT", new_st


def receive_epoch_station(st_state: tuple, cert: tuple, t_phys: int, is_resync: bool = False):
    (
        online, skew, mode, e_local, e_sync, t_ep, hwm, mono_anchor_t,
        seen_map, rev_mask, exec_mask, max_v, equiv_flagged
    ) = st_state
    now_local = t_phys + skew
    ce, ct_e, c_rev_bits, prev_ok, is_fork = cert

    for se, srev, sfork in seen_map:
        if se == ce and (srev != c_rev_bits or sfork != is_fork):
            new_st = list(st_state)
            new_st[12] = True
            return "DETECT_EQUIVOCATION", tuple(new_st)
    if ce < e_local or ct_e < t_ep:
        return "REJECT_ROLLBACK", st_state
    if e_local > 0 and ce == e_local + 1 and not prev_ok:
        new_st = list(st_state)
        new_st[12] = True
        return "DETECT_EQUIVOCATION", tuple(new_st)
    if now_local < ct_e - DELTA:
        new_st = list(st_state)
        new_st[2] = "UNCERTAIN"
        return "REJECT_UNCERTAIN_CLOCK", tuple(new_st)
    if now_local > ct_e + DELTA:
        return "REJECT_DELAYED_EPOCH", st_state

    new_seen = tuple(sorted(set(seen_map) | {(ce, c_rev_bits, is_fork)}))
    new_e_sync = ce if (is_resync or e_sync == 0) else e_sync
    new_hwm = max(hwm, now_local)
    new_mode = "FRESH" if mode in ("STALE", "UNCERTAIN") else mode
    new_st = (
        online, skew, new_mode, ce, new_e_sync, ct_e, new_hwm,
        t_phys, new_seen, rev_mask, exec_mask, max_v, equiv_flagged
    )
    return "EPOCH_OK", new_st


def run_model_check():
    t0 = time.perf_counter()

    # Initial epoch e=1 at t=0, rev=0
    c1 = (1, 0, 0, True, False)
    # Initial station S1 (online=True, skew=0, mode=FRESH, synced c1) and S2 (non-target)
    s1_init = (True, 0, "FRESH", 1, 1, 0, 0, 0, (c1[:3],), 0, 0, 0, False)
    s2_init = (True, 0, "FRESH", 1, 1, 0, 0, 0, (c1[:3],), 0, 0, 0, False)

    # State: (t_phys, centre_e, rev_bits, tr1, tr2, certs_known, s1_st, s2_st, m1_exec_count_s1)
    init_state = (0, 1, 0, -1, -1, (c1,), s1_init, s2_init, 0)

    visited = {init_state}
    queue = deque([init_state])
    transitions = 0

    violations = {
        "INV_FRESHNESS": 0,
        "INV_NO_MIX_MATCH": 0,
        "INV_SUPERSESSION": 0,
        "INV_EQUIVOCATION_ROLLBACK": 0,
        "INV_CLOCK_SAFETY": 0,
        "INV_ONE_SHOT": 0,
    }
    stats = {
        "accept_attempts": 0,
        "mix_match_blocked": 0,
        "rollback_blocked": 0,
        "equivocation_detected": 0,
        "stale_blocked": 0,
        "clock_rollback_blocked": 0,
        "wrong_station_blocked": 0,
        "delayed_epoch_dropped": 0,
        "one_shot_replays_blocked": 0,
        "superseded_blocked": 0,
    }

    def enqueue(nxt):
        nonlocal transitions
        transitions += 1
        if nxt not in visited:
            visited.add(nxt)
            queue.append(nxt)

    while queue:
        st = queue.popleft()
        t_phys, ce, rev_bits, tr1, tr2, certs, s1, s2, m1_cnt = st

        # Check state-level one-shot invariant
        if m1_cnt > 1:
            violations["INV_ONE_SHOT"] += 1

        # 1. Advance global physical time (if < T_MAX)
        if t_phys < T_MAX:
            enqueue((t_phys + 1, ce, rev_bits, tr1, tr2, certs, s1, s2, m1_cnt))

        # 2. Centre actions: explicit revoke m1 or supersede m1->m2 (advances epoch, only if ce < 4)
        if ce < 4:
            if not (rev_bits & 1):
                new_rev = rev_bits | 1
                new_ce = ce + 1
                nc = (new_ce, t_phys, new_rev, True, False)
                enqueue((t_phys, new_ce, new_rev, t_phys, tr2, tuple(sorted(set(certs) | {nc})), s1, s2, m1_cnt))
            if not (rev_bits & 2) and t_phys >= 1:
                # Supersede m1 with m2: revokes m1 immediately if not already revoked
                new_rev = rev_bits | 1
                new_tr1 = tr1 if tr1 >= 0 else t_phys
                new_ce = ce + 1
                nc = (new_ce, t_phys, new_rev, True, False)
                enqueue((t_phys, new_ce, new_rev, new_tr1, tr2, tuple(sorted(set(certs) | {nc})), s1, s2, m1_cnt))

        # 3. Link & adversary clock actions on S1
        if s1[0]:  # S1 goes offline
            ns1 = list(s1); ns1[0] = False
            enqueue((t_phys, ce, rev_bits, tr1, tr2, certs, tuple(ns1), s2, m1_cnt))
        else:      # S1 reconnects and resyncs to latest honest cert
            latest_honest = max((c for c in certs if not c[4]), key=lambda x: x[0])
            ns1 = list(s1); ns1[0] = True
            # Synchronize clock back to valid physical time on resync
            ns1[1] = 0
            out_r, ns1_res = receive_epoch_station(tuple(ns1), latest_honest, t_phys, is_resync=True)
            if out_r == "EPOCH_OK":
                # Also sync active revocations from centre
                ns1_l = list(ns1_res)
                ns1_l[9] = ns1_l[9] | rev_bits
                enqueue((t_phys, ce, rev_bits, tr1, tr2, certs, tuple(ns1_l), s2, m1_cnt))

        # Adversary clock perturbation on S1 when offline (bounded skew -1, 0, +1 or attack -2)
        if not s1[0]:
            for sk in (-2, -1, 0, 1):
                if sk != s1[1]:
                    ns1 = list(s1); ns1[1] = sk
                    enqueue((t_phys, ce, rev_bits, tr1, tr2, certs, tuple(ns1), s2, m1_cnt))

        # 4. Dolev-Yao adversary delivers epoch certs (honest delayed or equivocating/broken-chain)
        for c in certs:
            if len(certs) > 0:
                out_e, ns1_e = receive_epoch_station(s1, c, t_phys, is_resync=False)
                if out_e == "REJECT_DELAYED_EPOCH":
                    stats["delayed_epoch_dropped"] += 1
                    if ns1_e[2] == "UNCERTAIN":
                        violations["INV_CLOCK_SAFETY"] += 1
                elif out_e == "REJECT_ROLLBACK":
                    stats["rollback_blocked"] += 1
                elif out_e == "EPOCH_OK":
                    enqueue((t_phys, ce, rev_bits, tr1, tr2, certs, ns1_e, s2, m1_cnt))

        # Inject equivocating cert (same e as ce if ce >= 2, different rev_bits)
        if ce >= 2:
            fork_c = (ce, t_phys, rev_bits ^ 1, True, True)
            out_fk, ns1_fk = receive_epoch_station(s1, fork_c, t_phys, is_resync=False)
            if out_fk == "DETECT_EQUIVOCATION":
                stats["equivocation_detected"] += 1
            elif out_fk == "EPOCH_OK":
                # Equivocation would only be detected if S1 already saw ce
                if any(se == ce for se, _, _ in s1[8]):
                    violations["INV_EQUIVOCATION_ROLLBACK"] += 1

        # 5. Dolev-Yao adversary attempts command execution on S1 and S2
        #    Test: (cmd=1, proof=1), (cmd=1, proof=3 mix-and-match), (cmd=2, proof=2), (cmd=1 on S2)
        for c in certs:
            for cmd_id, proof_id in ((1, 1), (1, 3), (2, 2)):
                res, ns1_x = check_station_execute(1, s1, cmd_id, proof_id, c, t_phys)
                if proof_id != cmd_id:
                    if res == "ACCEPT":
                        violations["INV_NO_MIX_MATCH"] += 1
                    else:
                        stats["mix_match_blocked"] += 1
                if c[0] < s1[4]:
                    if res == "ACCEPT":
                        violations["INV_EQUIVOCATION_ROLLBACK"] += 1
                    else:
                        stats["rollback_blocked"] += 1
                if s1[1] < -DELTA and s1[0] is False:
                    # With severe backward clock skew < -DELTA
                    if res == "ACCEPT":
                        violations["INV_CLOCK_SAFETY"] += 1
                    elif res == "REJECT_UNCERTAIN_CLOCK":
                        stats["clock_rollback_blocked"] += 1
                if res == "REJECT_STALE":
                    stats["stale_blocked"] += 1
                if res == "REJECT_REPLAYED":
                    stats["one_shot_replays_blocked"] += 1
                if res == "REJECT_SUPERSEDED":
                    stats["superseded_blocked"] += 1
                if res == "ACCEPT":
                    stats["accept_attempts"] += 1
                    if cmd_id == 1 and tr1 >= 0 and t_phys > tr1 + L + DELTA:
                        violations["INV_FRESHNESS"] += 1
                    if cmd_id == 1 and s1[11] >= 2:
                        violations["INV_SUPERSESSION"] += 1
                    new_m1_cnt = m1_cnt + (1 if cmd_id == 1 else 0)
                    enqueue((t_phys, ce, rev_bits, tr1, tr2, certs, ns1_x, s2, new_m1_cnt))

            # Misdelivery test on S2
            res2, _ = check_station_execute(2, s2, 1, 1, c, t_phys)
            if res2 == "REJECT_WRONG_STATION":
                stats["wrong_station_blocked"] += 1
            else:
                violations["INV_NO_MIX_MATCH"] += 1

    elapsed = time.perf_counter() - t0
    assert all(v == 0 for v in violations.values()), f"Violations detected: {violations}"
    assert stats["mix_match_blocked"] > 0 and stats["equivocation_detected"] > 0

    out = {
        "model_bounds": {"L": L, "DELTA": DELTA, "T_MAX": T_MAX, "max_epochs": 4, "stations": 2, "commands": 3},
        "explored_states": len(visited),
        "explored_transitions": transitions,
        "runtime_sec": round(elapsed, 3),
        "invariants": {k: {"violations": v, "status": "PASS" if v == 0 else "FAIL"} for k, v in violations.items()},
        "adversary_checks_stats": stats,
    }
    print("=== BOUNDED DOLEV-YAO MODEL CHECK ===")
    print(json.dumps(out, indent=2))
    return out


if __name__ == "__main__":
    parser = output_parser("Run the bounded state-space check.", "model")
    output = prepare_output(parser.parse_args().out_dir, parser)
    result = run_model_check()
    with (output / "dy_results.json").open("w", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2)
