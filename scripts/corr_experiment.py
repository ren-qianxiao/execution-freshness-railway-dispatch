"""Correlated disconnection/revocation experiment (CRN-aligned, 5 schemes).

Same connectivity and command arrival model as freshness_sim.py (using the same
CRN seed per profile), except that with probability P_CORR a revocation is moved
into the early surge phase [a', a' + 0.3*(b' - a')] of an overlapping offline
interval (a', b') of its target station. This models sudden disruptions (e.g.,
weather or track faults) triggering immediate cascading cancellations right as
communication drops.
"""
import json
import math
import numpy as np

from artifact_paths import output_parser, prepare_output

from freshness_sim import (
    HORIZON,
    L_FEAS,
    L_MAX,
    N_COMMANDS,
    N_STATIONS,
    P_REVOKE,
    PROFILES,
    SCHEMES,
    SEEDS,
    WINDOW,
    build_online_intervals,
    build_peer_encounters,
    latest_epoch_at_disconnect,
    latest_peer_sync_before,
    mean_ci_t,
)

L = L_FEAS
P_CORR = 0.7


def offline_intervals(iv):
    out, prev = [], 0.0
    for a, b in iv:
        if a > prev:
            out.append((prev, a))
        prev = b
    if prev < HORIZON:
        out.append((prev, HORIZON))
    return out


def run_seed(rng, corr_rng, p_corr: float, med: float):
    stations = [build_online_intervals(rng, med) for _ in range(N_STATIONS)]
    offs = [offline_intervals(iv) for iv in stations]

    t_s = np.cumsum(rng.exponential(HORIZON / N_COMMANDS, N_COMMANDS))
    t_s = t_s[t_s < HORIZON]
    n = len(t_s)
    sta = rng.integers(0, N_STATIONS, n)
    t_x = np.minimum(t_s + rng.uniform(0.0, WINDOW, n), HORIZON)
    revoked = rng.random(n) < P_REVOKE
    t_r = t_s + rng.random(n) * np.maximum(t_x - t_s, 1e-6)
    peer_enc = build_peer_encounters(rng, N_STATIONS)

    for i in range(n):
        if not revoked[i] or corr_rng.random() >= p_corr:
            continue
        cands = [
            (max(a, float(t_s[i])), min(b, float(t_x[i])))
            for a, b in offs[sta[i]]
            if min(b, float(t_x[i])) > max(a, float(t_s[i]))
        ]
        if cands:
            a, b = cands[corr_rng.integers(len(cands))]
            # Disruption-triggered cascading cancellation occurs early in the outage overlap
            early_end = a + 0.3 * (b - a)
            t_r[i] = corr_rng.uniform(a, max(early_end, a + 1e-6))

    out = {k: dict(exec_valid=0, valid=0, stale=0, beyond=0) for k in SCHEMES}
    for i in range(n):
        st_idx = int(sta[i])
        iv, ts, tx = stations[st_idx], float(t_s[i]), float(t_x[i])
        rv, tr = bool(revoked[i]), (float(t_r[i]) if revoked[i] else math.inf)
        online_now, t_disc, t_e0 = latest_epoch_at_disconnect(iv, L, ts, tx)
        if online_now:
            known_rev = rv and (tr <= tx)
            known_rev_evoke = known_rev
            lease_ok = True
        else:
            known_rev = rv and (tr <= t_disc)
            t_peer = latest_peer_sync_before(peer_enc[st_idx], t_disc, tx)
            known_rev_evoke = rv and (tr <= t_peer)
            lease_ok = (tx - t_e0) <= (L + 1e-9)
        slc_ok = (tx - ts) <= (L + 1e-9)
        should_exec = not (rv and tr < tx)

        executed = {
            "F": lease_ok and (not known_rev),
            "PULL": not known_rev,
            "PUSH": online_now and (not known_rev),
            "SLC": slc_ok,
            "EVOKE": not known_rev_evoke,
            "LEASE": lease_ok,
        }
        for k, ex in executed.items():
            d = out[k]
            if ex:
                if should_exec:
                    d["exec_valid"] += 1
                else:
                    d["stale"] += 1
                    if tx > tr + L_MAX:
                        d["beyond"] += 1
        for k in SCHEMES:
            if should_exec:
                out[k]["valid"] += 1
    return out


def main():
    parser = output_parser("Run the correlated revocation experiment.", "correlated")
    output = prepare_output(parser.parse_args().out_dir, parser)
    rows = []
    for pname, med in PROFILES.items():
        per = {k: {"avail": [], "stale": [], "beyond": []} for k in SCHEMES}
        for seed in range(SEEDS):
            rng = np.random.default_rng(seed + 7919 * int(med))
            corr_rng = np.random.default_rng(90000 + seed + 7919 * int(med))
            res = run_seed(rng, corr_rng, P_CORR, med)
            for k in SCHEMES:
                d = res[k]
                v = max(d["valid"], 1)
                per[k]["avail"].append(d["exec_valid"] / v)
                per[k]["stale"].append(d["stale"] / v * 1000.0)
                per[k]["beyond"].append(d["beyond"] / v * 1000.0)

        for k in SCHEMES:
            am, ac = mean_ci_t(per[k]["avail"])
            sm, sc = mean_ci_t(per[k]["stale"])
            bm, bc = mean_ci_t(per[k]["beyond"])
            rows.append(dict(
                profile=pname + "_corr",
                L=L,
                scheme=k,
                availability=round(am, 4),
                availability_ci=round(ac, 4),
                stale_per_1000=round(sm, 3),
                stale_ci=round(sc, 3),
                beyond_bound=round(bm, 3),
                beyond_ci=round(bc, 3),
            ))

    assert all(r["beyond_bound"] < 1e-6 for r in rows if r["scheme"] == "F"), \
        "F with L <= L_MAX must never exceed the business bound under correlated revocations"
    assert all(r["stale_per_1000"] < 1e-6 and r["beyond_bound"] < 1e-6 for r in rows if r["scheme"] == "PUSH"), \
        "PUSH must have 0 stale and 0 beyond-bound"
    with (output / "corr_results.json").open("w", encoding="utf-8") as fh:
        json.dump(rows, fh, indent=1)

    print(f"{'profile':12} {'scheme':6} {'avail':>14} {'stale/1k':>14} {'beyond/1k':>14}")
    for r in rows:
        print(
            f"{r['profile']:12} {r['scheme']:6} {r['availability']:>7.3f}±{r['availability_ci']:<5.3f} "
            f"{r['stale_per_1000']:>7.2f}±{r['stale_ci']:<5.2f} "
            f"{r['beyond_bound']:>7.2f}±{r['beyond_ci']:<5.2f}"
        )


if __name__ == "__main__":
    main()
