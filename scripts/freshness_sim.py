"""Simulation for command-execution freshness under intermittent connectivity.

Uses Common Random Numbers (CRN) per (profile, seed) across all lease lengths L
so baselines independent of L (PULL, PUSH) show zero artificial jitter across L.

Schemes evaluated:
  F     : Decoupled protocol (lease L + IMT non-membership proof + epoch sync).
          Online: instant revocation awareness; Offline: execute iff not known
          revoked before disconnect and (tx - t_e0) <= L.
  PULL  : Pull-on-reconnect cache (execute iff not known revoked; no lease bound).
  PUSH  : Online push only (execute iff station is online at tx and not revoked).
  SLC   : Short-lived credential / time-interval signature baseline (fixed lifetime
          L from issuance ts without mid-window active revocation: tx - ts <= L).
  LEASE : Lease-only ablation (execute iff lease valid, ignoring revocation state).
"""
import csv
import json
import math
import numpy as np

from artifact_paths import output_parser, prepare_output

N_STATIONS = 6
HORIZON = 480.0          # minutes (8 h shift)
N_COMMANDS = 2400        # 2400 commands / 8 h, aggregated multi-desk load
MEAN_ONLINE = 60.0       # mean online duration (minutes)
MEAN_PEER_ENCOUNTER = 45.0  # optimistic peer-encounter mean gap for EVOKE proxy (min)
WINDOW = 60.0            # command effective window (minutes)
P_REVOKE = 0.15          # fraction revoked before intended execution
L_MAX = 30.0             # business tolerance: no execution later than t_r + L_MAX
DELTA_D = 0.5            # engineering guard margin (delta + commit delay d = 30 s)
L_FEAS = L_MAX - DELTA_D # 29.5 min strictly feasible upper-bound lease
L_VALUES = [5, 15, 29.5, 60, 120]
PROFILES = {"off5": 5.0, "off30": 30.0, "off120": 120.0}
SEEDS = 50
SCHEMES = ("F", "PULL", "PUSH", "SLC", "EVOKE", "LEASE")
T975 = 2.0096            # two-sided 95% Student-t, df = 49 (SEEDS - 1)
BOUNDARY_SEEDS = 20
T975_BOUNDARY = 2.0930240544  # two-sided 95% Student-t, df = 19


def analytic_availability_lower(median_offline: float, L: float) -> float:
    """Steady-state alternating-renewal analytic availability lower envelope.

    Online durations ~ Exp(1/60), offline durations ~ Exp(ln(2)/median_offline).
    With periodic epoch refresh every L/2, the residual lag from last refresh
    to disconnect is S ~ Uniform(0, L/2). An offline execution succeeds when
    elapsed offline time U ~ Exp(lam) satisfies U + S <= L.
    """
    mean_off = median_offline / math.log(2.0)
    lam = math.log(2.0) / median_offline
    p_on = MEAN_ONLINE / (MEAN_ONLINE + mean_off)
    fail_given_off = (2.0 / (lam * L)) * (math.exp(-lam * L / 2.0) - math.exp(-lam * L))
    return 1.0 - (1.0 - p_on) * fail_given_off


def build_online_intervals(rng, median_offline: float, dist: str = "exp"):
    iv, t, online = [], 0.0, True
    off_scale = median_offline / math.log(2.0)
    sigma = 1.2
    mu_ln = math.log(max(median_offline, 0.5))
    while t < HORIZON:
        if online:
            dur = max(rng.exponential(MEAN_ONLINE), 0.5)
        elif dist == "lognormal":
            dur = max(float(rng.lognormal(mu_ln, sigma)), 0.5)
        else:
            dur = max(rng.exponential(off_scale), 0.5)
        end = min(t + dur, HORIZON)
        if online:
            iv.append((t, end))
        t, online = end, not online
    return iv


def build_peer_encounters(rng, n_stations: int, mean_gap: float = MEAN_PEER_ENCOUNTER):
    """Generate opportunistic peer-encounter sync timestamps (with fresh view probability) per station."""
    encounters = []
    for _ in range(n_stations):
        pts, t = [], 0.0
        while t < HORIZON:
            t += max(rng.exponential(mean_gap), 0.5)
            if t < HORIZON and rng.random() < 0.70:
                pts.append(t)
        encounters.append(pts)
    return encounters


def latest_peer_sync_before(pts, t_disc: float, tx: float) -> float:
    """Return latest opportunistic peer-sync timestamp in (t_disc, tx], or t_disc if isolated."""
    best = t_disc
    for pt in pts:
        if pt > tx:
            break
        if pt > t_disc:
            best = pt
    return best


def is_online(iv, t: float) -> bool:
    for a, b in iv:
        if a <= t < b:
            return True
        if t < a:
            return False
    return False


def last_online_interval_before(iv, t: float):
    """Return (a_k, b_k) of the latest online interval ending at or before t."""
    last = (0.0, 0.0)
    for a, b in iv:
        if b <= t:
            last = (a, b)
        else:
            break
    return last


def first_online_time_at_or_after(iv, t: float):
    """Return earliest time >= t when the station is online, or None."""
    for a, b in iv:
        if a <= t < b:
            return t
        if t < a:
            return a
    return None


def latest_epoch_at_disconnect(iv, L: float, ts: float, tx: float):
    """Return (online_now, t_disc, t_e0) for a command issued at ts, executed at tx."""
    if is_online(iv, tx):
        return True, tx, tx
    a_k, b_k = last_online_interval_before(iv, tx)
    t_disc = b_k
    period = L / 2.0
    max_grid = math.floor(b_k / period + 1e-12) * period
    t_e0 = a_k if max_grid < a_k else max(a_k, max_grid)
    if a_k <= ts <= b_k:
        t_e0 = max(t_e0, ts)
    return False, t_disc, t_e0


def generate_workload(
    rng,
    median_offline: float,
    p_revoke: float = P_REVOKE,
    window: float = WINDOW,
    n_stations: int = N_STATIONS,
    exec_frac: float = 1.0,
    dist: str = "exp",
):
    """Generate station connectivity traces and command arrival/revocation workload."""
    stations = [build_online_intervals(rng, median_offline, dist=dist) for _ in range(n_stations)]
    gaps = rng.exponential(HORIZON / N_COMMANDS, N_COMMANDS)
    t_s = np.cumsum(gaps)
    t_s = t_s[t_s < HORIZON]
    n = len(t_s)
    sta = rng.integers(0, n_stations, n)
    t_x = np.minimum(t_s + rng.uniform(0.0, window * exec_frac, n), np.nextafter(HORIZON, 0.0))
    revoked = rng.random(n) < p_revoke
    t_r = t_s + rng.random(n) * np.maximum(t_x - t_s, 1e-6)
    peer_enc = build_peer_encounters(rng, n_stations)
    return stations, t_s, sta, t_x, revoked, t_r, peer_enc


def evaluate_workload(
    workload,
    L: float,
    l_max: float = L_MAX,
    clock_skew_worst: float = 0.0,
    realistic_delivery: bool = False,
):
    """Evaluate all schemes on a pre-generated workload + track F mediation variables."""
    if len(workload) == 7:
        stations, t_s, sta, t_x, revoked, t_r, peer_enc = workload
    else:
        stations, t_s, sta, t_x, revoked, t_r = workload
        peer_enc = [[] for _ in range(len(stations))]

    out = {k: dict(exec_valid=0, valid=0, stale=0, beyond=0, false_expiry=0) for k in SCHEMES}
    med_stats = {
        "n_total": len(t_s),
        "n_revoked": 0,
        "offline_valid": 0,
        "queued_drops": 0,
        "auth_ages_off": [],
        "tp_stale_blocks": 0,
        "fp_stale_blocks": 0,
        "rev_blocked_known": 0,
    }

    for i in range(len(t_s)):
        st_idx = int(sta[i])
        iv = stations[st_idx]
        ts = float(t_s[i])
        tx = float(t_x[i])
        rv = bool(revoked[i])
        tr = float(t_r[i]) if rv else math.inf

        should_exec = not (rv and tr < tx)
        if not should_exec:
            med_stats["n_revoked"] += 1
        for k in SCHEMES:
            if should_exec:
                out[k]["valid"] += 1

        delivered = True
        ts_eff = ts
        if realistic_delivery and not is_online(iv, ts):
            t_deliv = first_online_time_at_or_after(iv, ts)
            if t_deliv is None or t_deliv > tx:
                delivered = False
            else:
                ts_eff = t_deliv

        if not delivered:
            if should_exec:
                med_stats["queued_drops"] += 1
            for k in SCHEMES:
                if should_exec:
                    out[k]["false_expiry"] += 1
            continue

        online_now, t_disc, t_e0 = latest_epoch_at_disconnect(iv, L, ts_eff, tx)
        if online_now:
            known_rev = rv and (tr <= tx)
            known_rev_evoke = known_rev
            lease_ok = True
        else:
            if should_exec:
                med_stats["offline_valid"] += 1
            known_rev = rv and (tr <= t_disc)
            t_peer = latest_peer_sync_before(peer_enc[st_idx], t_disc, tx)
            known_rev_evoke = rv and (tr <= t_peer)
            lease_ok = (tx - t_e0) <= (L + clock_skew_worst + 1e-9)

        slc_ok = (tx - ts_eff) <= (L + clock_skew_worst + 1e-9)

        # Mediation tracking for F
        if not should_exec:
            if known_rev:
                med_stats["rev_blocked_known"] += 1
            elif not lease_ok:
                med_stats["tp_stale_blocks"] += 1
        else:
            if not online_now:
                if lease_ok:
                    med_stats["auth_ages_off"].append(tx - t_e0)
                else:
                    med_stats["fp_stale_blocks"] += 1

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
                    if tx > tr + l_max:
                        d["beyond"] += 1
            elif should_exec:
                d["false_expiry"] += 1
    out["_mediation"] = med_stats
    return out


def mean_ci_t(vals, critical_value=T975):
    a = np.array(vals, dtype=float)
    return float(a.mean()), float(critical_value * a.std(ddof=1) / np.sqrt(len(a)))


def run_main_grid():
    agg = []
    for pname, med in PROFILES.items():
        # Generate paired workloads once per profile and reuse them across leases.
        workloads = [
            generate_workload(np.random.default_rng(seed + 7919 * int(med)), med)
            for seed in range(SEEDS)
        ]
        for L in L_VALUES:
            per = {k: {"avail": [], "stale": [], "beyond": [], "false": []} for k in SCHEMES}
            for wl in workloads:
                res = evaluate_workload(wl, L)
                for k in SCHEMES:
                    d = res[k]
                    v = max(d["valid"], 1)
                    per[k]["avail"].append(d["exec_valid"] / v)
                    per[k]["stale"].append(d["stale"] / v * 1000.0)
                    per[k]["beyond"].append(d["beyond"] / v * 1000.0)
                    per[k]["false"].append(d["false_expiry"])
            ana = round(analytic_availability_lower(med, L), 4)
            for k in SCHEMES:
                am, ac = mean_ci_t(per[k]["avail"])
                sm, sc = mean_ci_t(per[k]["stale"])
                bm, bc = mean_ci_t(per[k]["beyond"])
                row = dict(
                    profile=pname,
                    L=L,
                    scheme=k,
                    availability=round(am, 4),
                    availability_ci=round(ac, 4),
                    stale_per_1000=round(sm, 3),
                    stale_ci=round(sc, 3),
                    beyond_bound=round(bm, 3),
                    beyond_ci=round(bc, 3),
                    false_expiry=round(float(np.mean(per[k]["false"])), 1),
                )
                if k == "F":
                    row["analytic_avail"] = ana
                agg.append(row)

    # Invariants & assertions
    f_feasible = [r for r in agg if r["scheme"] == "F" and r["L"] <= L_FEAS]
    assert all(r["beyond_bound"] < 1e-6 for r in f_feasible), \
        "F with L <= L_FEAS must never exceed the business bound"
    push_rows = [r for r in agg if r["scheme"] == "PUSH"]
    assert all(r["stale_per_1000"] < 1e-6 and r["beyond_bound"] < 1e-6 for r in push_rows), \
        "PUSH must have 0 stale and 0 beyond-bound"
    for p in PROFILES:
        f = sorted([r for r in agg if r["scheme"] == "F" and r["profile"] == p], key=lambda r: r["L"])
        assert all(f[i]["availability"] <= f[i + 1]["availability"] + 1e-9 for i in range(len(f) - 1)), \
            "F availability must grow monotonically with L"
        # Verify CRN invariance of PULL/PUSH/EVOKE across L
        for sch in ("PULL", "PUSH", "EVOKE"):
            vals = [r["availability"] for r in agg if r["scheme"] == sch and r["profile"] == p]
            assert len(set(vals)) == 1, f"{sch} must be strictly invariant across L under CRN"
    return agg


def run_tiered_experiment():
    """Evaluate contribution 3: tiered lease optimization over a 3-class mixed workload.

    Classes at median offline = 30 min, delta = 0.5 min:
      k=1 (High hazard, 20%):   L_max = 15 min, A_min = 0.65
      k=2 (Medium hazard, 50%): L_max = 30 min, A_min = 0.75
      k=3 (Low hazard, 30%):    L_max = 60 min, A_min = 0.85
    """
    med = 30.0
    delta = 0.5
    classes = [
        {"k": 1, "name": "High (k=1)", "weight": 0.20, "l_max": 15.0, "a_min": 0.65},
        {"k": 2, "name": "Medium (k=2)", "weight": 0.50, "l_max": 30.0, "a_min": 0.75},
        {"k": 3, "name": "Low (k=3)", "weight": 0.30, "l_max": 60.0, "a_min": 0.85},
    ]
    workloads = [
        generate_workload(np.random.default_rng(seed + 7919 * int(med)), med)
        for seed in range(SEEDS)
    ]

    # Assign each command deterministically to a hazard tier per seed
    tier_masks = []
    for seed_idx, wl in enumerate(workloads):
        n = len(wl[1])
        rng_t = np.random.default_rng(50000 + seed_idx)
        u = rng_t.random(n)
        # 0 -> k=1 (20%), 1 -> k=2 (50%), 2 -> k=3 (30%)
        tier_id = np.where(u < 0.20, 0, np.where(u < 0.70, 1, 2))
        tier_masks.append(tier_id)

    def eval_class_L(c_idx: int, L_val: float, l_max: float):
        avails, stales, beyonds = [], [], []
        for wl, tmask in zip(workloads, tier_masks):
            stations, t_s, sta, t_x, revoked, t_r = wl[:6]
            valid = exec_v = stale = beyond = 0
            for i in range(len(t_s)):
                if tmask[i] != c_idx:
                    continue
                iv, ts, tx = stations[sta[i]], float(t_s[i]), float(t_x[i])
                rv, tr = bool(revoked[i]), (float(t_r[i]) if revoked[i] else math.inf)
                should_exec = not (rv and tr < tx)
                if should_exec:
                    valid += 1
                online_now, t_disc, t_e0 = latest_epoch_at_disconnect(iv, L_val, ts, tx)
                if online_now:
                    known_rev = rv and (tr <= tx)
                    lease_ok = True
                else:
                    known_rev = rv and (tr <= t_disc)
                    lease_ok = (tx - t_e0) <= (L_val + 1e-9)
                if lease_ok and (not known_rev):
                    if should_exec:
                        exec_v += 1
                    else:
                        stale += 1
                        if tx > tr + l_max:
                            beyond += 1
            v = max(valid, 1)
            avails.append(exec_v / v)
            stales.append(stale / v * 1000.0)
            beyonds.append(beyond / v * 1000.0)
        return avails, stales, beyonds

    # Grid search: (1) mean-feasible optimal, and (2) 95%-CI-lower-bound feasible optimal
    optimal_L = []
    optimal_L_ci = []
    for c_idx, cls in enumerate(classes):
        max_feas = cls["l_max"] - delta
        grid = [round(x * 0.5, 1) for x in range(10, int(max_feas * 2) + 1)]
        chosen = None
        chosen_stale = math.inf
        chosen_ci = None
        chosen_ci_stale = math.inf
        for L_cand in grid:
            av, st, by = eval_class_L(c_idx, L_cand, cls["l_max"])
            am, ac = mean_ci_t(av)
            sm, _ = mean_ci_t(st)
            bm, _ = mean_ci_t(by)
            if am >= cls["a_min"] and bm == 0.0 and sm < chosen_stale:
                chosen = L_cand
                chosen_stale = sm
            if (am - ac) >= cls["a_min"] and bm == 0.0 and sm < chosen_ci_stale:
                chosen_ci = L_cand
                chosen_ci_stale = sm
        optimal_L.append(chosen if chosen is not None else max_feas)
        optimal_L_ci.append(chosen_ci if chosen_ci is not None else max_feas)

    strategies = {
        "tiered_optimal": optimal_L,
        "tiered_ci_feasible": optimal_L_ci,
        "tiered_max_feasible": [cls["l_max"] - delta for cls in classes],
        "uniform_conservative_14_5": [14.5, 14.5, 14.5],
        "uniform_moderate_29_5": [L_FEAS, L_FEAS, L_FEAS],
    }

    summary = {}
    for sname, Ls in strategies.items():
        per_class = []
        tot_avail_seeds = np.zeros(SEEDS)
        tot_stale_seeds = np.zeros(SEEDS)
        tot_beyond_seeds = np.zeros(SEEDS)
        meets_all_avail = True
        meets_all_ci = True
        zero_beyond = True
        for c_idx, cls in enumerate(classes):
            av, st, by = eval_class_L(c_idx, Ls[c_idx], cls["l_max"])
            am, ac = mean_ci_t(av)
            sm, sc = mean_ci_t(st)
            bm, bc = mean_ci_t(by)
            tot_avail_seeds += cls["weight"] * np.array(av)
            tot_stale_seeds += cls["weight"] * np.array(st)
            tot_beyond_seeds += cls["weight"] * np.array(by)
            ok_a = am >= cls["a_min"]
            ok_ci = (am - ac) >= cls["a_min"]
            ok_b = bm < 1e-6
            meets_all_avail = meets_all_avail and ok_a
            meets_all_ci = meets_all_ci and ok_ci
            zero_beyond = zero_beyond and ok_b
            per_class.append({
                "tier": cls["k"],
                "l_max": cls["l_max"],
                "a_min": cls["a_min"],
                "L": Ls[c_idx],
                "avail": round(am, 4),
                "avail_ci": round(ac, 4),
                "ci_lower": round(am - ac, 4),
                "stale_per_1000": round(sm, 3),
                "stale_ci": round(sc, 3),
                "beyond_bound": round(bm, 3),
                "beyond_ci": round(bc, 3),
                "meets_a_min": ok_a,
                "meets_ci_lower": ok_ci,
            })
        tam, tac = mean_ci_t(tot_avail_seeds)
        tsm, tsc = mean_ci_t(tot_stale_seeds)
        tbm, tbc = mean_ci_t(tot_beyond_seeds)
        summary[sname] = {
            "L_vector": Ls,
            "weighted_avail": round(tam, 4),
            "weighted_avail_ci": round(tac, 4),
            "weighted_stale_per_1000": round(tsm, 3),
            "weighted_stale_ci": round(tsc, 3),
            "weighted_beyond_bound": round(tbm, 3),
            "weighted_beyond_ci": round(tbc, 3),
            "meets_all_a_min": meets_all_avail,
            "meets_all_ci_lower": meets_all_ci,
            "zero_beyond": zero_beyond,
            "per_class": per_class,
        }

    assert summary["tiered_optimal"]["zero_beyond"], "Tiered optimal must have 0 beyond-bound"
    assert summary["tiered_optimal"]["meets_all_a_min"], "Tiered optimal must meet all A_min"
    assert not summary["uniform_conservative_14_5"]["meets_all_a_min"], \
        "Uniform conservative L=14.5 violates medium/low availability targets"
    assert not summary["uniform_moderate_29_5"]["zero_beyond"], \
        "Uniform L=29.5 violates high-hazard L_max=15"
    return summary


def run_robustness_experiments():
    """Run (b) clock-skew compensation + realistic delivery, and (c) P_REVOKE sweep."""
    # (b1) Clock skew compensation at off30, L_max=30: L = L_max - delta under worst-case -delta skew
    med30 = 30.0
    wl30 = [generate_workload(np.random.default_rng(seed + 7919 * int(med30)), med30) for seed in range(SEEDS)]
    clock_comp = []
    for delta in (0.0, 0.5, 2.0):
        L_cfg = L_MAX - delta
        nom_av, worst_stale, worst_beyond = [], [], []
        for wl in wl30:
            res_nom = evaluate_workload(wl, L_cfg, l_max=L_MAX, clock_skew_worst=0.0)["F"]
            res_skw = evaluate_workload(wl, L_cfg, l_max=L_MAX, clock_skew_worst=delta)["F"]
            v = max(res_nom["valid"], 1)
            nom_av.append(res_nom["exec_valid"] / v)
            worst_stale.append(res_skw["stale"] / v * 1000.0)
            worst_beyond.append(res_skw["beyond"] / v * 1000.0)
        am, ac = mean_ci_t(nom_av)
        sm, sc = mean_ci_t(worst_stale)
        bm, bc = mean_ci_t(worst_beyond)
        assert bm < 1e-6, f"Compensated L={L_cfg} with skew={delta} must remain 0 beyond-bound"
        clock_comp.append({
            "delta_min": delta,
            "L_configured_min": L_cfg,
            "nominal_avail": round(am, 4),
            "nominal_avail_ci": round(ac, 4),
            "worst_skew_stale_per_1000": round(sm, 3),
            "worst_skew_stale_ci": round(sc, 3),
            "worst_skew_beyond_bound": round(bm, 3),
        })

    # (b2) Realistic queued delivery during offline vs immediate delivery at L=L_FEAS (29.5)
    delivery_cmp = []
    for pname, med in PROFILES.items():
        wls = [generate_workload(np.random.default_rng(seed + 7919 * int(med)), med) for seed in range(SEEDS)]
        for mode_name, real_flag in [("standard_pre_delivered", False), ("queued_until_reconnect", True)]:
            av, st, by = [], [], []
            for wl in wls:
                d = evaluate_workload(wl, L_FEAS, l_max=L_MAX, realistic_delivery=real_flag)["F"]
                v = max(d["valid"], 1)
                av.append(d["exec_valid"] / v)
                st.append(d["stale"] / v * 1000.0)
                by.append(d["beyond"] / v * 1000.0)
            am, ac = mean_ci_t(av)
            sm, sc = mean_ci_t(st)
            bm, bc = mean_ci_t(by)
            assert bm < 1e-6
            delivery_cmp.append({
                "profile": pname,
                "mode": mode_name,
                "avail": round(am, 4),
                "avail_ci": round(ac, 4),
                "stale_per_1000": round(sm, 3),
                "stale_ci": round(sc, 3),
                "beyond_bound": round(bm, 3),
            })

    # (c) Revocation rate sensitivity at off30, L=L_FEAS
    revoke_sweep = []
    for p_rev in (0.05, 0.15, 0.30):
        wls = [generate_workload(np.random.default_rng(seed + 7919 * int(med30)), med30, p_revoke=p_rev)
               for seed in range(SEEDS)]
        per = {k: {"avail": [], "stale": [], "beyond": []} for k in SCHEMES}
        for wl in wls:
            res = evaluate_workload(wl, L_FEAS, l_max=L_MAX)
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
            if k in ("F", "PUSH", "SLC"):
                assert bm < 1e-6
            revoke_sweep.append({
                "p_revoke": p_rev,
                "scheme": k,
                "avail": round(am, 4),
                "avail_ci": round(ac, 4),
                "stale_per_1000": round(sm, 3),
                "stale_ci": round(sc, 3),
                "beyond_bound": round(bm, 3),
                "beyond_ci": round(bc, 3),
            })

    # (d) Fair 6-scheme comparison under unified queued-until-reconnect delivery (L=L_FEAS)
    queued_5schemes = []
    for pname, med in PROFILES.items():
        wls = [generate_workload(np.random.default_rng(seed + 7919 * int(med)), med) for seed in range(SEEDS)]
        per = {k: {"avail": [], "stale": [], "beyond": []} for k in SCHEMES}
        for wl in wls:
            res = evaluate_workload(wl, L_FEAS, l_max=L_MAX, realistic_delivery=True)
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
            queued_5schemes.append({
                "profile": pname,
                "scheme": k,
                "avail": round(am, 4),
                "avail_ci": round(ac, 4),
                "stale_per_1000": round(sm, 3),
                "stale_ci": round(sc, 3),
                "beyond_bound": round(bm, 3),
                "beyond_ci": round(bc, 3),
            })

    # (e) Sensitivity to early-window execution (exec_frac=0.25) and 30 stations at off30, L=L_FEAS
    scale_and_shape = []
    for tag, n_sta, e_frac in [("n_stations_30", 30, 1.0), ("early_window_25pct", 6, 0.25)]:
        wls = [generate_workload(np.random.default_rng(seed + 7919 * 30), 30.0, n_stations=n_sta, exec_frac=e_frac)
               for seed in range(SEEDS)]
        for k in ("F", "PULL", "SLC", "EVOKE"):
            av, st, by = [], [], []
            for wl in wls:
                d = evaluate_workload(wl, L_FEAS, l_max=L_MAX)[k]
                v = max(d["valid"], 1)
                av.append(d["exec_valid"] / v)
                st.append(d["stale"] / v * 1000.0)
                by.append(d["beyond"] / v * 1000.0)
            am, ac = mean_ci_t(av)
            sm, sc = mean_ci_t(st)
            bm, bc = mean_ci_t(by)
            scale_and_shape.append({
                "case": tag,
                "scheme": k,
                "avail": round(am, 4),
                "avail_ci": round(ac, 4),
                "stale_per_1000": round(sm, 3),
                "stale_ci": round(sc, 3),
                "beyond_bound": round(bm, 3),
                "beyond_ci": round(bc, 3),
            })

    return {
        "clock_compensation": clock_comp,
        "realistic_delivery": delivery_cmp,
        "revocation_rate_sweep": revoke_sweep,
        "queued_delivery_5schemes": queued_5schemes,
        "scale_and_shape": scale_and_shape,
    }


def run_ablation_and_mediation():
    """Progressive 5-layer mechanism ablation (under 0.5 min skew/delay jitter) + mediation variable tracking."""
    ablation_rows = []
    # Part 1: Progressive layers on off30 (under 0.5 min worst-case skew+commit delay)
    med = 30.0
    wls = [generate_workload(np.random.default_rng(seed + 7919 * int(med)), med) for seed in range(SEEDS)]
    layers = [
        ("A0_NoLease_PULL", "PULL", L_FEAS, 0.0),
        ("A1_LeaseOnly_NoIMT", "LEASE", L_FEAS, 5.0),
        ("A2_IMT_Lease_NoClockGuard", "F", L_FEAS, 5.0),  # Missing monotonic/HWM guard & margin under 5 min clock skew
        ("A3_Full_SingleLease", "F", L_FEAS, DELTA_D),   # Strictly subtracts delta+d & locks rollback -> 0 beyond!
    ]
    for pname, pmed in PROFILES.items():
        pwls = wls if pname == "off30" else [
            generate_workload(np.random.default_rng(seed + 7919 * int(pmed)), pmed) for seed in range(SEEDS)
        ]
        for lname, skey, l_val, skw in layers:
            av, st, by = [], [], []
            for wl in pwls:
                d = evaluate_workload(wl, l_val, l_max=L_MAX, clock_skew_worst=skw)[skey]
                v = max(d["valid"], 1)
                av.append(d["exec_valid"] / v)
                st.append(d["stale"] / v * 1000.0)
                by.append(d["beyond"] / v * 1000.0)
            am, ac = mean_ci_t(av)
            sm, sc = mean_ci_t(st)
            bm, bc = mean_ci_t(by)
            ablation_rows.append({
                "profile": pname,
                "layer": lname,
                "avail": round(am, 4),
                "avail_ci": round(ac, 4),
                "stale_per_1000": round(sm, 3),
                "stale_ci": round(sc, 3),
                "beyond_bound": round(bm, 3),
                "beyond_ci": round(bc, 3),
            })

    # Part 2: Intermediate physical mediation variables across L at off30 (and across profiles at L_FEAS)
    mediation_rows = []
    for pname, pmed in PROFILES.items():
        pwls = wls if pname == "off30" else [
            generate_workload(np.random.default_rng(seed + 7919 * int(pmed)), pmed) for seed in range(SEEDS)
        ]
        ls_to_run = L_VALUES if pname == "off30" else [L_FEAS]
        for l_val in ls_to_run:
            for real_flag in (False, True):
                if pname != "off30" and real_flag is False:
                    continue
                if pname == "off30" and real_flag is True and l_val != L_FEAS:
                    continue
                mean_ages, p95_ages, tp_blk, fp_blk, known_blk, q_drop, off_pct = [], [], [], [], [], [], []
                for wl in pwls:
                    res = evaluate_workload(wl, l_val, l_max=L_MAX, realistic_delivery=real_flag)
                    m = res["_mediation"]
                    v = max(res["F"]["valid"], 1)
                    ages = m["auth_ages_off"]
                    mean_ages.append(float(np.mean(ages)) if ages else 0.0)
                    p95_ages.append(float(np.percentile(ages, 95)) if ages else 0.0)
                    tp_blk.append(m["tp_stale_blocks"] / v * 1000.0)
                    fp_blk.append(m["fp_stale_blocks"] / v * 1000.0)
                    known_blk.append(m["rev_blocked_known"] / v * 1000.0)
                    q_drop.append(m["queued_drops"] / v * 100.0)
                    off_pct.append(m["offline_valid"] / v * 100.0)
                mediation_rows.append({
                    "profile": pname,
                    "L": l_val,
                    "queued_delivery": real_flag,
                    "offline_valid_pct": round(float(np.mean(off_pct)), 2),
                    "queued_drop_pct": round(float(np.mean(q_drop)), 2),
                    "mean_auth_age_off_min": round(float(np.mean(mean_ages)), 2),
                    "p95_auth_age_off_min": round(float(np.mean(p95_ages)), 2),
                    "known_rev_blocked_per_1k": round(float(np.mean(known_blk)), 2),
                    "tp_stale_blocked_per_1k": round(float(np.mean(tp_blk)), 2),
                    "fp_stale_blocked_per_1k": round(float(np.mean(fp_blk)), 2),
                })

    return {"progressive_ablation": ablation_rows, "mediation_variables": mediation_rows}


def run_stability_and_boundary():
    """Out-of-distribution heavy-tail outage test (Lognormal) + 2D feasibility phase boundary."""
    heavy_tail = []
    for pname, med in [("off30", 30.0), ("off120", 120.0)]:
        for dist_name in ("exp", "lognormal"):
            wls = [
                generate_workload(np.random.default_rng(seed + 7919 * int(med)), med, dist=dist_name)
                for seed in range(SEEDS)
            ]
            per = {k: {"avail": [], "stale": [], "beyond": []} for k in SCHEMES}
            for wl in wls:
                res = evaluate_workload(wl, L_FEAS, l_max=L_MAX)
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
                if k in ("F", "PUSH", "SLC"):
                    assert bm < 1e-6, f"Heavy-tail {dist_name} broke zero-beyond for {k}"
                heavy_tail.append({
                    "profile": pname,
                    "dist": dist_name,
                    "scheme": k,
                    "avail": round(am, 4),
                    "avail_ci": round(ac, 4),
                    "stale_per_1000": round(sm, 3),
                    "stale_ci": round(sc, 3),
                    "beyond_bound": round(bm, 3),
                    "beyond_ci": round(bc, 3),
                })

    # 2D Feasibility Boundary Grid: m_off x L_max (with L = max(0.5, L_max - DELTA_D))
    m_off_grid = [5.0, 15.0, 30.0, 45.0, 60.0, 90.0, 120.0, 150.0, 180.0]
    l_max_grid = [5.0, 10.0, 15.0, 20.0, 30.0, 45.0, 60.0, 90.0]
    boundary_grid = []
    # Use 20 seeds per grid cell (72 cells x 20 = 1440 fast runs) for crisp empirical vs analytic comparison
    for m_off in m_off_grid:
        wls_cell = [
            generate_workload(np.random.default_rng(seed + 13107 * int(m_off)), m_off)
            for seed in range(BOUNDARY_SEEDS)
        ]
        for l_m in l_max_grid:
            l_cfg = max(0.5, l_m - DELTA_D)
            av, by = [], []
            for wl in wls_cell:
                d = evaluate_workload(wl, l_cfg, l_max=l_m)["F"]
                v = max(d["valid"], 1)
                av.append(d["exec_valid"] / v)
                by.append(d["beyond"] / v * 1000.0)
            am, ac = mean_ci_t(av, critical_value=T975_BOUNDARY)
            bm, _ = mean_ci_t(by)
            ana = analytic_availability_lower(m_off, l_cfg)
            boundary_grid.append({
                "m_off": m_off,
                "l_max": l_m,
                "l_cfg": l_cfg,
                "analytic_avail": round(ana, 4),
                "sim_avail": round(am, 4),
                "sim_ci": round(ac, 4),
                "transient_gap": round(am - ana, 4),
                "beyond_bound": round(bm, 3),
                "feasible_075": am >= 0.75,
                "feasible_085": am >= 0.85,
            })

    return {"heavy_tail_outage": heavy_tail, "feasibility_boundary_grid": boundary_grid}


def table6_counts():
    for profile, median in PROFILES.items():
        for seed in range(SEEDS):
            workload = generate_workload(np.random.default_rng(seed + 7919 * int(median)), median)
            for delivery in ("pre_delivery", "queued"):
                decisions = evaluate_workload(workload, L_FEAS, realistic_delivery=delivery == "queued")
                for scheme in SCHEMES:
                    counts = decisions[scheme]
                    yield dict(
                        profile=profile, outage_median_min=median, lease_min=L_FEAS,
                        seed=seed, delivery=delivery, scheme=scheme, eligible=counts["valid"],
                        authorised_eligible=counts["exec_valid"], stale=counts["stale"],
                        beyond_bound=counts["beyond"], false_expiry=counts["false_expiry"],
                    )


def main():
    parser = output_parser("Run the paired outage simulations.", "simulation")
    output = prepare_output(parser.parse_args().out_dir, parser)
    agg = run_main_grid()
    tiered = run_tiered_experiment()
    robust = run_robustness_experiments()
    ablation = run_ablation_and_mediation()
    stability = run_stability_and_boundary()

    with (output / "results.json").open("w", encoding="utf-8") as fh:
        json.dump(agg, fh, indent=1)

    with (output / "results.csv").open("w", encoding="utf-8") as fh:
        fh.write(",".join([
            "profile", "L", "scheme", "availability", "availability_ci",
            "stale_per_1000", "stale_ci", "beyond_bound", "beyond_ci",
            "false_expiry", "analytic_avail"
        ]) + "\n")
        for r in agg:
            fh.write(",".join(map(str, [
                r["profile"], r["L"], r["scheme"], r["availability"],
                r["availability_ci"], r["stale_per_1000"], r["stale_ci"],
                r["beyond_bound"], r["beyond_ci"], r["false_expiry"],
                r.get("analytic_avail", "")
            ])) + "\n")

    extra = {"tiered_optimization": tiered, **robust, **ablation, **stability}
    with (output / "extra_results.json").open("w", encoding="utf-8") as fh:
        json.dump(extra, fh, indent=2)

    with (output / "table6_counts_per_seed.csv").open("w", encoding="utf-8", newline="") as fh:
        counts = table6_counts()
        first = next(counts)
        writer = csv.DictWriter(fh, fieldnames=list(first))
        writer.writeheader()
        writer.writerow(first)
        writer.writerows(counts)

    print("=== MAIN GRID (selected L=29.5 & off30) ===")
    for r in agg:
        if r["L"] == L_FEAS or r["profile"] == "off30":
            ana_str = f" ana={r['analytic_avail']:.4f}" if "analytic_avail" in r else ""
            print(
                f"{r['profile']:7} L={r['L']:>4} {r['scheme']:5} "
                f"avail={r['availability']:.3f}±{r['availability_ci']:.3f} "
                f"stale={r['stale_per_1000']:>6.2f}±{r['stale_ci']:<5.2f} "
                f"beyond={r['beyond_bound']:>5.2f}±{r['beyond_ci']:<4.2f}{ana_str}"
            )
    print("\n=== TIERED OPTIMIZATION ===")
    for sname, s in tiered.items():
        print(
            f"{sname:26} L={s['L_vector']} avail={s['weighted_avail']:.4f} "
            f"stale={s['weighted_stale_per_1000']:.2f} beyond={s['weighted_beyond_bound']:.2f} "
            f"okA={s['meets_all_a_min']} okCI={s['meets_all_ci_lower']} okB={s['zero_beyond']}"
        )
    print("\n=== PROGRESSIVE ABLATION (off30) ===")
    for r in ablation["progressive_ablation"]:
        if r["profile"] == "off30":
            print(
                f"  {r['layer']:22} avail={r['avail']:.3f}±{r['avail_ci']:.3f} "
                f"stale={r['stale_per_1000']:>6.2f} beyond={r['beyond_bound']:>5.2f}"
            )
    print("\n=== HEAVY TAIL OUTAGE ===")
    for r in stability["heavy_tail_outage"]:
        print(
            f"  {r['profile']:6} {r['dist']:9} {r['scheme']:5} "
            f"avail={r['avail']:.3f} stale={r['stale_per_1000']:>6.2f} beyond={r['beyond_bound']:>5.2f}"
        )


if __name__ == "__main__":
    main()
