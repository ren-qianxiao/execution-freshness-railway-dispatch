"""Paired synthetic dispatch experiments. Run with Python and NumPy."""

import csv
import hashlib
import json
import math
from pathlib import Path
import sys

import numpy as np

import freshness_sim as source
from artifact_paths import output_parser, prepare_output

LEASE = source.L_FEAS
CUT = source.L_MAX
COMMIT = 1 / 60
CLOCK = 29 / 60
PERIOD = LEASE / 2
EPS = 1e-9
LINK_BPS = 64_000
HEADER = 153
BASE_REVOCATIONS = 10_000
PROOF = 516
CRL_RECORD = 32
EPOCH_DELTA_RECORD = 36
SCHEMES = ('IMT_MATCHED', 'CRL_EXPIRING', 'CRL_NO_EXPIRY')


def write_csv(path, rows):
    with path.open('w', encoding='utf-8-sig', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def snapshots(intervals):
    events = []
    for index, (start, end) in enumerate(intervals):
        events.append((start, 'initial' if index == 0 else 'recovery'))
        first = math.floor(start / PERIOD) + 1
        for k in range(first, math.ceil(end / PERIOD)):
            if k * PERIOD < end:
                events.append((k * PERIOD, 'periodic'))
    return events


def rollout(workload, median, seed, queued, clock_error):
    intervals, issue, targets, planned, revoked, revoke_time, _ = workload
    committed = np.where(revoked, revoke_time + COMMIT, np.inf)
    revocation_timeline = np.sort(committed[np.isfinite(committed)])
    delivery = issue.copy()
    if queued:
        for i, station in enumerate(targets):
            time = source.first_online_time_at_or_after(intervals[station], issue[i])
            delivery[i] = np.inf if time is None else time

    rows = {k: dict(eligible=0, executed_eligible=0, unavailable=0,
                    undelivered_eligible=0, expired_eligible=0, stale=0, beyond=0)
            for k in SCHEMES}
    traffic = []
    for station, online in enumerate(intervals):
        events = snapshots(online)
        times = np.array([t for t, _ in events])
        selected = np.flatnonzero(targets == station)
        previous = 0
        for i, (t, phase) in enumerate(events):
            n_changes = int(np.searchsorted(revocation_timeline, t, side='right'))
            delta = n_changes - previous
            previous = n_changes
            active = int(np.count_nonzero((delivery[selected] <= t) &
                                         (t < planned[selected]) &
                                         (t < committed[selected])))
            crl_full = HEADER + CRL_RECORD * (BASE_REVOCATIONS + n_changes)
            crl_delta = crl_full if i == 0 else HEADER + CRL_RECORD * delta
            # Periodic installation uses the current epoch; recovery includes missing grid epochs.
            headers = 1
            if phase == 'recovery':
                headers += math.floor(t / PERIOD) - math.floor(times[i - 1] / PERIOD)
            imt = HEADER * headers + PROOF * active + EPOCH_DELTA_RECORD * delta
            traffic.append(dict(outage_median_min=median, seed=seed,
                                delivery='queued' if queued else 'pre_delivery',
                                station=int(station), phase=phase, event_min=t,
                                active_proofs=active, new_revocations=delta,
                                imt_epoch_headers=headers, imt_bytes=imt,
                                full_crl_bytes=crl_full, delta_crl_bytes=crl_delta,
                                imt_payload_sec=8 * imt / LINK_BPS,
                                full_crl_payload_sec=8 * crl_full / LINK_BPS,
                                delta_crl_payload_sec=8 * crl_delta / LINK_BPS))

        for i in selected:
            time = planned[i]
            snapshot = times[np.searchsorted(times, time, side='right') - 1]
            eligible = not (revoked[i] and revoke_time[i] < time)
            delivered = delivery[i] <= time
            known_revocation = committed[i] <= snapshot
            within_lease = time <= snapshot + LEASE + clock_error + EPS
            for scheme, metrics in rows.items():
                usable_evidence = within_lease or scheme == 'CRL_NO_EXPIRY'
                execute = delivered and not known_revocation and usable_evidence
                if eligible:
                    metrics['eligible'] += 1
                    metrics['executed_eligible'] += int(execute)
                    metrics['unavailable'] += int(not execute)
                    metrics['undelivered_eligible'] += int(not delivered)
                    metrics['expired_eligible'] += int(delivered and not usable_evidence)
                elif execute:
                    metrics['stale'] += 1
                    metrics['beyond'] += int(time > revoke_time[i] + CUT + EPS)

    assert rows['IMT_MATCHED'] == rows['CRL_EXPIRING']
    for scheme in SCHEMES[:2]:
        assert rows[scheme]['beyond'] == 0, (median, seed, queued, clock_error, scheme)
    for result in rows.values():
        assert result['eligible'] == result['executed_eligible'] + result['unavailable']
        assert result['unavailable'] == result['undelivered_eligible'] + result['expired_eligible']
    return rows, traffic


def estimate(values):
    values = np.asarray(values, dtype=float)
    mean, half = source.mean_ci_t(values)
    return mean, half


def compare_decisions(rows):
    summaries = []
    for median in (30, 120):
        for delivery in ('pre_delivery', 'queued'):
            for skew in ('ideal', 'late_29s'):
                group = [r for r in rows if (r['outage_median_min'], r['delivery'], r['clock']) ==
                         (median, delivery, skew)]
                expiring_crl = {r['seed']: r for r in group if r['scheme'] == 'CRL_EXPIRING'}
                for scheme in SCHEMES:
                    rr = [r for r in group if r['scheme'] == scheme]
                    assert len(rr) == source.SEEDS == len({r['seed'] for r in rr})
                    av, av_ci = estimate([r['availability'] for r in rr])
                    difference, diff_ci = estimate([r['availability'] - expiring_crl[r['seed']]['availability'] for r in rr])
                    stale, stale_ci = estimate([1000*r['stale']/r['eligible'] for r in rr])
                    beyond, beyond_ci = estimate([1000*r['beyond']/r['eligible'] for r in rr])
                    summaries.append(dict(outage_median_min=median, delivery=delivery, clock=skew,
                                          scheme=scheme, seeds=len(rr),
                                          eligible_total=sum(r['eligible'] for r in rr),
                                          undelivered_eligible_total=sum(r['undelivered_eligible'] for r in rr),
                                          expired_eligible_total=sum(r['expired_eligible'] for r in rr),
                                          stale_total=sum(r['stale'] for r in rr),
                                          beyond_total=sum(r['beyond'] for r in rr),
                                          availability=av, availability_ci_half=av_ci,
                                          valid_non_execution_rate=1-av,
                                          stale_per_1000=stale, stale_ci_half=stale_ci,
                                          beyond_per_1000=beyond, beyond_ci_half=beyond_ci,
                                          availability_delta_vs_expiring_crl=difference,
                                          availability_delta_ci_half=diff_ci))
    return summaries


def summarize_traffic(rows):
    summaries = []
    for median in (30, 120):
        for delivery in ('pre_delivery', 'queued'):
            for phase in ('initial', 'periodic', 'recovery'):
                per_seed = {seed: np.zeros(3, dtype=np.int64) for seed in range(source.SEEDS)}
                group = [r for r in rows if (r['outage_median_min'], r['delivery'], r['phase']) ==
                         (median, delivery, phase)]
                for event in group:
                    per_seed[event['seed']] += [event[k] for k in ('imt_bytes', 'full_crl_bytes', 'delta_crl_bytes')]
                by_seed = np.array(list(per_seed.values())) / source.N_STATIONS
                (imt, full, delta) = np.mean(by_seed, axis=0)
                imt_full_diff, full_ci = estimate(by_seed[:, 0] - by_seed[:, 1])
                imt_delta_diff, delta_ci = estimate(by_seed[:, 0] - by_seed[:, 2])
                summaries.append(dict(outage_median_min=median, delivery=delivery, phase=phase,
                                      events=len(group), seeds=len(per_seed),
                                      imt_bytes_per_station_per_shift=imt,
                                      full_crl_bytes_per_station_per_shift=full,
                                      delta_crl_bytes_per_station_per_shift=delta,
                                      imt_minus_full_crl_bytes=imt_full_diff, diff_full_ci_half=full_ci,
                                      imt_minus_delta_crl_bytes=imt_delta_diff, diff_delta_ci_half=delta_ci,
                                      imt_mean_payload_sec_per_event=float(np.mean([r['imt_payload_sec'] for r in group])),
                                      full_crl_mean_payload_sec_per_event=float(np.mean([r['full_crl_payload_sec'] for r in group])),
                                      delta_crl_mean_payload_sec_per_event=float(np.mean([r['delta_crl_payload_sec'] for r in group]))))
    return summaries


def watermark_cases():
    # Tuples hold (phase, e_local, e_sync, attachment, lease_ok, in_short_log, executable mode).
    fixtures = [
        ('before_update', 10, 10, 10, True, False, True, True, True),
        ('unaffected_after_urgent_update', 11, 10, 10, True, False, True, True, False),
        ('revoked_after_urgent_update', 11, 10, 10, True, True, True, False, False),
        ('lease_expired_after_urgent_update', 11, 10, 10, False, False, True, False, False),
        ('recovery_in_progress', 12, 10, 12, True, False, False, False, False),
        ('old_attachment_after_recovery', 12, 12, 10, True, False, True, False, False),
        ('new_attachment_after_recovery', 12, 12, 12, True, False, True, True, True),
    ]
    rows = []
    for case, local, sync, attachment, lease, revoked, fresh, expect_dual, expect_single in fixtures:
        common = lease and fresh and not revoked
        dual = common and sync <= attachment <= local
        single = common and attachment == local
        assert (dual, single) == (expect_dual, expect_single)
        rows.append(dict(case=case, e_local=local, e_sync=sync, e_attachment=attachment,
                         lease_ok=lease, in_short_log=revoked, execution_state_fresh=fresh,
                         dual_accept=dual, strict_single_accept=single))
    return rows


def watermark_rollout(workload, median, seed):
    intervals, issue, targets, planned, revoked, revoke_time, _ = workload
    committed = np.sort(revoke_time[revoked] + COMMIT)
    revocation = np.where(revoked, revoke_time, np.inf)
    candidates = 0
    single_refusals = 0
    recoveries = 0
    for station, online in enumerate(intervals):
        times = np.array([t for t, _ in snapshots(online)])
        for i in np.flatnonzero(targets == station):
            interval = next(((start, end) for start, end in online if start <= planned[i] < end), None)
            if interval is None or revocation[i] <= planned[i]:
                continue
            # A pending unaffected command already held an attachment from this installed snapshot.
            snapshot = times[np.searchsorted(times, planned[i], side='right') - 1]
            if not interval[0] <= issue[i] <= snapshot or planned[i] > snapshot + LEASE:
                continue
            candidates += 1
            first = np.searchsorted(committed, snapshot, side='right')
            last = np.searchsorted(committed, planned[i], side='right')
            single_refusals += int(last > first)

        for (prev_start, prev_end), (start, _) in zip(online, online[1:]):
            snapshot = times[np.searchsorted(times, prev_end, side='left') - 1]
            # Deliberately probe otherwise-usable older attachments after the shared recovery commit.
            if start > snapshot + LEASE:
                continue
            still_pending = ((targets == station) & (prev_start <= issue) & (issue <= snapshot)
                             & (planned > start) & (revocation > start))
            recoveries += int(np.count_nonzero(still_pending))
    return dict(outage_median_min=median, seed=seed, unaffected_eligible_probes=candidates,
                strict_single_false_refusals=single_refusals, dual_false_refusals=0,
                pre_recovery_attachment_probes=recoveries,
                strict_single_rejects_after_commit=recoveries, dual_rejects_after_commit=recoveries)


def main():
    parser = output_parser("Run carrier controls and dual-watermark simulations.", "matched")
    output = prepare_output(parser.parse_args().out_dir, parser)
    all_rows, all_traffic, watermark_trials = [], [], []
    for median in (30, 120):
        for seed in range(source.SEEDS):
            workload = source.generate_workload(np.random.default_rng(seed + 7919 * median), median)
            watermark_trials.append(watermark_rollout(workload, median, seed))
            for queued in (False, True):
                for skew, clock_error in (('ideal', 0), ('late_29s', CLOCK)):
                    rows, traffic = rollout(workload, median, seed, queued, clock_error)
                    if skew == 'ideal':
                        all_traffic.extend(traffic)
                    for scheme, counts in rows.items():
                        all_rows.append(dict(outage_median_min=median, seed=seed,
                                             delivery='queued' if queued else 'pre_delivery',
                                             clock=skew, scheme=scheme, **counts,
                                             availability=counts['executed_eligible']/counts['eligible']))
    write_csv(output / 'matched_decisions_per_seed.csv', all_rows)
    write_csv(output / 'matched_decisions_summary.csv', compare_decisions(all_rows))
    write_csv(output / 'matched_payload_per_event.csv', all_traffic)
    write_csv(output / 'matched_payload_summary.csv', summarize_traffic(all_traffic))
    write_csv(output / 'dual_watermark_trace.csv', watermark_cases())
    write_csv(output / 'dual_watermark_per_seed.csv', watermark_trials)
    counts = ('unaffected_eligible_probes', 'strict_single_false_refusals', 'dual_false_refusals',
              'pre_recovery_attachment_probes', 'strict_single_rejects_after_commit', 'dual_rejects_after_commit')
    write_csv(output / 'dual_watermark_summary.csv', [dict(outage_median_min=median, seeds=source.SEEDS,
                 **{key: sum(r[key] for r in watermark_trials if r['outage_median_min'] == median)
                    for key in counts}) for median in (30, 120)])
    (output / 'matched_config.json').write_text(json.dumps(dict(
        numpy=np.__version__, python=sys.version.split()[0],
        workload_generator_sha256=hashlib.sha256(Path(source.__file__).read_bytes()).hexdigest(),
        seeds=source.SEEDS, station_count=source.N_STATIONS, shift_min=source.HORIZON,
        period_min=PERIOD, lease_min=LEASE, business_cutoff_min=CUT,
        commit_delay_sec=COMMIT*60, late_clock_sec=CLOCK*60,
        payload_bps=LINK_BPS, epoch_crl_header_B=HEADER, initial_revocations=BASE_REVOCATIONS,
        imt_proof_B=PROOF, crl_entry_B=CRL_RECORD, imt_short_log_delta_entry_B=EPOCH_DELTA_RECORD,
    ), indent=2)+'\n', encoding='utf-8')
    print(f'{len(all_rows)} decision rows, {len(all_traffic)} station installations, '
          f'7 watermark fixtures, {len(watermark_trials)} paired watermark workloads')


if __name__ == '__main__':
    main()
