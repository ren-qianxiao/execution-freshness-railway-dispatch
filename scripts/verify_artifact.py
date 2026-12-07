"""Check the release manifest, reported values, and optional rerun outputs."""

from argparse import ArgumentParser
from collections import defaultdict
import csv
import hashlib
import json
import math
from pathlib import Path
from statistics import mean, stdev

from artifact_paths import ARCHIVE, REPRODUCED, ROOT


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_json(path):
    with path.open(encoding="utf-8-sig") as stream:
        return json.load(stream)


def read_csv(path):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_manifest():
    entries = {}
    for entry in (ROOT / "SHA256SUMS").read_text(encoding="ascii").splitlines():
        digest, name = entry.split("  ", 1)
        path = (ROOT / name).resolve()
        require(ROOT in path.parents and name not in entries, f"Invalid manifest entry: {name}")
        require(sha256(path) == digest, f"Checksum mismatch: {name}")
        entries[name] = digest
    archive_paths = {path.relative_to(ROOT).as_posix() for path in ARCHIVE.rglob("*") if path.is_file()}
    require(archive_paths and archive_paths == {p for p in entries if p.startswith("results/")},
            "Manifest and archived file inventory differ.")
    print(f"PASS: {len(entries)} release file checksums")


def verify_model(model):
    require(model["explored_states"] == 362816, "Unexpected reachable state count")
    require(model["explored_transitions"] == 2102739, "Unexpected transition count")
    checks = {key: value for key, value in model["adversary_checks_stats"].items() if key != "accept_attempts"}
    invariants = model["invariants"]
    require(len(checks) == 9 and sum(checks.values()) == 7228254, "Unexpected bounded check counts")
    require(len(invariants) == 6 and all(x["violations"] == 0 and x["status"] == "PASS"
                                         for x in invariants.values()), "An archived invariant failed")


def verify_table6():
    groups = defaultdict(list)
    for row in read_csv(ARCHIVE / "table6_counts_per_seed.csv"):
        groups[(row["profile"], row["delivery"], row["scheme"])].append(row)
    require(len(groups) == 36, "Unexpected number of main simulation settings")
    pre_delivery = {(row["profile"], "pre_delivery", row["scheme"]): row
                    for row in read_csv(ARCHIVE / "results.csv") if float(row["L"]) == 29.5}
    queued = {(row["profile"], "queued", row["scheme"]): row
              for row in read_json(ARCHIVE / "extra_results.json")["queued_delivery_5schemes"]}
    for key, rows in groups.items():
        require(len(rows) == 50 and {int(row["seed"]) for row in rows} == set(range(50)),
                f"{key}: seed coverage differs")
        row = (pre_delivery | queued)[key]
        avail_key = "availability" if key[1] == "pre_delivery" else "avail"
        for source, target, ci, scale, rounding in (
            ("authorised_eligible", avail_key, f"{avail_key}_ci", 1, 0.00005),
            ("stale", "stale_per_1000", "stale_ci", 1000, 0.0005),
            ("beyond_bound", "beyond_bound", "beyond_ci", 1000, 0.0005),
        ):
            values = [int(r[source]) / int(r["eligible"]) * scale for r in rows]
            half_width = 2.0096 * stdev(values) / math.sqrt(len(values))
            require(abs(mean(values) - float(row[target])) <= rounding + 1e-12 and
                    abs(half_width - float(row[ci])) <= rounding + 1e-12,
                    f"{key}: per-seed counts disagree with archived {target}")
        if key[2] == "F":
            expected = {"off5": 100970, "off30": 101269, "off120": 101134}[key[0]]
            require(sum(int(r["eligible"]) for r in rows) == expected and
                    all(int(r["beyond_bound"]) == 0 for r in rows), f"{key}: unexpected counts")


def verify_reported_values():
    verify_model(read_json(ARCHIVE / "dy_results.json"))
    verify_table6()
    corr = {row["profile"]: row for row in read_json(ARCHIVE / "corr_results.json")
            if row["scheme"] == "PUSH"}
    for profile, mean_avail, ci in (("off30_corr", 0.5532, 0.0144), ("off120_corr", 0.2971, 0.0219)):
        row = corr[profile]
        require((row["availability"], row["availability_ci"]) == (mean_avail, ci),
                f"{profile}: Table 7 PUSH value differs")
    release = read_json(ARCHIVE / "proto_supplementary_archive.json")
    gap = next(row for row in release["gap_resync_stress"]
               if row["mode"] == "micro_batch_1s" and row["loss_rate"] == 0.1)
    require((gap["total_gap_bytes_30sta"], gap["gap_64kbps_pct"]) == (406456, 0.1764),
            "Unexpected §5.3.1 gap-pull volume")
    print("PASS: archived BMC counts, main simulation counts, Table 7 PUSH, and gap-pull values")


def equivalent(expected, actual):
    if type(expected) is bool or type(actual) is bool:
        return type(expected) is type(actual) and expected == actual
    if isinstance(expected, dict) and isinstance(actual, dict):
        return expected.keys() == actual.keys() and all(equivalent(v, actual[k]) for k, v in expected.items())
    if isinstance(expected, list) and isinstance(actual, list):
        return len(expected) == len(actual) and all(equivalent(x, y) for x, y in zip(expected, actual))
    if expected == actual:
        return True
    try:
        return math.isclose(float(expected), float(actual), rel_tol=1e-12, abs_tol=1e-12)
    except (TypeError, ValueError):
        return False


def verify_replay(path):
    for folder, names in (
        ("simulation", ("results.csv", "extra_results.json", "table6_counts_per_seed.csv")),
        ("correlated", ("corr_results.json",)),
        ("matched", ("matched_decisions_summary.csv", "matched_decisions_per_seed.csv",
                     "matched_payload_summary.csv", "matched_payload_per_event.csv",
                     "dual_watermark_summary.csv", "dual_watermark_trace.csv", "dual_watermark_per_seed.csv")),
    ):
        for name in names:
            read = read_csv if name.endswith(".csv") else read_json
            require(equivalent(read(ARCHIVE / name), read(path / folder / name)),
                    f"Rerun differs from archive: {folder}/{name}")
    archived = read_json(ARCHIVE / "dy_results.json")
    rerun = read_json(path / "model" / "dy_results.json")
    archived.pop("runtime_sec")
    require(archived == {k: v for k, v in rerun.items() if k != "runtime_sec"}, "BMC rerun differs")
    archived = read_json(ARCHIVE / "matched_config.json")
    rerun = read_json(path / "matched" / "matched_config.json")
    for key in ("numpy", "python", "workload_generator_sha256"):
        archived.pop(key)
    require(equivalent(archived, {k: rerun[k] for k in archived}), "Matched parameters differ")
    require(rerun["workload_generator_sha256"] == sha256(ROOT / "scripts" / "freshness_sim.py"),
            "Matched rerun configuration does not identify the current workload generator")
    extra = read_json(ARCHIVE / "proto_supplementary_archive.json")
    require(equivalent(extra["gap_resync_stress"], read_json(path / "benchmark" / "gap_resync_stress.json")),
            "Gap-pull rerun differs")
    for number in (5, 6, 7):
        figure = path / "figures" / f"Figure_{number}.png"
        with figure.open("rb") as stream:
            require(stream.read(8) == b"\x89PNG\r\n\x1a\n", f"Missing or invalid PNG: {figure.name}")
    print("PASS: rerun simulation, correlated, matched, BMC and gap-pull values, plus figure outputs")


def verify_benchmark(path):
    archived = read_json(ARCHIVE / "proto_results_v2.json")
    supplementary = read_json(ARCHIVE / "proto_supplementary_archive.json")
    rerun = read_json(path / "benchmark" / "proto_results.json")
    for key, sizes in (
        ("imt_scaling", ("revoked_count", "tree_depth", "proof_bytes", "replica_bytes")),
        ("smt_vs_imt_scaling", ("revoked_count", "csmt_proof_bytes", "crl_full_bytes", "crlite_filter_bytes")),
    ):
        old = (archived if key == "imt_scaling" else archived["external_baselines"])[key]
        new = (rerun if key == "imt_scaling" else rerun["external_baselines"])[key]
        require([[row[k] for k in sizes] for row in old] == [[row[k] for k in sizes] for row in new],
                f"Benchmark proof or payload sizes differ: {key}")
    require(equivalent(supplementary["gap_resync_stress"], rerun["gap_resync_stress"]),
            "Benchmark gap-pull output differs")
    require(rerun["loopback_status"] == "measured", "Full benchmark verification requires loopback")
    for key in ("tcp_loopback", "tcp_loopback_300ms_rtt"):
        require(all(rerun[key][field] == supplementary[key][field] for field in ("trials", "injected_rtt_ms")) and
                all(rerun[key][field][0] > 0 for field in ("station_local_verify_and_ack_ms",
                                                          "e2e_transaction_with_rtt_ms")),
                f"Incomplete loopback measurements: {key}")
    require(len(rerun["security_regression"]) == 15 and all(row["pass"] for row in rerun["security_regression"]),
            "Incomplete prototype validation")
    print("PASS: full desktop benchmark proof sizes, gap-pull, loopback coverage, and prototype validation")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--replay", nargs="?", type=Path, const=REPRODUCED,
                        help="verify rerun outputs (default directory: reproduced/)")
    parser.add_argument("--benchmark", action="store_true", help="verify the full desktop benchmark output")
    args = parser.parse_args()
    try:
        verify_manifest()
        verify_reported_values()
        if args.replay is not None:
            verify_replay(args.replay)
        if args.benchmark:
            verify_benchmark(args.replay or REPRODUCED)
    except (OSError, ValueError, KeyError) as exc:
        parser.exit(1, f"Verification failed: {exc}\n")


if __name__ == "__main__":
    main()
