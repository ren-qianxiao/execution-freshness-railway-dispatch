# Execution Freshness under Disconnection

Reproducibility artifact for *Execution Freshness under Disconnection: Lease-Bounded Offline Revocation for Railway Dispatch* by Xinhao Wang, Zhida Guo, and Feitong Lu.

The artifact includes synthetic workload generators, a bounded state-space model, carrier and watermark simulations, figure scripts, and a desktop SM2/SM3 prototype benchmark. The workload generator uses artificial command identifiers, station indexes, and outage traces.

## Quick start

Use CPython 3.11.9 for the tested environment. From the repository root, create a virtual environment with `python -m venv .venv`. Run the remaining commands with that environment’s Python. Windows users can substitute `.venv\Scripts\python.exe` for `python`. On macOS or Linux use `.venv/bin/python`.

```sh
python -m pip install -r requirements.txt
python -B scripts/verify_artifact.py
python -B scripts/dy_model_check.py
python -B scripts/freshness_sim.py
python -B scripts/corr_experiment.py
python -B scripts/run_matched_experiments.py
python -B scripts/proto_bench.py --gap-only
python -B scripts/plot_figures.py
python -B scripts/verify_artifact.py --replay
```

The verifier checks `SHA256SUMS` and selected paper values. With `--replay`, it also compares the new deterministic outputs with the archives. It ignores elapsed model-checking time and accounts for environment fields in the matched configuration. The gap-only and bounded model-checking commands use the Python standard library. The main and matched simulations use NumPy and plotting uses Matplotlib.

Every run writes to a separate subdirectory of `reproduced/`. Use `--out-dir` to select another output directory outside `results/`. The plotting command reads `results/` by default and writes the three PNGs at 1000 DPI. It accepts `--data-dir reproduced/simulation` to plot a fresh simulation and `--dpi 300` for a smaller preview.

## Run the desktop benchmark

Install OpenSSL 3.5.5 and use a Python build with `hashlib` SM3 support. On the verified Windows x64 setup, the OpenSSL directory contains both `openssl.exe` and `libcrypto-3-x64.dll`. The command searches for `openssl` on `PATH`. Specify an installation explicitly if needed.

```sh
python -B scripts/proto_bench.py
python -B scripts/proto_bench.py --openssl "PATH_TO_OPENSSL_EXECUTABLE" --libcrypto "PATH_TO_LIBCRYPTO"
```

The benchmark generates three SM2 key pairs in a temporary directory and removes the serialized keys after loading them. It writes `reproduced/benchmark/proto_results.json`. The loopback measurements bind an ephemeral port on the local machine. Use `--skip-loopback` if the environment restricts local sockets. The JSON marks those measurements as skipped.

Desktop timing serves as a fresh measurement of the same benchmark workload. The archived measurements preserve the values cited in the manuscript, including the distinction between measured verification and estimated receipt-signing overhead. See [DATA.md](DATA.md) for the benchmark sources and timing scope.

After running the full benchmark, use `python -B scripts/verify_artifact.py --benchmark` to verify the proof sizes, modeled gap-pull results, loopback coverage and local validation outcomes.

## Paper-to-artifact mapping

| Paper element | Script | Archived input or result |
|---|---|---|
| §5.1 bounded state-space check | [dy_model_check.py](scripts/dy_model_check.py) | [dy_results.json](results/dy_results.json) |
| Table 6 pre-delivery | [freshness_sim.py](scripts/freshness_sim.py) | [results.csv](results/results.csv), rows with `L=29.5` |
| Table 6 queued delivery and count denominators | [freshness_sim.py](scripts/freshness_sim.py) | [extra_results.json](results/extra_results.json), `queued_delivery_5schemes`. [table6_counts_per_seed.csv](results/table6_counts_per_seed.csv) covers both delivery policies. |
| Table 7 correlated revocations | [corr_experiment.py](scripts/corr_experiment.py) | [corr_results.json](results/corr_results.json) |
| Table 8 tiered leases | [freshness_sim.py](scripts/freshness_sim.py) | [extra_results.json](results/extra_results.json), `tiered_optimization` |
| Table 9 ablations | [freshness_sim.py](scripts/freshness_sim.py) | [extra_results.json](results/extra_results.json), `progressive_ablation` and `tiered_optimization` |
| Figs. 5–6 | [plot_figures.py](scripts/plot_figures.py) | [results.csv](results/results.csv) |
| Fig. 7(a)/(b) and §5.2 robustness sweeps | [freshness_sim.py](scripts/freshness_sim.py), [plot_figures.py](scripts/plot_figures.py) | [extra_results.json](results/extra_results.json), see the section and panel keys in [DATA.md](DATA.md) |
| Table 10 and §5.3.1 desktop timing | [proto_bench.py](scripts/proto_bench.py) | [proto_results_v2.json](results/proto_results_v2.json) |
| §5.3.1 gap-pull and TCP loopback | [proto_bench.py](scripts/proto_bench.py) | [proto_supplementary_archive.json](results/proto_supplementary_archive.json), from a separate historical run |
| Table 11 and §5.3.2 shift payload | [run_matched_experiments.py](scripts/run_matched_experiments.py) | [matched_payload_summary.csv](results/matched_payload_summary.csv), [matched_payload_per_event.csv](results/matched_payload_per_event.csv) |
| Table 12 dual-watermark evaluation | [run_matched_experiments.py](scripts/run_matched_experiments.py) | [dual_watermark_summary.csv](results/dual_watermark_summary.csv), [per-seed counts](results/dual_watermark_per_seed.csv), [decision fixtures](results/dual_watermark_trace.csv) |
| Table 13A | [freshness_sim.py](scripts/freshness_sim.py), [corr_experiment.py](scripts/corr_experiment.py) | Table 6 pre-delivery columns and Table 7 correlated beyond-bound results |
| Table 13B matched cutoff | [run_matched_experiments.py](scripts/run_matched_experiments.py) | [matched_decisions_summary.csv](results/matched_decisions_summary.csv), [per-seed counts](results/matched_decisions_per_seed.csv), [matched configuration](results/matched_config.json) |

The Table 7 PUSH availability estimates in the archive are **0.5532 ± 0.0144** at 30 minutes and **0.2971 ± 0.0219** at 120 minutes. These apply to the correlated-revocation experiment. The main simulation in Table 6 gives 0.5838 and 0.3097.

## Output paths

| Command | Generated outputs |
|---|---|
| `dy_model_check.py` | `reproduced/model/dy_results.json` |
| `freshness_sim.py` | `reproduced/simulation/` with the main grid in CSV and JSON, supplementary JSON, and Table 6 per-seed counts |
| `corr_experiment.py` | `reproduced/correlated/corr_results.json` |
| `run_matched_experiments.py` | `reproduced/matched/` with seven CSVs and `matched_config.json` |
| `proto_bench.py --gap-only` | `reproduced/benchmark/gap_resync_stress.json` |
| `proto_bench.py` | `reproduced/benchmark/proto_results.json` |
| `plot_figures.py` | `reproduced/figures/Figure_5.png` through `Figure_7.png` |

## Citation and reuse

Cite the versioned artifact and the accompanying article using the authors and title in [CITATION.cff](CITATION.cff). The software and accompanying documentation use the [MIT License](LICENSE). See [DATA.md](DATA.md) for archive provenance and scope. Consult the versioned release record for any separate data-reuse terms.
