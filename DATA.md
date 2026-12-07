# Data dictionary and provenance

All station indexes, command identifiers, execution times, outage traces, revocation schedules and payload events in the simulations are synthetic. Tables list rates over eligible orders unless the field’s denominator is identified separately. Figures 5–7 are generated from archived source data using the commands in [README.md](README.md).

## Main and correlated simulations

| Field or key | Meaning |
|---|---|
| `profile`, `outage_median_min` | `off5`, `off30`, and `off120` refer to exponential outage medians in minutes. Correlated profiles append `_corr`. |
| `L`, `lease_min`, `l_max` | Configured lease and physical exposure limit, in minutes. The main comparison uses 29.5 min at a 30 min physical bound. |
| `scheme` | `F` is the proposed scheme, `EVOKE` is the peer-refresh proxy, and `PULL`, `PUSH`, `SLC`, and `LEASE` identify the other baselines. |
| `availability`, `avail` | Fraction of eligible orders that were authorised by the evaluated scheme. |
| `stale_per_1000`, `beyond_bound` | Stale and beyond-bound authorisation counts divided by eligible orders and multiplied by 1,000. A beyond-bound event occurs after revocation time plus the physical limit. |
| `availability_ci`, `avail_ci`, `stale_ci`, `beyond_ci` | Half-widths of two-sided 95% Student t intervals over independent seed-level quantities. |
| `eligible`, `authorised_eligible`, `stale`, `beyond_bound` in `table6_counts_per_seed.csv` | Integer counts for one profile, paired seed, delivery mode and scheme at a lease of 29.5 min. Table 6 reports means of per-seed normalized metrics. The overall denominators are sums of the eligible counts. |
| `analytic_avail` | Analytical availability from Eq. (2) for the proposed scheme. Empty cells identify baselines for which the envelope is inapplicable. |
| `false_expiry` | False expiry count per individual run in the per-seed data and mean count in the main grid. For the Figure 7(b) rate, use the corresponding field in `mediation_variables`. |

`queued_delivery_5schemes` is a preserved archive key and contains all six schemes. `tiered_optimization` provides Table 8 and the two multi-tier rows of Table 9. `progressive_ablation` provides the single-class rows of Table 9, including `A3_Full_SingleLease` for the full one-class row. The clock, delivery, revocation and 30-station sweeps appear in `clock_compensation`, `realistic_delivery`, `revocation_rate_sweep`, and `scale_and_shape`. `heavy_tail_outage` contains the lognormal and exponential comparisons.

### Figure 7

- Panel (a) uses `feasibility_boundary_grid`. The 72 cells store `m_off`, `l_max`, and `l_cfg` in minutes, the simulated and analytical availability fractions, the simulated 95% CI half-width `sim_ci`, and indicators for the 75% and 85% targets. The release computes `sim_ci` using 20 seeds and 19 degrees of freedom. Earlier drafts used the 50-seed critical value here. The contours use the cell means.
- Panel (b) uses the `off30` pre-delivery rows of `mediation_variables`. `fp_stale_blocked_per_1k` and `tp_stale_blocked_per_1k` contain false-expiry refusals and true stale blocks per 1,000 eligible orders. `mean_auth_age_off_min` is the mean accepted offline attachment age in minutes.

## Matched cutoff, payload, and dual watermarks

`matched_config.json` records the historical Python and NumPy versions, then-current generator checksum, 50 pairs of trials per setting, and the shared timing and byte assumptions. A replay records the current versions and the checksum of the distributed generator file. This release changes the output handling and the separate Figure 7(a) interval calculation. The matched workload generator and the matched summaries reproduce the original values.

- The matched decision files cross two outage medians, two delivery modes, two clock settings and three schemes. `eligible`, `executed_eligible`, `stale`, `beyond`, and their aggregate totals are counts. The summaries use means and 95% CI half-widths of per-seed ratios. The IMT and expiring CRL share installed views and a cutoff predicate in this carrier control.
- A matched payload event is one station’s installation at an `event_min` from shift start. `phase` distinguishes `initial`, `periodic` and `recovery`. `active_proofs`, `new_revocations`, and `imt_epoch_headers` are item counts. `*_bytes` and `*_payload_sec` give application payload and estimated transfer time at 64,000 bit/s. The phase summaries report mean seconds per event and mean summed bytes per station per shift. Table 11 uses pre-delivery, 10,000 initial revocations, zero pending proofs at bootstrap, and a compatible warm base for delta CRL at routine recovery. Payload estimates exclude link framing.
- The dual-watermark files count screened, unaffected candidates and pre-recovery attachment probes for each paired workload. The false-refusal denominator is `unaffected_eligible_probes`, and the post-recovery refusal denominator is `pre_recovery_attachment_probes`. `dual_watermark_trace.csv` contains seven small rule fixtures using integer epoch indices and Boolean decisions. This is a controlled simulation of watermark rules.

## Bounded model and native benchmark

`dy_results.json` records the finite state-space bounds, archived runtime in seconds, six invariant outcomes, and nine counted categories of defensive checks as described in §5.1. The separate `accept_attempts` statistic is excluded from the total of 7,228,254 checks. Replayed runtime varies with the machine.

`proto_results_v2.json` is the historical timing summary for Table 10 and the §5.3.1 primitive, batch-refresh, and pre-screening values. Arrays of timings contain the mean and 95% normal-approximation half-width in milliseconds unless the field specifies a different unit. `station_e2e_checks_ms` measures desktop verification and in-memory update. The manuscript’s 0.881 ms estimate adds the separately measured SM2 signing mean to the 0.563 ms verification and update mean. The estimate covers those software operations. Durable commits and interlocking actuation require measurements on the target hardware. The archived pre-screen rejection timing is rounded to 0.48 microseconds.

`proto_supplementary_archive.json` holds selected fields from another historical run with separate provenance. The TCP blocks report local software timing plus injected RTT and loopback wire-frame sizes. `gap_resync_stress` is a seeded model with 30 stations, an eight-hour shift, 30% revocations and variable epoch loss. It assumes 152 bytes per epoch certificate and 36 bytes per delta entry. Its 64 kbps, 1 s micro-batch, 10% loss row supports the manuscript’s 406.5 kB and 0.176% estimates.

The epoch certificate size in the timing archive is a sampled encoding size. SM2 DER signatures can vary in encoded length. The matched payload model uses its own fixed 153-byte header assumption.
