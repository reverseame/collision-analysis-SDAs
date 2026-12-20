"""Non-comparable pairs: where they come from and how each policy changes the results.

A pair is non-comparable when TLSH has no digest for one side or sdhash selects fewer than 16 features.
For the E3 mutants and the E6 chain pages, this script checks whether the unmodified reference page is
already non-comparable, and reports the payload writes into null runs (paper Table 4) and the chains
with non-comparable pages rejected (fail-closed) or accepted (fail-open).

Outputs (OUT): comparability_sources.csv, comparability_null_runs.csv, comparability_chains.csv.
Usage: python comparability.py E3_POOL E3_TRIALS E6_TRIALS OUT
"""
import glob
import os
import sys

import pandas as pd
import tlsh

MIN_SDHASH_FEATURES = 16
ALGORITHMS = (("ssdeep", "ssdeep_score"), ("tlsh", "tlsh_dist"), ("sdhash", "sdhash_score"))


def reference_without_tlsh(pool):
    return {r.artifact_id: tlsh.hash(bytes(r.data)) in ("", "TNULL") for r in pool.itertuples()}


def sources(frame, no_tlsh, name):
    rows = []
    ref_tlsh = frame.artifact_id.map(no_tlsh).astype(bool)
    ref_sdhash = frame.original_sdhash_features < MIN_SDHASH_FEATURES
    for algorithm, missing, from_reference in (("tlsh", frame.tlsh_dist.isna(), ref_tlsh),
                                               ("sdhash", frame.sdhash_score.isna(), ref_sdhash)):
        rows.append({"set": name, "algorithm": algorithm, "pairs": len(frame), "non_comparable": int(missing.sum()),
                     "from_reference": int((missing & from_reference).sum()),
                     "from_reference_%": 100 * (missing & from_reference).sum() / max(1, missing.sum())})
    return rows


def main():
    pool_path, e3_dir, e6_dir, out = sys.argv[1:5]
    os.makedirs(out, exist_ok=True)
    no_tlsh = reference_without_tlsh(pd.read_parquet(pool_path, columns=["artifact_id", "data"]))
    e3 = pd.concat([pd.read_parquet(f) for f in glob.glob(os.path.join(e3_dir, "*.parquet"))])
    e3 = e3[e3.changed == True]  # noqa: E712 - column holds None for empty cells
    e6 = pd.concat([pd.read_parquet(f) for f in glob.glob(os.path.join(e6_dir, "*.parquet"))])
    e6 = e6[e6.functional]

    rows = sources(e3, no_tlsh, "E3 changed writes")
    null_runs = e3[(e3.placement == "zero") & (e3.content == "shellcode")]
    rows += sources(null_runs, no_tlsh, "E3 payload into null runs")
    rows += sources(e6, no_tlsh, "E6 chain pages")
    table = pd.DataFrame(rows)
    table.to_csv(os.path.join(out, "comparability_sources.csv"), index=False)
    print(table.to_string(index=False, float_format=lambda x: f"{x:.1f}"))

    rows = []
    for size, g in null_runs.groupby("write_size"):
        row = {"write_size": size, "attempts": len(g)}
        for algorithm, column in ALGORITHMS:
            comparable = g[column].notna()
            accepted = g[f"{algorithm}_tau95"].fillna(False).astype(bool)
            row[f"{algorithm}_comparable"] = int(comparable.sum())
            row[f"{algorithm}_comparable_%"] = 100 * accepted.sum() / max(1, comparable.sum())
            row[f"{algorithm}_closed_%"] = 100 * accepted.sum() / len(g)
            row[f"{algorithm}_open_%"] = 100 * (accepted | ~comparable).sum() / len(g)
        rows.append(row)
    table = pd.DataFrame(rows)
    table.to_csv(os.path.join(out, "comparability_null_runs.csv"), index=False)
    print(table.to_string(index=False, float_format=lambda x: f"{x:.1f}"))

    rows = []
    for (payload, placement), g in e6.groupby(["payload", "placement"]):
        for algorithm, column in ALGORITHMS:
            accepted = g[f"{algorithm}_tau95"].fillna(False).astype(bool)
            missing = g[column].isna()
            chains = g.assign(closed=accepted, open=accepted | missing).groupby(["architecture", "chain_id"])
            rows.append({"payload": payload, "placement": placement, "algorithm": algorithm,
                         "chains": chains.ngroups, "closed": int(chains.closed.all().sum()),
                         "open": int(chains.open.all().sum())})
    table = pd.DataFrame(rows)
    table.to_csv(os.path.join(out, "comparability_chains.csv"), index=False)
    print(table.to_string(index=False))


if __name__ == "__main__":
    main()
