"""E7 acceptance policies restricted to payload writes that keep the module intact.

The E7 policy table (countermeasures.py) uses all 10,364 E3 payload writes, including the
placements at quarter starts and at a uniform offset, which overwrite page content. This script
evaluates the same policies on the payload writes inside a null run (`zero`) or a code cave
(`code_cave`), which never overwrite non-zero bytes, next to the full set.

Usage: policy_subset.py E3_TRIALS THRESHOLDS OUT_CSV
"""
import sys

import pandas as pd

from countermeasures import ALGORITHMS, decide, load_thresholds

IN_PLACE = ("zero", "code_cave")


def main():
    trials, thresholds_path, out = sys.argv[1:4]
    thresholds = load_thresholds(thresholds_path)
    e3 = pd.read_parquet(trials)
    e3 = e3[(e3.attempted == True) & (e3.changed == True) & (e3.content == "shellcode")]  # noqa: E712
    sets = {"all": e3, "in_place": e3[e3.placement.isin(IN_PLACE)]}
    rows = []
    for level in (95, 99):
        for missing in ("open", "closed"):
            for policy in ("sha256",) + ALGORITHMS + ("all3",):
                row = {"level": level, "missing": missing, "policy": policy}
                for name, frame in sets.items():
                    accepted = decide(frame, policy, thresholds, level, missing)
                    row[f"{name}_n"] = len(frame)
                    row[f"{name}_accepted"] = int(accepted.sum())
                    row[f"{name}_%"] = 100 * accepted.mean()
                rows.append(row)
    table = pd.DataFrame(rows)
    table.to_csv(out, index=False)
    print(table.to_string(index=False, float_format=lambda v: f"{v:.1f}"))


if __name__ == "__main__":
    main()
