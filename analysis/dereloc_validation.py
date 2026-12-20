"""Validation of the derelocation step and drift between builds.

coverage    SUM status of every ZIP (guide: readable .reloc, linear: linear sweep) in the corpus
            and in the E1 module pairs.
methods     E1 pairs (same module and build, Standard vs Datacenter): share of byte-identical page
            pairs raw, with SUM and with the heuristic, by SUM status and architecture, and share of
            the pairs that differ raw which each method makes identical.
linear      Guided derelocation vs linear sweep on the same modules: a stratified sample of E1 module
            pairs with a readable .reloc is derelocated again with the linear sweep only.
crossbuild  Drift between builds on the SUM index: the same module, architecture and edition in two
            consecutive releases, page by page, when both captures have the same number of pages.

Outputs (OUT): dereloc_coverage.csv, dereloc_methods.csv, dereloc_linear.csv, crossbuild_modules.csv,
crossbuild_thresholds.csv, crossbuild_pairs.parquet.

Usage: python dereloc_validation.py E0_RAW E0_SUM E0_HEURISTIC CORPUS OUT [WORKERS] [LINEAR_PER_ARCH]
"""
import glob
import hashlib
import os
import re
import signal
import sys
import zipfile
from multiprocessing import Pool

import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq
import ssdeep
import tlsh

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "e0_index"))
from dereloc import linear  # noqa: E402
from drift_baseline import EDITION, MIN_SDHASH_FEATURES, sdhash_scores  # noqa: E402

PAGE = 4096
SEED = 20261216
LINEAR_TIMEOUT = 900
SEGMENT = re.compile(r"^([0-9a-fA-F]{16})_([0-9a-fA-F]+)\.dmp$")
KEY = ["arch_dir", "build", "mod"]
# (label, reference release, artifact release, edition of each side). Releases are os_dir without
# edition and architecture suffix. An edition of None on both sides pairs Standard with Standard and
# Datacenter with Datacenter.
TRANSITIONS = (
    ("Windows 7 -> 8.1", "Windows7", "Windows8.1Pro", "", ""),
    ("Windows 8.1 -> Server 2012 R2", "Windows8.1Pro", "WindowsServer2012R2", "", "Standard"),
    ("Server 2012 R2 -> 2016", "WindowsServer2012R2", "WindowsServer2016", None, None),
    ("Server 2016 -> 2019", "WindowsServer2016", "WindowsServer2019", None, None),
)


def load_index(e0, columns):
    files = sorted(glob.glob(os.path.join(e0, "shards", "*.parquet")))
    idx = pa.concat_tables([pq.read_table(f, columns=columns) for f in files]).to_pandas()
    return idx[~idx.zip.str.contains(r"\(1\)", regex=True)]


def e1_module_pairs(idx):
    """Module pairs of E1, as in drift_baseline.load_pairs."""
    ed = idx.os_dir.str.extract(EDITION, expand=False)
    idx = idx[ed.notna()].assign(edition=ed[ed.notna()])
    idx["build"] = idx.os_dir.str.replace(EDITION, "", regex=True)
    idx["mod"] = idx.module.str.lower()
    zips = idx.groupby(KEY + ["edition"]).agg(zip=("zip", "first"), n_pages=("page_index", "size")).reset_index()
    std = zips[zips.edition == "Standard"].drop(columns="edition")
    dc = zips[zips.edition == "Datacenter"].drop(columns="edition")
    mods = std.merge(dc, on=KEY, suffixes=("_std", "_dc"))
    return mods[mods.n_pages_std == mods.n_pages_dc]


def page_pairs(mods, idx, columns):
    side = ["zip", "page_index"] + columns
    a = mods[KEY + ["zip_std"]].merge(idx[side], left_on="zip_std", right_on="zip").drop(columns="zip")
    b = mods[KEY + ["zip_dc"]].merge(idx[side], left_on="zip_dc", right_on="zip").drop(columns="zip")
    return a.merge(b, on=KEY + ["page_index"], suffixes=("_a", "_b"))


def coverage(sum_idx, mods, out):
    zips = sum_idx.drop_duplicates("zip")[["zip", "arch_dir", "dereloc"]]
    pages = sum_idx.groupby("zip").size().rename("pages")
    zips = zips.join(pages, on="zip")
    in_e1 = set(mods.zip_std) | set(mods.zip_dc)
    rows = []
    for scope, frame in (("corpus", zips), ("E1 pairs", zips[zips.zip.isin(in_e1)])):
        for arch, group in list(frame.groupby("arch_dir")) + [("all", frame)]:
            for status, part in group.groupby("dereloc"):
                rows.append({"scope": scope, "architecture": arch, "status": status,
                             "modules": len(part), "modules_%": 100 * len(part) / len(group),
                             "pages": int(part.pages.sum()), "pages_%": 100 * part.pages.sum() / group.pages.sum()})
    table = pd.DataFrame(rows)
    table.to_csv(os.path.join(out, "dereloc_coverage.csv"), index=False)
    print(table.to_string(index=False, float_format=lambda x: f"{x:.1f}"), flush=True)


def methods(raw, sum_idx, heur, mods, out):
    p = page_pairs(mods, sum_idx, ["sha256", "dereloc"])
    p["identical_sum"] = p.sha256_a == p.sha256_b
    for name, idx in (("raw", raw), ("heuristic", heur)):
        q = page_pairs(mods, idx, ["sha256"])
        q[f"identical_{name}"] = q.sha256_a == q.sha256_b
        p = p.merge(q[KEY + ["page_index", f"identical_{name}"]], on=KEY + ["page_index"], how="left")
    mixed = int((p.dereloc_a != p.dereloc_b).sum())
    print(f"page pairs with different SUM status on each side: {mixed}", flush=True)
    p["status"] = np.where(p.dereloc_a == p.dereloc_b, p.dereloc_a, "mixed")
    rows = []
    groups = [(("all", "all"), p)] + [((s, "all"), g) for s, g in p.groupby("status")] + \
        [((s, a), g) for (s, a), g in p.groupby(["status", "arch_dir"])]
    for (status, arch), g in groups:
        differ = ~g.identical_raw
        row = {"status": status, "architecture": arch, "module_pairs": g[KEY].drop_duplicates().shape[0],
               "page_pairs": len(g), "raw_differ": int(differ.sum())}
        for name in ("raw", "sum", "heuristic"):
            row[f"identical_{name}_%"] = 100 * g[f"identical_{name}"].mean()
        for name in ("sum", "heuristic"):
            row[f"repaired_{name}_%"] = 100 * g.loc[differ, f"identical_{name}"].mean() if differ.any() else np.nan
        row["sum_not_heuristic"] = int((g.identical_sum & ~g.identical_heuristic).sum())
        row["heuristic_not_sum"] = int((~g.identical_sum & g.identical_heuristic).sum())
        rows.append(row)
    table = pd.DataFrame(rows)
    table.to_csv(os.path.join(out, "dereloc_methods.csv"), index=False)
    print(table.to_string(index=False, float_format=lambda x: f"{x:.1f}"), flush=True)
    return p


def read_module(corpus, rel):
    with zipfile.ZipFile(os.path.join(corpus, rel)) as z:
        bases = [int(m.group(1), 16) for n in z.namelist() if (m := SEGMENT.match(n))]
        joined = z.read("joinedModuleContents.dmp")
    return joined, (min(bases) if bases else 0)


def page_hashes(image):
    return [hashlib.sha256(image[i:i + PAGE]).digest() for i in range(0, len(image) - PAGE + 1, PAGE)]


def _alarm(signum, frame):
    raise TimeoutError


def linear_job(job):
    corpus, zip_a, zip_b = job
    signal.signal(signal.SIGALRM, _alarm)
    signal.alarm(LINEAR_TIMEOUT)
    try:
        sides = []
        for rel in (zip_a, zip_b):
            image, base = read_module(corpus, rel)
            out, status = linear(image, base)
            if status != "linear":
                return zip_a, status, None, None
            sides.append(page_hashes(out))
    except TimeoutError:
        return zip_a, "timeout", None, None
    finally:
        signal.alarm(0)
    return zip_a, "linear", sides[0], sides[1]


def linear_vs_guide(pairs, mods, corpus, out, workers, per_arch):
    guided = mods.merge(pairs.loc[pairs.status == "guide", KEY].drop_duplicates(), on=KEY)
    rng = np.random.default_rng(SEED)
    sample = pd.concat([g.iloc[rng.choice(len(g), min(per_arch, len(g)), replace=False)]
                        for _, g in guided.groupby("arch_dir")])
    jobs = [(corpus, a, b) for a, b in zip(sample.zip_std, sample.zip_dc)]
    results = {}
    with Pool(workers) as pool:
        for k, (zip_a, status, ha, hb) in enumerate(pool.imap_unordered(linear_job, jobs), 1):
            results[zip_a] = (status, ha, hb)
            if k % 50 == 0:
                print(f"linear sweep: {k}/{len(jobs)}", flush=True)
    rows = []
    for _, m in sample.iterrows():
        status, ha, hb = results[m.zip_std]
        g = pairs[(pairs.arch_dir == m.arch_dir) & (pairs.build == m.build) & (pairs["mod"] == m["mod"])]
        g = g.sort_values("page_index")
        row = {"arch_dir": m.arch_dir, "build": m.build, "mod": m["mod"], "pages": len(g), "linear_status": status,
               "identical_raw": int(g.identical_raw.sum()), "identical_guide": int(g.identical_sum.sum()),
               "identical_heuristic": int(g.identical_heuristic.sum()), "identical_linear": None}
        if status == "linear" and len(ha) == len(hb) == len(g):
            row["identical_linear"] = int(sum(x == y for x, y in zip(ha, hb)))
        elif status == "linear":
            row["linear_status"] = "page_count_mismatch"
        rows.append(row)
    table = pd.DataFrame(rows)
    table.to_csv(os.path.join(out, "dereloc_linear.csv"), index=False)
    ok = table[table.identical_linear.notna()]
    print("linear sweep status:", table.linear_status.value_counts().to_dict(), flush=True)
    for arch, g in list(ok.groupby("arch_dir")) + [("all", ok)]:
        n = g.pages.sum()
        print(f"{arch}: {len(g)} module pairs, {n} page pairs; identical raw {100 * g.identical_raw.sum() / n:.1f}%, "
              f"guide {100 * g.identical_guide.sum() / n:.1f}%, linear {100 * g.identical_linear.sum() / n:.1f}%, "
              f"heuristic {100 * g.identical_heuristic.sum() / n:.1f}%", flush=True)


def release(os_dir):
    """os_dir without architecture suffix, split into release and edition."""
    name = re.sub(r"_\d+(32bits)?$", "", os_dir)
    edition = EDITION.search(name)
    return (name.replace(edition.group(1), ""), edition.group(1)) if edition else (name, "")


def crossbuild(sum_idx, out, workers):
    cols = ["zip", "arch_dir", "os_dir", "module", "page_index", "sha256", "tlsh", "ssdeep", "sdhash", "sdhash_features"]
    idx = sum_idx[cols].copy()
    rel = idx.os_dir.map(release)
    idx["release"] = [r for r, _ in rel]
    idx["edition"] = [e for _, e in rel]
    idx["mod"] = idx.module.str.lower()
    zips = idx.groupby(["arch_dir", "release", "edition", "mod"]).agg(
        zip=("zip", "first"), n_pages=("page_index", "size")).reset_index()
    module_rows, pairs = [], []
    side = ["zip", "page_index", "sha256", "tlsh", "ssdeep", "sdhash", "sdhash_features"]
    for label, ref, art, ref_edition, art_edition in TRANSITIONS:
        a = zips[zips.release == ref]
        b = zips[zips.release == art]
        if ref_edition is None:
            on = ["arch_dir", "mod", "edition"]
        else:
            a, b = a[a.edition == ref_edition], b[b.edition == art_edition]
            on = ["arch_dir", "mod"]
        m = a.merge(b, on=on, suffixes=("_ref", "_art"))
        same = m[m.n_pages_ref == m.n_pages_art]
        module_rows.append({"transition": label, "module_pairs": len(m), "same_page_count": len(same),
                            "same_page_count_%": 100 * len(same) / max(1, len(m))})
        same = same.assign(pair=np.arange(len(same)))
        x = same[["pair", "arch_dir", "mod", "zip_ref"]].merge(idx[side], left_on="zip_ref", right_on="zip").drop(columns="zip")
        y = same[["pair", "zip_art"]].merge(idx[side], left_on="zip_art", right_on="zip").drop(columns="zip")
        p = x.merge(y, on=["pair", "page_index"], suffixes=("_a", "_b"))
        p["transition"] = label
        pairs.append(p)
    p = pd.concat(pairs, ignore_index=True)
    p["identical"] = p.sha256_a == p.sha256_b
    p["ssdeep_score"] = [ssdeep.compare(x, y) for x, y in zip(p.ssdeep_a, p.ssdeep_b)]
    ok_t = (p.tlsh_a != "-") & (p.tlsh_b != "-")
    p["tlsh_dist"] = np.nan
    p.loc[ok_t, "tlsh_dist"] = [tlsh.diff("T1" + x, "T1" + y) for x, y in zip(p.tlsh_a[ok_t], p.tlsh_b[ok_t])]
    ok_s = (p.sdhash_features_a >= MIN_SDHASH_FEATURES) & (p.sdhash_features_b >= MIN_SDHASH_FEATURES)
    p["sdhash_score"] = np.nan
    lines = [f"sdbf:03:0::{x}\tsdbf:03:0::{y}" for x, y in zip(p.sdhash_a[ok_s], p.sdhash_b[ok_s])]
    p.loc[ok_s, "sdhash_score"] = sdhash_scores(lines, workers)
    keep = ["transition", "arch_dir", "mod", "page_index", "identical", "ssdeep_score", "tlsh_dist", "sdhash_score"]
    pq.write_table(pa.Table.from_pandas(p[keep], preserve_index=False),
                   os.path.join(out, "crossbuild_pairs.parquet"), compression="zstd")
    modules = pd.DataFrame(module_rows)
    modules.to_csv(os.path.join(out, "crossbuild_modules.csv"), index=False)
    print(modules.to_string(index=False, float_format=lambda v: f"{v:.1f}"), flush=True)
    rows = []
    for label, g in list(p.groupby("transition", sort=False)) + [("all", p)]:
        for algo, col, higher in (("ssdeep", "ssdeep_score", True), ("tlsh", "tlsh_dist", False),
                                  ("sdhash", "sdhash_score", True)):
            v = g[col].dropna().to_numpy()
            rows.append({"transition": label, "page_pairs": len(g), "identical_%": 100 * g.identical.mean(),
                         "algorithm": algo, "comparable": len(v), "median": np.median(v),
                         "tau_95": np.percentile(v, 100 - 95 if higher else 95),
                         "tau_99": np.percentile(v, 100 - 99 if higher else 99)})
    table = pd.DataFrame(rows)
    table.to_csv(os.path.join(out, "crossbuild_thresholds.csv"), index=False)
    print(table.to_string(index=False, float_format=lambda v: f"{v:.1f}"), flush=True)


def main():
    e0_raw, e0_sum, e0_heur, corpus, out = sys.argv[1:6]
    workers = int(sys.argv[6]) if len(sys.argv) > 6 else os.cpu_count()
    per_arch = int(sys.argv[7]) if len(sys.argv) > 7 else 300
    os.makedirs(out, exist_ok=True)
    base_cols = ["zip", "arch_dir", "os_dir", "module", "page_index", "sha256"]
    sum_idx = load_index(e0_sum, base_cols + ["dereloc", "tlsh", "ssdeep", "sdhash", "sdhash_features"])
    mods = e1_module_pairs(sum_idx[base_cols])
    print(f"E1 module pairs: {len(mods)}", flush=True)
    coverage(sum_idx, mods, out)
    raw = load_index(e0_raw, base_cols)
    heur = load_index(e0_heur, base_cols)
    pairs = methods(raw, sum_idx, heur, mods, out)
    del raw, heur
    crossbuild(sum_idx, out, workers)
    linear_vs_guide(pairs, mods, corpus, out, workers, per_arch)


if __name__ == "__main__":
    main()
