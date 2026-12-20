"""Where the benign pairs that SUM leaves non-identical differ.

For every E1 page pair (same module and build, Standard vs Datacenter) that is not byte-identical
after SUM derelocation, both captures are derelocated again (sum-best), and every differing byte is
assigned to the PE section that contains it (offset = RVA in the in-memory image) and to the Import
Address Table (data directory 12) when it falls inside it. The IAT holds addresses of functions in
other modules, which the derelocation of the module itself cannot revert.

Outputs (OUT): dereloc_residual_pages.csv (one row per page pair), dereloc_residual_summary.csv.
Usage: python dereloc_residual.py E0_SUM CORPUS OUT [WORKERS]
"""
import os
import sys
from multiprocessing import Pool

import numpy as np
import pandas as pd
import pefile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "e0_index"))
from dereloc import dereloc  # noqa: E402
from dereloc_validation import KEY, PAGE, e1_module_pairs, load_index, page_pairs, read_module  # noqa: E402

EXEC, WRITE = 0x20000000, 0x80000000
DIR_IAT = 12


def layout(image):
    pe = pefile.PE(data=image[:PAGE], fast_load=True)
    sections = [(s.VirtualAddress, max(s.Misc_VirtualSize, s.SizeOfRawData), s.Name.rstrip(b"\0").decode("latin-1"),
                 s.Characteristics) for s in pe.sections]
    iat = pe.OPTIONAL_HEADER.DATA_DIRECTORY[DIR_IAT] if len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > DIR_IAT else None
    return sections, ((iat.VirtualAddress, iat.Size) if iat and iat.Size else (0, 0))


def job(args):
    corpus, arch_dir, zip_a, zip_b, pages = args
    try:
        img_a, base_a = read_module(corpus, zip_a)
        img_b, base_b = read_module(corpus, zip_b)
        sections, (iat_rva, iat_size) = layout(img_a)
        der_a, _ = dereloc(img_a, base_a, "sum-best", arch_dir)
        der_b, _ = dereloc(img_b, base_b, "sum-best", arch_dir)
    except Exception as exc:  # noqa: BLE001 - recorded per module
        return [{"zip": zip_a, "page_index": p, "error": repr(exc)} for p in pages]
    rows = []
    a = np.frombuffer(der_a, dtype=np.uint8)
    b = np.frombuffer(der_b, dtype=np.uint8)
    for p in pages:
        lo, hi = p * PAGE, (p + 1) * PAGE
        diff = np.flatnonzero(a[lo:hi] != b[lo:hi]) + lo
        section = next(((n, c) for va, size, n, c in sections if va <= lo < va + size), ("(header)" if lo == 0 else "(none)", 0))
        in_iat = int(((diff >= iat_rva) & (diff < iat_rva + iat_size)).sum()) if iat_size else 0
        rows.append({"zip": zip_a, "page_index": p, "error": "", "differing_bytes": len(diff), "iat_bytes": in_iat,
                     "section": section[0], "executable": bool(section[1] & EXEC), "writable": bool(section[1] & WRITE)})
    return rows


def main():
    e0_sum, corpus, out = sys.argv[1:4]
    workers = int(sys.argv[4]) if len(sys.argv) > 4 else os.cpu_count()
    os.makedirs(out, exist_ok=True)
    idx = load_index(e0_sum, ["zip", "arch_dir", "os_dir", "module", "page_index", "sha256"])
    mods = e1_module_pairs(idx)
    pairs = page_pairs(mods, idx, ["sha256"])
    residual = pairs[pairs.sha256_a != pairs.sha256_b]
    print(f"residual page pairs: {len(residual)} in {residual[KEY].drop_duplicates().shape[0]} modules", flush=True)
    jobs = [(corpus, g.arch_dir.iloc[0], a, b, sorted(g.page_index.tolist()))
            for (a, b), g in residual.groupby(["zip_std", "zip_dc"])]
    rows = []
    with Pool(workers) as pool:
        for part in pool.imap_unordered(job, jobs):
            rows.extend(part)
    table = pd.DataFrame(rows).merge(residual[["zip_std", "page_index", "arch_dir"]].rename(columns={"zip_std": "zip"}),
                                     on=["zip", "page_index"])
    table.to_csv(os.path.join(out, "dereloc_residual_pages.csv"), index=False)
    ok = table[table.error == ""]
    print(f"errors: {int((table.error != '').sum())}", flush=True)
    kind = np.select([ok.executable.astype(bool).to_numpy(), ok.writable.astype(bool).to_numpy()],
                     ["executable", "writable data"], "read-only data")
    ok = ok.assign(kind=kind, iat_only=(ok.iat_bytes == ok.differing_bytes) & (ok.differing_bytes > 0))
    rows = []
    for arch, g in list(ok.groupby("arch_dir")) + [("all", ok)]:
        for k, h in list(g.groupby("kind")) + [("all", g)]:
            rows.append({"architecture": arch, "kind": k, "page_pairs": len(h), "share_%": 100 * len(h) / len(g),
                         "median_differing_bytes": h.differing_bytes.median(),
                         "iat_only_%": 100 * h.iat_only.mean(), "any_iat_%": 100 * (h.iat_bytes > 0).mean()})
    summary = pd.DataFrame(rows)
    summary.to_csv(os.path.join(out, "dereloc_residual_summary.csv"), index=False)
    print(summary.to_string(index=False, float_format=lambda x: f"{x:.1f}"), flush=True)
    print(ok.section.value_counts().head(12).to_string(), flush=True)


if __name__ == "__main__":
    main()
