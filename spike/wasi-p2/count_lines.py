#!/usr/bin/env python3
"""Count deploy, validation, and shim lines on this checkout.

A line is code when, after stripping, it is non-empty and does not start
with //. Doc comments count as comments. The split is the first line that
is exactly #[cfg(test)].
"""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

FILES = [
    "src/teevm/src/guest/mod.rs",
    "src/teevm/src/guest/wasi.rs",
    "src/teevm/src/guest/shim.rs",
    "src/teevm/src/guest/transform.rs",
    "src/teevm/src/guest/chacha_link.rs",
    "src/teevm/src/guest/chacha_layout.rs",
    "src/teevm/src/program_canister.rs",
    "src/teevm/build.rs",
    "src/guest-chacha/src/lib.rs",
]


def kind(line: str) -> str:
    text = line.strip()
    if text == "":
        return "blank"
    if text.startswith("//"):
        return "comment"
    return "code"


def split_test(text: str) -> tuple[list[str], list[str]]:
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if line == "#[cfg(test)]":
            return lines[:index], lines[index:]
    return lines, []


def tally(lines: list[str]) -> dict[str, int]:
    counts = {"physical": len(lines), "code": 0, "comment": 0, "blank": 0}
    for line in lines:
        counts[kind(line)] += 1
    return counts


def main() -> None:
    total = {"physical": 0, "code": 0, "comment": 0, "blank": 0}
    test_total = {"physical": 0, "code": 0}
    print("file\tprod_physical\tprod_code\ttest_physical\ttest_code")
    for relative in FILES:
        prod, test = split_test((ROOT / relative).read_text())
        prod_counts = tally(prod)
        test_counts = tally(test)
        print(
            f"{relative}\t{prod_counts['physical']}\t{prod_counts['code']}\t"
            f"{test_counts['physical']}\t{test_counts['code']}"
        )
        for key in total:
            total[key] += prod_counts[key]
        test_total["physical"] += test_counts["physical"]
        test_total["code"] += test_counts["code"]
    print(
        f"TOTAL\t{total['physical']}\t{total['code']}\t"
        f"{test_total['physical']}\t{test_total['code']}"
    )
    print(
        f"production blank {total['blank']} comment {total['comment']}"
    )


if __name__ == "__main__":
    main()
