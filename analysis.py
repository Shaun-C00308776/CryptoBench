"""
CryptoBench Analysis
Reads raw.csv and creates:
- CSV summary tables
- Markdown summary tables
- 8 individual graphs

Usage:
    python analyse.py results/run-1 "School PC"
    python analyse.py results/run-2 "Personal Laptop"

Results are saved inside:
    results/run-1/analysis/
"""

import csv
import math
import os
import statistics
import sys
from collections import defaultdict

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt


# Algorithms from the CryptoBench assignment

KEM_ALGORITHMS = [
    "RSA-OAEP-3072",
    "RSA-OAEP-7680",
    "ECDH-P-256",
    "ECDH-P-384",
    "ECDH-P-521",
    "X25519",
    "ML-KEM-768",
    "ML-KEM-1024",
]

SIGNATURE_ALGORITHMS = [
    "RSA-PSS-3072",
    "RSA-PSS-7680",
    "ECDSA-P-256",
    "ECDSA-P-384",
    "ECDSA-P-521",
    "Ed25519",
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
]

AEAD_ALGORITHMS = [
    "AES-128-GCM",
    "AES-256-GCM",
    "ChaCha20-Poly1305",
    "AES-256-GCM-SIV",
]

AEAD_LENGTHS = [64, 1024, 16384, 1048576]

KEM_OPS = ["keygen", "encapsulate", "decapsulate"]
SIGNATURE_OPS = ["keygen", "sign", "verify"]
AEAD_OPS = ["encrypt", "decrypt"]


def sig(value, n=3):
    """Format a number to a chosen number of significant figures."""

    if value == 0:
        return "0"

    digits = n - int(math.floor(math.log10(abs(value)))) - 1
    rounded = round(value, digits)

    if digits <= 0:
        return str(int(rounded))

    return f"{rounded:.{digits}f}"


def load(path):
    """Read benchmark results from raw.csv."""

    data = defaultdict(dict)

    with open(path, newline="", encoding="utf-8") as file:
        reader = csv.DictReader(file)

        required_columns = {
            "part",
            "algorithm",
            "operation",
            "message_bytes",
            "run",
            "nanoseconds",
        }

        if not required_columns.issubset(reader.fieldnames or []):
            raise ValueError(
                "raw.csv does not contain all required columns."
            )

        for row in reader:
            key = (
                row["part"],
                row["algorithm"],
                row["operation"],
                int(row["message_bytes"]),
            )

            data[key][int(row["run"])] = int(row["nanoseconds"])

    return data


def summarise(data):
    """
    Calculate median, IQR, Q1 and Q3.

    Run 0 is ignored because it is the warm-up.
    Results are converted from nanoseconds to milliseconds.
    """

    stats = {}

    for key, runs in data.items():

        values = [
            ns
            for run, ns in sorted(runs.items())
            if run != 0
        ]

        expected = (
            20
            if key[2] == "keygen" and key[1].startswith("RSA-")
            else 100
        )

        if len(values) != expected:
            print(
                f"WARNING: {key} has {len(values)} measured runs. "
                f"Expected {expected}."
            )

        if len(values) < 2:
            print(f"WARNING: Not enough data for {key}.")
            continue

        q1, _, q3 = statistics.quantiles(values, n=4)

        median = statistics.median(values)
        iqr = q3 - q1

        stats[key] = (
            median / 1e6,
            iqr / 1e6,
            q1 / 1e6,
            q3 / 1e6,
        )

    return stats


def write_table(path_base, header, rows):
    """Write a CSV table and a Markdown table."""

    csv_path = path_base + ".csv"
    md_path = path_base + ".md"

    with open(csv_path, "w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(header)
        writer.writerows(rows)

    with open(md_path, "w", encoding="utf-8") as file:

        file.write("| " + " | ".join(header) + " |\n")
        file.write("|" + "|".join(["---"] * len(header)) + "|\n")

        for row in rows:
            file.write("| " + " | ".join(row) + " |\n")

    print(f"\nCreated: {csv_path}")
    print(f"Created: {md_path}")


def operation_table_and_plots(
    stats,
    part,
    algorithms,
    operations,
    out_dir,
    name,
    label,
):
    """Create a summary table and a separate graph for each operation."""

    header = ["Algorithm"]

    for operation in operations:
        header += [
            f"{operation} median (ms)",
            f"{operation} IQR (ms)",
        ]

    rows = []

    # Build the summary table.

    for algorithm in algorithms:

        row = [algorithm]
        found_data = False

        for operation in operations:

            key = (part, algorithm, operation, 0)

            if key in stats:
                median, iqr, q1, q3 = stats[key]

                row += [sig(median), sig(iqr)]
                found_data = True

            else:
                row += ["N/A", "N/A"]

        if found_data:
            rows.append(row)

    write_table(
        os.path.join(out_dir, f"{name}_table"),
        header,
        rows,
    )

    # Create one graph for each operation.

    for operation in operations:

        present = []
        medians = []
        lower_errors = []
        upper_errors = []

        for algorithm in algorithms:

            key = (part, algorithm, operation, 0)

            if key not in stats:
                continue

            median, iqr, q1, q3 = stats[key]

            present.append(algorithm)
            medians.append(median)

            lower_errors.append(median - q1)
            upper_errors.append(q3 - median)

        if not present:
            print(f"No data available for {name} {operation}.")
            continue

        fig, ax = plt.subplots(figsize=(11, 5))

        x_positions = range(len(present))

        ax.bar(
            x_positions,
            medians,
            yerr=[lower_errors, upper_errors],
            capsize=4,
        )

        ax.set_yscale("log")
        ax.set_xticks(list(x_positions))
        ax.set_xticklabels(present, rotation=45, ha="right")

        ax.set_xlabel("Algorithm")
        ax.set_ylabel("Median time (ms)")

        ax.set_title(
            f"{name.upper()} - {operation.upper()} ({label})"
        )

        ax.grid(axis="y", which="major", alpha=0.4)

        fig.tight_layout()

        filename = f"{name}_{operation}.png"

        fig.savefig(
            os.path.join(out_dir, filename),
            dpi=200,
        )

        plt.close(fig)

        print(f"Created graph: {filename}")


def aead_table_and_plots(stats, out_dir, label):
    """Create the AEAD summary table and separate encrypt/decrypt graphs."""

    header = [
        "Algorithm",
        "Message length (B)",
        "encrypt median (ms)",
        "encrypt IQR (ms)",
        "decrypt median (ms)",
        "decrypt IQR (ms)",
    ]

    rows = []

    for algorithm in AEAD_ALGORITHMS:

        for length in AEAD_LENGTHS:

            encrypt_key = (
                "aead",
                algorithm,
                "encrypt",
                length,
            )

            decrypt_key = (
                "aead",
                algorithm,
                "decrypt",
                length,
            )

            if encrypt_key not in stats and decrypt_key not in stats:
                continue

            if encrypt_key in stats:
                enc_median, enc_iqr, _, _ = stats[encrypt_key]
                enc_values = [sig(enc_median), sig(enc_iqr)]
            else:
                enc_values = ["N/A", "N/A"]

            if decrypt_key in stats:
                dec_median, dec_iqr, _, _ = stats[decrypt_key]
                dec_values = [sig(dec_median), sig(dec_iqr)]
            else:
                dec_values = ["N/A", "N/A"]

            rows.append(
                [
                    algorithm,
                    str(length),
                    *enc_values,
                    *dec_values,
                ]
            )

    write_table(
        os.path.join(out_dir, "aead_table"),
        header,
        rows,
    )

    # Create separate encryption and decryption graphs.

    for operation in AEAD_OPS:

        fig, ax = plt.subplots(figsize=(9, 5))

        has_data = False

        for algorithm in AEAD_ALGORITHMS:

            lengths = []
            medians = []
            lower_errors = []
            upper_errors = []

            for length in AEAD_LENGTHS:

                key = (
                    "aead",
                    algorithm,
                    operation,
                    length,
                )

                if key not in stats:
                    continue

                median, iqr, q1, q3 = stats[key]

                lengths.append(length)
                medians.append(median)

                lower_errors.append(median - q1)
                upper_errors.append(q3 - median)

            if not lengths:
                continue

            has_data = True

            ax.errorbar(
                lengths,
                medians,
                yerr=[lower_errors, upper_errors],
                marker="o",
                capsize=3,
                label=algorithm,
            )

        if not has_data:
            plt.close(fig)
            print(f"No AEAD {operation} data available.")
            continue

        ax.set_xscale("log")
        ax.set_yscale("log")

        ax.set_xlabel("Message length (bytes)")
        ax.set_ylabel("Median time (ms)")

        ax.set_title(
            f"AEAD {operation.upper()} - {label}"
        )

        ax.grid(which="both", alpha=0.3)
        ax.legend(title="Algorithm")

        fig.tight_layout()

        filename = f"aead_{operation}.png"

        fig.savefig(
            os.path.join(out_dir, filename),
            dpi=200,
        )

        plt.close(fig)

        print(f"Created graph: {filename}")


def main():

    if len(sys.argv) not in (2, 3):
        sys.exit(
            'Usage: python analyse.py <run-directory> ["label"]'
        )

    run_dir = sys.argv[1]

    label = (
        sys.argv[2]
        if len(sys.argv) == 3
        else os.path.basename(os.path.normpath(run_dir))
    )

    raw_path = os.path.join(run_dir, "raw.csv")

    out_dir = os.path.join(run_dir, "analysis")

    if not os.path.isfile(raw_path):
        sys.exit(f"ERROR: Could not find {raw_path}")

    os.makedirs(out_dir, exist_ok=True)

    print("Loading benchmark results...")
    data = load(raw_path)

    print("Calculating statistics...")
    stats = summarise(data)

    if not stats:
        sys.exit("ERROR: No valid benchmark results were found.")

    print("\nCreating KEM tables and graphs...")

    operation_table_and_plots(
        stats,
        "kem",
        KEM_ALGORITHMS,
        KEM_OPS,
        out_dir,
        "kem",
        label,
    )

    print("\nCreating signature tables and graphs...")

    operation_table_and_plots(
        stats,
        "signature",
        SIGNATURE_ALGORITHMS,
        SIGNATURE_OPS,
        out_dir,
        "signature",
        label,
    )

    print("\nCreating AEAD tables and graphs...")

    aead_table_and_plots(
        stats,
        out_dir,
        label,
    )

    print("\nAnalysis complete!")
    print(f"All results saved in: {out_dir}")


if __name__ == "__main__":
    main()
