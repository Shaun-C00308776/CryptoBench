# CryptoBench - How to Run the Project
## 1. Open the Project
1. Open Visual Studio Code.
2. Open your `CryptoBench` project folder.
3. Open the VS Code terminal by selecting **Terminal → New Terminal**.
4. Make sure the terminal is currently inside the main `CryptoBench` folder.

Your project folder should look similar to this:
```text
CryptoBench/
│
├── my_project.py
├── analyse.py
│
└── results/
```

## 2. Install the Required Libraries
Before running the project, install the required Python libraries.
Run the following commands in the terminal:
```bash
python -m pip install --upgrade pip
python -m pip install "cryptography>=50.0.0" matplotlib
```
Check that the libraries installed correctly:
```bash
python -c "import cryptography, matplotlib; print('Cryptography:', cryptography.__version__); print('Matplotlib:', matplotlib.__version__)"
```

## 3. Run the Benchmark Project
The benchmark script measures the performance of the cryptographic algorithms.
1. Make sure you are inside the main `CryptoBench` folder.
2. Run the following command:
```bash
python my_project.py
```
3. Allow the program to finish. This may take several minutes because it performs multiple benchmark repetitions.
4. The program will generate a CSV file containing the raw benchmark results.
The results should be saved in a folder similar to:

```text
results/
└── run-1/
    └── raw.csv
```
**Important:** Do not edit the raw CSV file, as it contains the original benchmark measurements.

## 4. Run the Analysis Script
After the benchmark has finished, use the analysis script to calculate statistics and generate graphs.

For the first environment (School PC), run:
```bash
python analyse.py results/run-1 "School PC"
```

For the second environment (Personal Laptop), run:
```bash
python analyse.py results/run-2 "Personal Laptop"
```

The analysis script will:
- Read the `raw.csv` benchmark results.
- Ignore run 0, which is the warm-up measurement.
- Calculate the median execution time.
- Calculate the interquartile range (IQR).
- Convert measurements from nanoseconds to milliseconds.
- Generate CSV and Markdown summary tables.
- Generate graphs for the different cryptographic operations.

## 6. Running the Project on a Second Computer

To collect results from a second environment:

1. Copy the CryptoBench project onto the second computer.
2. Install Python and the required libraries.
3. Run the benchmark:

```bash
python my_project.py
```

4. Make sure the second benchmark results are saved as:

```text
results/run-2/raw.csv
```

5. Run the analysis:

```bash
python analyse.py results/run-2 "Personal Laptop"
```

6. Keep both sets of results so they can be compared in the final report.

**Important:** Both environments should use the same Python and cryptography versions to make the comparison fair. Record the hardware and operating system details for each environment.

## 7. Complete Running Commands

For convenience, these are the main commands needed to run the project:

```bash
# Install dependencies
python -m pip install "cryptography>=50.0.0" matplotlib

# Run the benchmark
python my_project.py

# Analyse the first environment
python analyse.py results/run-1 "School PC"

# Analyse the second environment
python analyse.py results/run-2 "Personal Laptop"
```

**Note:** Run the benchmark before running the analysis. The analysis script requires an existing `raw.csv` file to work.
