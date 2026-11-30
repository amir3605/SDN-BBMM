# SDN-BBMM

Implementation and experimental data for **SDN-BBMM: A Secure Software-Defined Broadcast Management Architecture for BACnet/IP Building Automation Networks**.

The associated manuscript is not yet published. Citation details will be updated when available.

The repository contains the proposed BACnet-aware Ryu controller (B3), the traditional BBMD (B1), the traditional SDN baseline (B2), Mininet experiment code, scenario policies, endpoint loggers, and the raw sender, receiver and controller measurements for the reported batch. Analysis scripts and aggregated reports are not included.

## Contents

- `sdn_controller/`: B3 base controller and BACnet BBMM modules.
- `traditional-BBMD/`: B1 BBMD implementation.
- `traditional.SDN/`: B2 controller implementation.
- `mininet_lab/`: Mininet runner, resource monitor and optional dashboard.
- `senario/`: traffic generator and eight scenario-specific `policy.yaml` files. The original directory spelling is retained because the runner refers to it.
- `resiver/`: BACnet endpoint logger, retaining its original directory spelling.
- `results/S01/B1/repetition_01/` and analogous directories: raw data for each architecture, scenario and repetition.

## Experimental dataset

Batch: `20261118T082114871748Z-main`; eight scenarios, three architectures, five repetitions, and 120 completed runs. Each run was configured for 100 seconds of traffic following a 5-second start delay. Each result directory retains the original run ID in its filenames and `manifest.json`.

Four B3 runs, S05–S08 of nominal repetition 3, initially failed during setup and were repeated later. The replacement measurements are included. These runs were not contemporaneous with their nominally paired B1/B2 runs; use caution with paired comparisons. The failed attempts and earlier analysis reports are not included.

The `controller_snapshot/` directories preserve the relevant B3 source files and policy copied for each B3 run, rather than asserting that the top-level implementation is an exact snapshot of every component at the original execution time. The top-level Mininet runner was adapted for this release: automatic calls to analysis and report-generation scripts were removed. The copied event CSVs, summaries, run manifests and per-scenario policies were not modified. Original absolute paths, if any, refer to the experiment host and may not exist on another machine.

## Running a new experiment

Use Linux with Mininet and Open vSwitch, and install the compatible Ryu environment described in `ENVIRONMENT.md`. The runner expects the Ryu executable at `venv_native/bin/ryu-manager` and runs Mininet with `/usr/bin/python3`. For example, after setting up those prerequisites:

```bash
sudo /usr/bin/python3 mininet_lab/run_experiment.py \
  --architectures B1 B2 B3 --scenarios 1-8 \
  --duration 100 --delay 5 --repetitions 5 --no-ui
```

This creates new run folders under `mininet_runs/` and records their batch status. It does not regenerate the paper's original measurements or create aggregated reports. A new run can produce different timing and delivery observations. Avoid running this on a machine where Mininet/Open vSwitch resources conflict with other experiments.

The B1 BAS endpoint observes local broadcast on the BBMD subnet; AHU and Lighting follow the remote BBMD path. The three topologies and forwarding paths differ. Mininet nodes share the host clock and resources. Packet-in handler timing is separately instrumented for B3; process CPU/RSS cover B1's BBMD or B2/B3's Ryu process, not all host resources. Identical S05 packets cannot be individually matched; use the separately identified probes for delay analysis.

See `DATA_DICTIONARY.md` and `ENVIRONMENT.md`.

## Licenses

The source code, configuration files and project documentation are licensed under the MIT License; see `LICENSE`. The experimental measurements and associated metadata in `results/` are licensed under CC BY 4.0; see `LICENSE-DATA.md`. Source code and configuration files in `controller_snapshot/` remain under the MIT License. Third-party dependencies are subject to their own licenses.
