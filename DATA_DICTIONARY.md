# Raw data dictionary

Each `results/Sxx/Bx/repetition_nn/` directory is one completed run. Filenames contain the architecture, scenario and shared repetition run ID. CSV time fields ending in `_ns` use nanoseconds. Unix timestamps are wall-clock time; monotonic timestamps use the local host's monotonic clock. They must not be mixed without a defined transformation.

## Sender events

`*_sender_events.csv` records one send attempt per row. `run_id`, `scenario`, `architecture`, `stream`, `sequence` and `packet_key` identify the experiment and traffic where applicable. `send_start_unix_ns` and `send_end_unix_ns` bracket the socket send; corresponding monotonic columns record the local monotonic clock. Source and destination IP/port, payload length, hexadecimal payload, local status and error fields record the attempt. A successful local send does not by itself establish network delivery.

## Receiver events

`*_receiver_events.csv` records receiver events, including `event_type` and `rx_timestamp_unix_ns`. The `role` identifies BAS, AHU or Lighting; sender and destination fields record packet addressing when available. `bvll_function`, `service_choice`, stream, sequence, packet key, type and payload fields describe decoded information where available. Empty fields are unavailable, not zero. Classify IP delivery type from the recorded destination IP; a BACnet BVLL function alone does not determine IP unicast versus broadcast.

## Controller measurements

`controller_packet_timing.csv`, present for B3, records handler start wall-clock and monotonic timestamps, end monotonic timestamp, `elapsed_ns`, UDP payload SHA-256 and outcome. The measured wall interval includes time spent inside the handler, including scheduling and in-handler logging; it is not identical to full end-to-end delay.

`controller_resources.csv` contains approximately one-second samples of a single monitored process: Unix and monotonic timestamps, PID, CPU percentage relative to one logical CPU, and resident set size in bytes. B1 monitors BBMD and B2/B3 monitor the Ryu process. These samples do not represent whole-system usage.

## Metadata and limitations

`manifest.json` records run configuration and scenario policy hash. `scenario_policy.yaml` is a copy of the scenario policy. `*_sender_summary.json` and `*_receiver_summary.json` are original per-run logger summaries, not cross-run reports. For B3, `controller_snapshot/` contains selected controller source and the run's active `bbmm/policy.yaml`.

S05 contains 1,950 identical messages and 50 identifiable probes per run. Identical messages cannot be individually matched to their send timestamps. End-to-end delay and delay variation are unavailable for packets not observed or not uniquely matchable. The sources, destinations and 10.10.x.x addresses describe the experimental virtual network.
