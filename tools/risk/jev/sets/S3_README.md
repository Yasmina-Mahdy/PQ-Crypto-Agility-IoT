# S3: new devices (to be written by a person who has NOT seen the catalogue)

Claude must not write this set. Fill `s3_template.csv` with 30 to 50 stream types for device types that are NOT among the 32 catalogue types.

Columns: `id`, `device`, `data_type`, `fields` (separated by `|`), `department`, `data_class` (waveform, numeric, event, spot-reading, imaging, config, firmware, telemetry, log), `device_class`, `initiator` (device, server, either), `labeller_a`, `labeller_b` (each `PQ`, `Classical` or `Unsure`, written independently from the rubric before any candidate is run), `hard_case` (see below), `note`.

Required hard cases (mark them in `hard_case`): no explicit patient identifier; vendor-style names (`x1`, `PID_3`); abbreviations; one non-English set; misleading names; and at least 10 rows that should be Classical.

Then compute Cohen's kappa between the two labellers (`python3 kappa.py sets/s3_filled.csv`) and report it.
