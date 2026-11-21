# Human gates

Claude Code checks this file at the start of every session. A person ticks a gate and writes the date and evidence.

| Gate | Needed for | Status | Date | Evidence / where |
| --- | --- | --- | --- | --- |
| G1 Arwa settles the 7 disagreements, the 3 Unsure types, D-2, the catalogue issues, and reviews the 44 v2 types | final gold for S1 and v2 | open | | |
| G2 Arwa + a second annotator fill in `SX_blind_annotation.csv` independently | final gold for SX | open | | |
| G3 S3 written (40-60 types) by someone who has not seen the catalogue | generalisation claim | open | | |
| G4 Thresholds filled in `eval/prereg.json` and committed | any held-out run | open | | |
| G5 Real JEV server up (`curl --fail $JEV_URL/../health`) | X2, X3, X4, X7 | open | | |

## Questions waiting for a person

Claude Code adds a row whenever it stops to ask.

| Opened | Question | Blocks | Answer |
| --- | --- | --- | --- |

## Catalogue issues for Arwa (found while building v2)

- `implantable-device-identity`: labelled *recoverable*, but its rationale says the serial "cannot be changed".
- `physiological-alarm`, `drug-library-update`: their rationales hold review notes about the mode; move these notes to a review log.
- `genomic-sequence-upload`: data class *imaging*; it is a bulk upload.
- Class names `wearable` / `wearable-ecg` / `wearable-cgm` are inconsistent; `pulse-oximeter` sends a permanent waveform and spot checks.
- `indicative_rate` / `indicative_bytes` are null everywhere (the device catalogue has records/s).
- `drug-library-update` "integrity matters more than secrecy" is outside the confidentiality-only threat model.
