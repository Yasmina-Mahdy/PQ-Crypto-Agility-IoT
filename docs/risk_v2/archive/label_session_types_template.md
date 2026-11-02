# Label the session types: PQ or Classical

**Who fills this in:** a person on the team or the professor. Not Claude, and not the old risk formula.
**Why:** these labels are the answer key. We test the old method and Jev against them. If the key is copied from the old registry, the old method scores 100% and the comparison is worthless.

## How to label
For each session type, decide: *if a recorder captured this traffic today and a quantum computer decrypted it in the future, would that matter enough to pay for PQ?*

- **PQ** = it matters. The data must stay secret for many years, or it is hard to undo once disclosed.
- **Classical** = it doesn't matter. The data is worthless soon, or not sensitive, or easily replaced.
- **Unsure** = write `Unsure`. That is a valid answer and it is useful to us.

Decide from the name, description, device and fields only. **Please don't open the old registry's horizon, reversibility or rationale** while labelling, because that would copy its answer. (Those are kept in `medical_catalogue.json` for the comparison later.)

Assumptions for everyone: quantum computer in about **15 years**, safety margin **5 years**. So data that must stay secret **more than about 10 years** is PQ.

## Columns
- **Label**: `PQ`, `Classical` or `Unsure`.
- **Kind** (optional but valuable): which of these best describes the data: `status` / `settings` / `statistics` / `staff` / `billing` / `patient-measurements` / `patient-records` / `patient-identity-location`.
- **Identifies a patient?** (optional): `yes` / `no`.
- **Why** (one line): this goes into the thesis.

The **Device / fields / department** columns are **my draft** of what the gateway would tell Jev, because the registry has no field lists. Please correct them if they are wrong. Jev only sees those, so they matter.

| # | Session type | What it is | Direction | Device (draft) | Fields (draft) | Dept (draft) | Label | Kind | Identifies a patient? | Why |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | `ecg-waveform-stream` | ECG waveform stream | device sends | bedside_monitor | ecg_samples, lead_id, patient_id, timestamp | ICU | PQ | patient-measurements | yes | Patient-linked cardiac data; health data stays sensitive for decades |
| 2 | `ppg-pleth-waveform` | PPG/plethysmography waveform | device sends | bedside_monitor | ppg_samples, patient_id, timestamp | ICU | PQ | patient-measurements | yes | Patient-linked physiological data; long-lived health information |
| 3 | `arterial-pressure-waveform` | Arterial pressure waveform | device sends | bedside_monitor | pressure_samples, patient_id, timestamp | ICU | PQ | patient-measurements | yes | Patient-linked haemodynamic data; long-lived health information |
| 4 | `ventilator-waveforms` | Ventilator waveforms | device sends | ventilator | flow_samples, pressure_samples, patient_id, timestamp | ICU | PQ | patient-measurements | yes | Patient-linked respiratory data; long-lived health information |
| 5 | `patient-vitals-numerics` | Patient vitals numerics | device sends | bedside_monitor | heart_rate, spo2, blood_pressure, patient_id | ICU | PQ | patient-measurements | yes | Patient-linked vitals; health data outlives the 10-year threshold |
| 6 | `cgm-glucose-stream` | Continuous glucose stream | device sends | wearable_cgm | glucose_value, patient_id, timestamp | Endocrinology | PQ | patient-measurements | yes | Glucose history reveals diabetes status; lifelong sensitivity |
| 7 | `spot-check-reading` | Spot-check reading | device sends | pulse_oximeter | spo2, pulse, patient_id, timestamp | Ward | PQ | patient-measurements | yes | Small reading but tied to patient_id; becomes part of the health record |
| 8 | `infusion-pump-status` | Infusion pump status | device sends | infusion_pump | drug_name, rate, volume_infused, patient_id | Oncology | PQ | patient-records | yes | Drug name plus patient reveals diagnosis (oncology); lifelong |
| 9 | `medication-administration-event` | Medication administration event | device sends | dispensing_cabinet | drug_name, dose, patient_id, nurse_id, timestamp | Pharmacy | PQ | patient-records | yes | Drug, dose and patient reveal treatment history; lifelong |
| 10 | `imaging-upload` | Imaging upload | device sends | imaging_modality | dicom_image, patient_id, study_id | Radiology | PQ | patient-records | yes | Medical images are permanent, identifying and irreversible once disclosed |
| 11 | `diagnostic-result` | Diagnostic result | device sends | lab_analyzer | test_name, result_value, patient_id | Laboratory | PQ | patient-records | yes | Lab results are permanent patient records |
| 12 | `patient-location` | Patient location | device sends | rtls_tag | patient_id, room, timestamp | Emergency | Unsure | patient-identity-location | yes | Location is only sensitive short-term, but ER presence is itself health-revealing; policy call |
| 13 | `audit-log-upload` | Audit log upload | device sends | log_forwarder | user_id, action, patient_id, timestamp | IT | PQ | patient-records | yes | Who accessed which patient's record reveals care relationships; kept for years |
| 14 | `firmware-image-download` | Firmware image download | server sends to device | patient_monitor | firmware_image, version, checksum | Biomedical Engineering | Classical | status | no | Not secret; integrity matters, confidentiality does not |
| 15 | `physiological-alarm` | Physiological alarm | device sends | bedside_monitor | alarm_type, heart_rate, patient_id | ICU | PQ | patient-measurements | yes | Alarm type and heart rate tied to patient_id; health data |
| 16 | `drug-library-update` | Drug library update | server sends to device | infusion_pump | drug_names, dose_limits, library_version | Pharmacy | Classical | settings | no | Dose limits are non-patient configuration, low value to an attacker later |
| 17 | `device-config` | Device configuration | either direction | ventilator | screen_brightness, alarm_volume, language | ICU | Classical | settings | no | Brightness, volume, language: no sensitivity |
| 18 | `battery-sensor-diagnostics` | Battery and sensor diagnostics | device sends | bedside_monitor | battery_level, sensor_status, uptime | ICU | Classical | status | no | Device health only |
| 19 | `qc-calibration-result` | QC calibration result | device sends | lab_analyzer | reagent_lot, calibration_offset, qc_status | Laboratory | Classical | statistics | no | Reagent/calibration data, no patient link, loses value quickly |
| 20 | `device-registration` | Device registration | device sends | infusion_pump | device_id, model, firmware_version | Oncology | Classical | status | no | Public-ish device identifiers |
| 21 | `device-heartbeat` | Device heartbeat | device sends | bedside_monitor | uptime, link_status, battery_level | ICU | Classical | status | no | Liveness only |
| 22 | `time-sync` | Time synchronisation | either direction | bedside_monitor | clock_offset, timestamp | ICU | Classical | status | no | Clock offset only |
| 23 | `capability-query` | Capability query | device sends | infusion_pump | supported_features, protocol_version | Oncology | Classical | status | no | Protocol feature list, not secret |
| 24 | `ambient-environment-reading` | Ambient environment reading | device sends | room_sensor | temperature, humidity | Ward | Classical | statistics | no | Room temperature/humidity, no patient link |
| 25 | `infection-contact-proximity` | Infection-control contact proximity | device sends | rtls_tag | tag_id, nearby_tag_ids, patient_id, timestamp | Ward | Unsure | patient-identity-location | yes | Contact graph reveals infection exposure and who was near whom; sensitivity horizon is a policy question |
| 26 | `equipment-asset-scan` | Equipment asset scan | device sends | asset_tag | asset_tag_id, room, timestamp | Facilities | Classical | status | no | Asset location, no patient link, short-lived |
| 27 | `cold-chain-temperature-log` | Cold-chain temperature log | device sends | fridge_sensor | fridge_id, temperature, timestamp | Pharmacy | Classical | statistics | no | Fridge temperature, no patient link, low value later |
| 28 | `implantable-device-identity` | Implantable device identity | device sends | implant_programmer | implant_serial, model, patient_id | Cardiology | PQ | patient-records | yes | Implant identity tied to a patient is permanent and also a security risk if disclosed |
| 29 | `consent-preference-update` | Consent preference update | device sends | patient_portal_kiosk | consent_choices, patient_id, timestamp | Outpatient | Unsure | patient-records | yes | Consent choices can reveal sensitive conditions or research participation; depends on content |
| 30 | `implantable-cardiac-telemetry` | Implantable cardiac telemetry | device sends | implant_monitor | heart_rhythm_events, patient_id, timestamp | Cardiology | PQ | patient-measurements | yes | Cardiac rhythm events from an implant, lifelong patient-identifying health data |
| 31 | `genomic-sequence-upload` | Genomic sequence upload | device sends | sequencer | sequence_data, sample_id, patient_id | Genetics | PQ | patient-records | yes | Genome is permanent, irreversible and affects relatives |
| 32 | `telehealth-session-audio` | Telehealth session audio | either direction | telehealth_cart | audio, patient_id, clinician_id | Outpatient | PQ | patient-records | yes | Clinical conversation audio identifies patient and content; permanent |

## When you're done
1. Save this file and send it back to me.
2. Tell me which old-method threshold to compare against: **25** (your config files) or **40** (the code default).
3. I'll run Jev on every row, work out the old method's decision from the registry, and give you a table: your label | old method | Jev. Mistakes are split into "patient data left exposed" (the dangerous kind) and "PQ when not needed".

Tip: label all 30 first without discussing, then compare notes with a teammate. Where two people disagree, that row is a policy question, and the thesis should say so.
