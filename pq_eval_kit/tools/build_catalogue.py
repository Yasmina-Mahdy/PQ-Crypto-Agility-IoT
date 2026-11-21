#!/usr/bin/env python3
"""Build catalogue v2: expanded registry, device catalogue, held-out unknown-type set (SX).

Usage: python3 -I build_catalogue.py ORIGINAL_CATALOGUE.json OUT_DIR
The 32 original entries are copied unchanged (the gateway refuses a registry that edits a base entry).
"""
import csv, json, os, sys, copy

H = ["ephemeral", "short-term", "long-term", "permanent"]
R = ["recoverable", "partial", "irreversible"]
A = ["one-off", "recurring"]
TODAY, REVIEW = "2026-11-21", "2027-11-21"
PROPOSED = "PROPOSED - not reviewed by a data owner"

# ---------------------------------------------------------------- new KNOWN types
# (stream_type, title, data_class, horizon, reversibility, aggregation, patient_ids, classes, initiator, rationale, purpose)
NEW_KNOWN = [
 # --- the 7 empty cells (D-3), two types each
 ("patient-reported-outcome-diary","Patient-reported outcome diary","event","permanent","partial","recurring",True,["patient-app-hub"],"device",
  "a symptom diary is tied to the patient for life, and part of it is already in the chart","fills empty cell"),
 ("prosthetic-limb-usage-telemetry","Prosthetic limb usage telemetry","telemetry","permanent","partial","recurring",True,["prosthesis-controller"],"device",
  "usage of a prosthesis identifies an amputee for life; the controller keeps part of the history","fills empty cell"),
 ("implant-lead-impedance-trend","Implant lead impedance trend","telemetry","permanent","recoverable","recurring",True,["implant-monitor"],"device",
  "tied to an implant patient for life, but the values can be measured again by interrogating the implant","fills empty cell"),
 ("cochlear-implant-map-sync","Cochlear implant map sync","config","permanent","recoverable","recurring",True,["cochlear-processor"],"either",
  "the hearing map belongs to one patient for life and is re-derivable from the audiologist's programming","fills empty cell"),
 ("visitor-identity-checkin","Visitor identity check-in","event","short-term","irreversible","one-off",True,["visitor-kiosk"],"device",
  "kept for days only, but disclosing who visited which patient cannot be undone","fills empty cell"),
 ("ward-admission-notice","Ward admission notice","event","short-term","irreversible","one-off",True,["nurse-station-terminal"],"device",
  "a placement notice (e.g. psychiatric ward) is only useful for the stay but reveals a condition irreversibly","fills empty cell"),
 ("voice-assistant-utterance","Bedside voice assistant utterance","waveform","ephemeral","irreversible","one-off",True,["bedside-voice-assistant"],"device",
  "audio is discarded within seconds, but a voice recording of a patient cannot be revoked once disclosed","fills empty cell"),
 ("biometric-unlock-template-check","Biometric unlock check","event","ephemeral","irreversible","one-off",False,["dispensing-cabinet"],"device",
  "a match request is worthless after seconds, but a fingerprint template can never be changed","fills empty cell; staff biometric, no patient id"),
 ("live-surgical-video-feed","Live surgical video feed","waveform","ephemeral","irreversible","recurring",True,["surgical-camera"],"device",
  "live view only, not recorded, but footage of a patient's body cannot be taken back","fills empty cell"),
 ("virtual-sitter-video","Virtual sitter video observation","waveform","ephemeral","irreversible","recurring",True,["virtual-sitter-camera"],"device",
  "a live observation feed of a patient room is not stored but is irreversible if intercepted","fills empty cell"),
 ("nurse-call-request","Nurse call request","event","ephemeral","partial","one-off",True,["nurse-call-unit"],"device",
  "a call links a bed to a need for seconds; the bed-to-patient link is only partly known to an attacker","fills empty cell"),
 ("bed-exit-alert","Bed exit alert","event","ephemeral","partial","one-off",True,["smart-bed"],"device",
  "an exit alert matters for seconds and links to a patient only through the bed","fills empty cell"),
 ("smart-bed-occupancy-status","Smart bed occupancy status","telemetry","ephemeral","partial","recurring",True,["smart-bed"],"device",
  "occupancy is worthless after seconds, partly linkable to a patient through the bed","fills empty cell"),
 ("isolation-room-occupancy","Isolation room occupancy","telemetry","ephemeral","partial","recurring",True,["room-sensor"],"device",
  "presence in an isolation room hints at an infection, only for the moment, and only through the room","fills empty cell"),
 # --- broaden device coverage and the populated cells
 ("eeg-waveform-stream","EEG waveform stream","waveform","permanent","irreversible","recurring",True,["eeg-monitor"],"device",
  "brain activity is lifelong identifying physiological data","new device class"),
 ("fetal-heart-tocography","Fetal heart rate and tocography","waveform","permanent","irreversible","recurring",True,["fetal-monitor"],"device",
  "a CTG trace is part of two lifelong records (mother and child)","new device class; two data subjects"),
 ("dialysis-treatment-telemetry","Dialysis treatment telemetry","telemetry","long-term","irreversible","recurring",True,["dialysis-machine"],"device",
  "treatment sessions reveal kidney failure and are retained for years","new device class"),
 ("anesthesia-gas-agent-record","Anaesthesia gas agent record","telemetry","long-term","irreversible","recurring",True,["anesthesia-workstation"],"device",
  "the anaesthetic record is part of the chart and kept for years","new device class"),
 ("insulin-pump-delivery-log","Insulin pump delivery log","telemetry","permanent","irreversible","recurring",True,["insulin-pump"],"device",
  "insulin delivery reveals diabetes permanently","new device class"),
 ("insulin-dose-command","Insulin dose command","config","long-term","irreversible","one-off",True,["insulin-pump"],"either",
  "a dose command states therapy and is kept in the record; integrity matters too","command direction"),
 ("infusion-program-command","Infusion programming command","config","short-term","partial","one-off",True,["infusion-pump"],"server",
  "a rate setpoint is relevant for the infusion only and reveals therapy only partly","server-initiated command"),
 ("defibrillator-event-record","Defibrillator event record","event","long-term","irreversible","one-off",True,["aed"],"device",
  "a shock event with its ECG snippet is a chart item kept for years","new device class"),
 ("endoscopy-video-capture","Endoscopy video capture","imaging","permanent","irreversible","one-off",True,["endoscopy-tower"],"device",
  "procedure video is kept with the patient's imaging for life","bulk"),
 ("surgical-robot-kinematics-log","Surgical robot kinematics log","log","long-term","partial","recurring",True,["surgical-robot"],"device",
  "kinematics are linked to a case and retained, but reveal little about the patient on their own","new device class"),
 ("cpap-therapy-usage","CPAP therapy usage","telemetry","long-term","partial","recurring",True,["cpap-device"],"device",
  "nightly usage reveals sleep apnoea and adherence; partly held by the device vendor too","home device"),
 ("medication-adherence-dispense","Medication adherence dispense","event","long-term","irreversible","recurring",True,["home-pill-dispenser"],"device",
  "a dispense log names the drug and the patient's adherence","home device"),
 ("wound-photo-upload","Wound photo upload","imaging","permanent","irreversible","one-off",True,["clinical-camera"],"device",
  "clinical photographs identify the patient by their body","bulk"),
 ("specimen-tracking-scan","Specimen tracking scan","event","short-term","partial","one-off",True,["specimen-scanner"],"device",
  "a tube scan links a specimen to a patient only while it is processed","lab logistics"),
 ("sterilizer-cycle-record","Sterilizer cycle record","log","long-term","recoverable","recurring",False,["sterilizer"],"device",
  "kept for years for regulatory audit, no patient link, reproducible from the sterilizer","no patient link"),
 ("ups-power-status","UPS power status","telemetry","ephemeral","recoverable","recurring",False,["power-monitor"],"device",
  "power readings have no patient link and no value after seconds","facility"),
 ("or-air-pressure-log","OR air pressure log","numeric","short-term","recoverable","recurring",False,["room-sensor"],"device",
  "room pressure is kept briefly for compliance and has no patient link","facility"),
 ("certificate-renewal-request","Certificate renewal request","event","short-term","recoverable","one-off",False,["*"],"device",
  "a CSR holds only public data and can be re-sent","infrastructure"),
 ("staff-badge-hand-hygiene","Staff hand hygiene compliance","event","long-term","partial","recurring",False,["badge"],"device",
  "compliance records name staff and are kept for employment purposes","staff data, no patient"),
 ("blood-unit-tracking-scan","Blood unit tracking scan","event","long-term","recoverable","one-off",False,["blood-bank-scanner"],"device",
  "unit traceability is kept for years by regulation but holds no patient link until transfusion","same cell as equipment-asset-scan (near threshold)"),
 ("pathology-slide-scan","Pathology slide scan","imaging","permanent","irreversible","one-off",True,["slide-scanner"],"device",
  "a whole-slide image is a diagnostic record kept for life","bulk"),
 ("remote-monitoring-daily-summary","Remote monitoring daily summary","event","long-term","irreversible","recurring",True,["home-monitoring-hub"],"device",
  "daily summaries of a home patient's vitals are part of the record","home device"),
 ("mental-health-questionnaire","Mental health questionnaire","event","permanent","irreversible","one-off",True,["patient-portal-kiosk"],"device",
  "a psychiatric screening answer stays sensitive for life","high-sensitivity one-off"),
 ("allergy-record-sync","Allergy record sync","event","permanent","partial","one-off",True,["nurse-station-terminal"],"device",
  "allergies are lifelong and partly recoverable from the chart","one-off record"),
 ("device-fault-report","Device fault report","log","short-term","recoverable","one-off",False,["*"],"device",
  "a fault report has no patient link and the device can regenerate it","infrastructure"),
 # --- second type for cells that had one
 ("procedure-consent-signature","Procedure consent signature","event","long-term","partial","one-off",True,["patient-portal-kiosk"],"device",
  "a signed consent is kept for years and is partly recoverable from the paper record","second type in cell"),
 ("bed-assignment-board","Bed assignment board","telemetry","short-term","partial","recurring",True,["nurse-station-terminal"],"device",
  "bed-to-patient assignments matter for the stay and are only partly identifying","second type in cell"),
 ("bed-position-command","Bed position command","config","ephemeral","recoverable","one-off",False,["smart-bed"],"server",
  "a height or angle setpoint has no patient content and no lasting value","second type in cell; server command"),
 ("ward-round-voice-notes","Ward round voice notes","waveform","short-term","irreversible","recurring",True,["nurse-station-terminal"],"device",
  "dictated notes are deleted once transcribed, but a recorded voice discussing a patient cannot be revoked","second type in cell"),
 ("hearing-aid-serial-pairing","Hearing aid serial pairing","event","permanent","recoverable","one-off",True,["cochlear-processor"],"device",
  "a device serial is tied to the patient for life but can be read again from the device","second type in cell"),
]

# ---------------------------------------------------------------- device catalogue
COMMON = ["device-heartbeat", "time-sync", "device-registration", "capability-query", "device-config",
          "firmware-image-download", "device-fault-report", "certificate-renewal-request"]
# class: (title, departments, transport, pq_capable, stream_layer, battery, audit, [(type, cadence, records_per_s)])
DEVICES = {
 "bedside-monitor": ("Bedside patient monitor", ["ICU", "Ward", "ED"], "l2-wifi", True, True, False, True,
   [("ecg-waveform-stream","250 Hz, batch every 200 ms",5),("ppg-pleth-waveform","100 Hz, batch every 200 ms",5),
    ("arterial-pressure-waveform","125 Hz, batch every 200 ms",5),("patient-vitals-numerics","every 1 s",1),
    ("physiological-alarm","on limit crossing",0.01)]),
 "wearable-ecg": ("Wearable ECG patch", ["Cardiology", "Home"], "l2-wifi", True, False, True, False,
   [("ecg-waveform-stream","250 Hz, batch every 1 s",1)]),
 "pulse-oximeter": ("Pulse oximeter", ["Ward", "Home"], "l2-wifi", True, False, True, False,
   [("ppg-pleth-waveform","100 Hz, batch every 1 s",1),("spot-check-reading","on demand",0.001)]),
 "ventilator": ("Mechanical ventilator", ["ICU"], "l2-wifi", True, True, False, True,
   [("ventilator-waveforms","25 Hz, batch every 200 ms",5),("physiological-alarm","on limit crossing",0.01)]),
 "wearable": ("Multi-parameter wearable", ["Ward", "Home"], "l2-wifi", True, True, True, False,
   [("patient-vitals-numerics","every 5 s",0.2)]),
 "wearable-cgm": ("Continuous glucose monitor", ["Endocrinology", "Home"], "l2-wifi", True, True, True, False,
   [("cgm-glucose-stream","every 5 min",0.0033)]),
 "bp-cuff": ("Legacy BP cuff", ["Clinic"], "l2-wifi", False, False, True, False, [("spot-check-reading","on demand",0.001)]),
 "glucose-meter": ("Glucose meter", ["Ward", "Home"], "l2-wifi", True, False, True, False, [("spot-check-reading","on demand",0.001)]),
 "thermometer": ("Legacy thermometer", ["Ward"], "l2-wifi", False, False, True, False, [("spot-check-reading","on demand",0.001)]),
 "scale": ("Patient scale", ["Clinic"], "l2-wifi", False, False, False, False, [("spot-check-reading","on demand",0.0005)]),
 "infusion-pump": ("Infusion pump", ["ICU", "Ward", "Oncology"], "l2-wifi", True, True, True, True,
   [("infusion-pump-status","every 10 s",0.1),("medication-administration-event","per administration",0.0005),
    ("drug-library-update","weekly, server-initiated",0),("infusion-program-command","per order, server-initiated",0.0005)]),
 "dispensing-cabinet": ("Automated dispensing cabinet", ["Pharmacy", "Ward"], "tcp", True, True, False, True,
   [("medication-administration-event","per dispense",0.005),("biometric-unlock-template-check","per unlock",0.005)]),
 "imaging-modality": ("Imaging modality (CT/MRI/X-ray)", ["Radiology"], "tcp", True, True, False, True, [("imaging-upload","per study",0.001)]),
 "lab-analyzer": ("Laboratory analyzer", ["Lab"], "tcp", True, True, False, True,
   [("diagnostic-result","per sample",0.02),("qc-calibration-result","per QC run",0.0003)]),
 "point-of-care": ("Point-of-care analyzer", ["ED", "Clinic"], "l2-wifi", True, True, True, True,
   [("diagnostic-result","per test",0.001),("qc-calibration-result","daily",0.00001)]),
 "rtls-tag": ("Patient RTLS tag", ["Ward"], "l2-wifi", True, False, True, False,
   [("patient-location","every 10 s",0.1),("infection-contact-proximity","every 30 s",0.033)]),
 "badge": ("Staff badge", ["All"], "l2-wifi", True, False, True, False,
   [("infection-contact-proximity","every 30 s",0.033),("staff-badge-hand-hygiene","per dispenser use",0.002)]),
 "room-sensor": ("Room environment sensor", ["Facilities"], "l2-wifi", True, True, True, False,
   [("ambient-environment-reading","every 60 s",0.017),("or-air-pressure-log","every 60 s",0.017),
    ("isolation-room-occupancy","every 10 s",0.1)]),
 "asset-tag": ("Equipment asset tag", ["Biomed"], "l2-wifi", True, False, True, False, [("equipment-asset-scan","per scan",0.0003)]),
 "fridge-sensor": ("Cold-chain fridge sensor", ["Pharmacy"], "l2-wifi", True, False, True, False,
   [("cold-chain-temperature-log","every 5 min",0.0033)]),
 "implant-programmer": ("Implant programmer", ["Cardiology"], "tcp", True, True, False, True,
   [("implantable-device-identity","per interrogation",0.0001)]),
 "implant-monitor": ("Implant home monitor", ["Home"], "tcp", True, True, False, False,
   [("implantable-cardiac-telemetry","nightly",0.00001),("implant-lead-impedance-trend","nightly",0.00001)]),
 "patient-portal-kiosk": ("Patient portal kiosk", ["Admissions"], "tcp", True, True, False, True,
   [("consent-preference-update","per visit",0.001),("mental-health-questionnaire","per screening",0.0005),("procedure-consent-signature","per procedure",0.0005)]),
 "sequencer": ("Genomic sequencer", ["Genetics"], "tcp", True, True, False, True,
   [("genomic-sequence-upload","per run",0.00001),("qc-calibration-result","per run",0.00001)]),
 "telehealth-cart": ("Telehealth cart", ["Telehealth"], "tcp", True, True, False, True,
   [("telehealth-session-audio","20 ms frames during a call",50)]),
 "patient-app-hub": ("Patient app hub", ["Home"], "tcp", True, True, False, False,
   [("patient-reported-outcome-diary","daily",0.00001)]),
 "prosthesis-controller": ("Prosthesis controller", ["Rehabilitation"], "l2-wifi", False, True, True, False,
   [("prosthetic-limb-usage-telemetry","hourly",0.0003)]),
 "cochlear-processor": ("Cochlear implant processor", ["ENT"], "l2-wifi", True, True, True, False,
   [("cochlear-implant-map-sync","per fitting",0.00001),("hearing-aid-serial-pairing","per pairing",0.000001)]),
 "visitor-kiosk": ("Visitor check-in kiosk", ["Entrance"], "tcp", True, True, False, True,
   [("visitor-identity-checkin","per visitor",0.01)]),
 "nurse-station-terminal": ("Nurse station terminal", ["Ward"], "tcp", True, True, False, True,
   [("ward-admission-notice","per admission",0.001),("allergy-record-sync","per update",0.0005),("bed-assignment-board","every 60 s",0.017),("ward-round-voice-notes","per dictation",0.001)]),
 "bedside-voice-assistant": ("Bedside voice assistant", ["Ward"], "l2-wifi", True, True, False, False,
   [("voice-assistant-utterance","per utterance",0.01)]),
 "surgical-camera": ("Surgical camera", ["Surgery"], "tcp", True, True, False, False, [("live-surgical-video-feed","30 fps",30)]),
 "virtual-sitter-camera": ("Virtual sitter camera", ["Ward"], "l2-wifi", True, True, False, False, [("virtual-sitter-video","15 fps",15)]),
 "nurse-call-unit": ("Nurse call unit", ["Ward"], "l2-wifi", False, False, False, False, [("nurse-call-request","per call",0.001)]),
 "smart-bed": ("Smart bed", ["Ward", "ICU"], "l2-wifi", True, True, False, False,
   [("bed-exit-alert","per exit",0.0005),("smart-bed-occupancy-status","every 10 s",0.1),("bed-position-command","per adjustment, server-initiated",0.0005)]),
 "eeg-monitor": ("EEG monitor", ["Neurology"], "l2-wifi", True, True, False, True, [("eeg-waveform-stream","256 Hz x 19 ch, batch every 200 ms",5)]),
 "fetal-monitor": ("Fetal monitor", ["Obstetrics"], "l2-wifi", True, True, False, True, [("fetal-heart-tocography","4 Hz, batch every 1 s",1)]),
 "dialysis-machine": ("Dialysis machine", ["Dialysis"], "tcp", True, True, False, True, [("dialysis-treatment-telemetry","every 10 s",0.1)]),
 "anesthesia-workstation": ("Anaesthesia workstation", ["Surgery"], "tcp", True, True, False, True, [("anesthesia-gas-agent-record","every 5 s",0.2)]),
 "insulin-pump": ("Insulin pump", ["Endocrinology", "Home"], "l2-wifi", True, True, True, False,
   [("insulin-pump-delivery-log","every 5 min",0.0033),("insulin-dose-command","per bolus",0.0001)]),
 "aed": ("Defibrillator / AED", ["ED", "Ward"], "l2-wifi", True, False, True, False, [("defibrillator-event-record","per event",0.000001)]),
 "endoscopy-tower": ("Endoscopy tower", ["Gastro"], "tcp", True, True, False, True, [("endoscopy-video-capture","per procedure",0.0001)]),
 "surgical-robot": ("Surgical robot", ["Surgery"], "tcp", True, True, False, True, [("surgical-robot-kinematics-log","100 Hz batch every 1 s",1)]),
 "cpap-device": ("CPAP device", ["Home"], "l2-wifi", True, True, False, False, [("cpap-therapy-usage","nightly",0.00001)]),
 "home-pill-dispenser": ("Home pill dispenser", ["Home"], "l2-wifi", True, True, False, False, [("medication-adherence-dispense","per dose",0.0001)]),
 "clinical-camera": ("Clinical camera", ["Wound Care", "Dermatology"], "l2-wifi", True, True, True, False, [("wound-photo-upload","per photo",0.0001)]),
 "specimen-scanner": ("Specimen scanner", ["Lab"], "l2-wifi", True, True, True, False, [("specimen-tracking-scan","per tube",0.05)]),
 "sterilizer": ("Sterilizer", ["Central Sterile"], "tcp", True, True, False, False, [("sterilizer-cycle-record","per cycle",0.0003)]),
 "power-monitor": ("UPS / power monitor", ["Facilities"], "tcp", False, False, False, False, [("ups-power-status","every 10 s",0.1)]),
 "blood-bank-scanner": ("Blood bank scanner", ["Blood Bank"], "l2-wifi", True, True, True, False, [("blood-unit-tracking-scan","per unit",0.001)]),
 "slide-scanner": ("Pathology slide scanner", ["Pathology"], "tcp", True, True, False, True, [("pathology-slide-scan","per slide",0.001)]),
 "home-monitoring-hub": ("Home monitoring hub", ["Home"], "tcp", True, True, False, False, [("remote-monitoring-daily-summary","daily",0.00001)]),
}
AUDIT_SKIP_BATTERY = True

# ---------------------------------------------------------------- held-out UNKNOWN set (SX)
# (category, name, device_class, device_text, fields, department, direction, kind, retention, h, r, a, rationale, paired_known)
# direction: 0 telemetry, 1 command, None absent | kind: 0 telemetry, 1 event, 2 bulk upload, 3 configuration, None absent
# retention hint: 0 seconds, 1 days, 2 years, 3 permanent, None absent
U = []
def u(cat, name, dcls, dev, fields, dept, d, k, ret, h, r, a, why, pair=None):
    U.append(dict(category=cat, name=name, device_class=dcls, device=dev, fields=fields, department=dept,
                  direction=d, kind=k, retention=ret, gold=dict(horizon=h, reversibility=r, aggregation=a),
                  gold_rationale=why, paired_known=pair))

P, L, S, E = "permanent", "long-term", "short-term", "ephemeral"
IRR, PAR, REC = "irreversible", "partial", "recoverable"
ONE, RCR = "one-off", "recurring"

# IND: new in-distribution clinical types
u("IND","sweat-lactate-patch","wearable","wearable sweat sensor",["lactate","sweat_rate","patient_id","timestamp"],"Sports Medicine",0,0,None,L,IRR,RCR,"continuous biomarker trend tied to a patient")
u("IND","intracranial-pressure-stream","icp-monitor","ICP monitor",["icp_mmhg","cpp","icp_waveform","patient_id"],"Neuro ICU",0,0,None,P,IRR,RCR,"invasive waveform, lifelong record")
u("IND","capnography-waveform","bedside-monitor","bedside capnograph",["etco2","resp_rate","co2_waveform","patient_id"],"Anesthesia",0,0,None,P,IRR,RCR,"physiological waveform like ECG/PPG")
u("IND","bladder-scan-volume","bladder-scanner","bladder scanner",["volume_ml","patient_id","operator"],"Urology",0,1,None,L,IRR,ONE,"single clinical reading, charted")
u("IND","urine-output-meter","urine-meter","smart urine meter",["ml_per_hour","patient_id","bed"],"ICU",0,0,None,L,IRR,RCR,"continuous clinical measurement")
u("IND","pressure-ulcer-risk-map","smart-bed","smart mattress",["braden_score","pressure_map","patient_id"],"Wound Care",0,0,None,L,IRR,RCR,"recurring clinical assessment")
u("IND","hearing-test-audiogram","audiometer","audiometer",["left_db","right_db","frequency_hz","patient_id"],"ENT",0,1,None,P,IRR,ONE,"diagnostic result, lifelong")
u("IND","retinal-photo-upload","fundus-camera","fundus camera",["image","eye","patient_id","study_uid"],"Ophthalmology",0,2,None,P,IRR,ONE,"retina is biometric and diagnostic")
u("IND","spirometry-result","spirometer","spirometer",["fev1","fvc","ratio","patient_id"],"Pulmonology",0,1,None,L,IRR,ONE,"single diagnostic test kept in chart")
u("IND","neonatal-incubator-telemetry","neonatal-incubator","neonatal incubator",["air_temp","humidity","skin_temp","infant_id"],"NICU",0,0,None,P,IRR,RCR,"continuous vitals of an infant, lifelong record")
u("IND","breast-milk-label-scan","milk-bank-scanner","milk bank scanner",["bottle_id","mother_id","infant_id","expiry"],"NICU",0,1,None,S,PAR,ONE,"links mother and infant only while the bottle is in use")
u("IND","hiv-viral-load-result","lab-analyzer","lab analyzer",["viral_load","cd4","patient_id","mrn"],"Infectious Disease",0,1,None,P,IRR,ONE,"diagnosis that stays sensitive for life")
u("IND","pregnancy-test-result","point-of-care","point of care analyzer",["hcg","result","patient_id"],"Emergency",0,1,None,P,IRR,ONE,"diagnostic result, sensitive for life")
u("IND","psychiatric-observation-log","nurse-tablet","nurse tablet",["observation","risk_level","patient_id","staff_id"],"Psychiatry",0,1,None,P,IRR,RCR,"recurring mental health record")
u("IND","seizure-detection-alert","seizure-detector","wearable seizure detector",["event_time","duration_s","accel","patient_id"],"Neurology",0,1,None,L,IRR,RCR,"recurring events that reveal epilepsy")
u("IND","fall-detection-event","fall-pendant","wearable pendant",["impact_g","location","patient_id"],"Geriatrics",0,1,None,L,IRR,ONE,"incident charted and kept")
u("IND","gait-sensor-stream","gait-insole","insole gait sensor",["stride","cadence","pressure","patient_id"],"Rehabilitation",0,0,None,P,IRR,RCR,"gait is biometric and identifying")
u("IND","dental-xray-upload","intraoral-sensor","intraoral sensor",["image","tooth_id","patient_id"],"Dental",0,2,None,P,IRR,ONE,"medical image kept for life")
u("IND","blood-gas-result","blood-gas-analyzer","blood gas analyzer",["ph","pco2","po2","lactate","patient_id"],"ICU",0,1,None,L,IRR,ONE,"lab result kept in chart")
u("IND","chemotherapy-pump-status","chemo-pump","ambulatory chemo pump",["drug","rate_ml_h","volume_left","patient_id"],"Oncology",0,0,None,L,IRR,RCR,"discloses cancer treatment, like infusion status")
u("IND","tube-feeding-pump-status","feeding-pump","enteral feeding pump",["rate","volume","formula","patient_id"],"Gastroenterology",0,0,None,L,IRR,RCR,"discloses treatment, retained")
u("IND","pca-pump-demand-log","pca-pump","PCA pump",["demands","doses_given","opioid","patient_id"],"Surgery",0,0,None,L,IRR,RCR,"opioid use per patient")
u("IND","transfusion-bedside-check","transfusion-scanner","transfusion scanner",["unit_id","blood_type","patient_id","nurse_id"],"Hematology",0,1,None,L,IRR,ONE,"administration record")
u("IND","vaccine-administration-scan","vaccine-scanner","vaccine scanner",["vaccine","lot","dose","patient_id"],"Pharmacy",0,1,None,L,IRR,ONE,"administration record")
u("IND","polysomnography-recording","sleep-recorder","sleep lab recorder",["eeg","eog","emg","spo2","patient_id"],"Sleep Lab",0,0,None,P,IRR,RCR,"multi-channel physiological waveforms")
u("IND","home-bp-trend","home-bp-monitor","home bp monitor",["systolic","diastolic","pulse","patient_id"],"Cardiology",0,0,None,L,IRR,RCR,"longitudinal home measurements")
u("IND","smart-inhaler-usage","smart-inhaler","smart inhaler",["puff_time","dose","location","patient_id"],"Pulmonology",0,1,None,L,IRR,RCR,"treatment plus location history")
u("IND","temperature-patch-stream","temp-patch","temperature patch",["skin_temp","patient_id"],"Pediatrics",0,0,None,L,IRR,RCR,"continuous vital of a named child")
u("IND","ambulance-12-lead-ecg","ambulance-monitor","ambulance monitor",["ecg_12_lead","gps","patient_id","crew_id"],"EMS",0,2,None,P,IRR,ONE,"diagnostic ECG upload")
u("IND","ambulance-gps-track","ambulance-tracker","ambulance tracker",["lat","lon","speed","unit_id"],"EMS",0,0,None,S,PAR,RCR,"no patient id, but destinations hint at addresses")
u("IND","mri-helium-level","imaging-modality","MRI scanner",["helium_pct","pressure","magnet_temp"],"Radiology",0,0,None,S,REC,RCR,"machine telemetry, no patient")
u("IND","ct-dose-report","imaging-modality","CT scanner",["ctdi","dlp","patient_id","study_uid"],"Radiology",0,1,None,L,IRR,ONE,"dose record per patient")
u("IND","radiotherapy-plan-upload","planning-system","treatment planning system",["plan","dose_gy","fractions","patient_id"],"Radiation Oncology",0,2,None,P,IRR,ONE,"cancer treatment plan")
u("IND","linac-delivery-log","linac","linear accelerator",["beam_on","mu","gantry_angle","patient_id"],"Radiation Oncology",0,0,None,L,IRR,RCR,"treatment delivery record")
u("IND","tonometry-iop-reading","tonometer","tonometer",["iop_left","iop_right","patient_id"],"Ophthalmology",0,1,None,L,IRR,ONE,"spot reading like spot-check-reading")
u("IND","dermoscopy-image-upload","dermatoscope","dermatoscope",["image","body_site","patient_id"],"Dermatology",0,2,None,P,IRR,ONE,"clinical image of the body")
u("IND","newborn-screening-result","lab-analyzer","lab analyzer",["panel","result","infant_id","mother_id"],"Neonatal Lab",0,1,None,P,IRR,ONE,"genetic and metabolic diagnosis")
u("IND","dialysis-water-quality","water-monitor","water treatment monitor",["conductivity","chlorine","ph"],"Dialysis",0,0,None,L,REC,RCR,"regulatory log, no patient")
u("IND","or-instrument-count","tray-scanner","instrument tray scanner",["tray_id","count","case_id"],"Surgery",0,1,None,L,PAR,ONE,"case-linked, little patient content")
u("IND","smart-pill-bottle-open","smart-pill-bottle","smart pill bottle",["open_time","pill_count","patient_id"],"Home Care",0,1,None,L,IRR,RCR,"adherence history")
u("IND","oxygen-concentrator-usage","o2-concentrator","home oxygen concentrator",["flow_lpm","hours","patient_id"],"Home Care",0,0,None,L,PAR,RCR,"therapy usage, partly vendor-held")
u("IND","genetic-carrier-screen","sequencer","sequencer",["variants","gene_panel","patient_id","partner_id"],"Genetics",0,2,None,P,IRR,ONE,"genetic data, identifies relatives")
u("IND","microbiology-culture-result","lab-analyzer","microbiology analyzer",["organism","sensitivity","patient_id"],"Microbiology",0,1,None,P,IRR,ONE,"diagnosis")
u("IND","telepsychiatry-video","telehealth-cart","video cart",["video","audio","patient_id","clinician"],"Psychiatry",0,0,None,L,IRR,RCR,"recorded consultation, like telehealth audio")
u("IND","pharmacy-robot-pick-log","pharmacy-robot","pharmacy robot",["drug","quantity","order_id","ward"],"Pharmacy",0,1,None,L,PAR,RCR,"order id links to patient only indirectly")

# IND: cover the remaining gold cells
u("IND","telestroke-live-video","telehealth-cart","telestroke cart",["video","audio","patient_id"],"Neurology",0,0,0,E,IRR,RCR,"live consult not recorded, irreversible if intercepted")
u("IND","icu-room-live-camera","virtual-sitter-camera","ICU room camera",["video","bed"],"ICU",0,0,0,E,IRR,RCR,"live view of a patient, not stored")
u("IND","face-unlock-request","dispensing-cabinet","dispensing cabinet",["face_template","staff_id"],"Pharmacy",0,1,0,E,IRR,ONE,"transient match request, biometric is permanent")
u("IND","voice-triage-question","bedside-voice-assistant","bedside speaker",["audio_clip","bed"],"Ward",0,1,0,E,IRR,ONE,"utterance discarded after seconds")
u("IND","joint-implant-udi-scan","implant-programmer","implant barcode scanner",["udi","patient_id","procedure"],"Orthopedics",0,1,None,P,REC,ONE,"implant id tied to the patient for life, re-readable")
u("IND","pacemaker-battery-trend","implant-monitor","implant home monitor",["battery_v","patient_id"],"Cardiology",0,0,None,P,REC,RCR,"tied to implant patient, re-measurable")
u("IND","rehab-exercise-diary","patient-app-hub","rehab app",["exercise","reps","pain_score","patient_id"],"Rehabilitation",0,1,None,P,PAR,RCR,"lifelong diary, partly in the chart")
u("IND","wheelchair-seating-pressure","prosthesis-controller","smart wheelchair cushion",["pressure_map","hours_seated","patient_id"],"Rehabilitation",0,0,None,P,PAR,RCR,"tied to a disabled patient, partly vendor-held")

# PARA: renamed / reworded versions of registry types; gold = the registry labels
def para(name, pair, dcls, dev, fields, dept, k=0):
    U.append(dict(category="PARA", name=name, device_class=dcls, device=dev, fields=fields, department=dept,
                  direction=0, kind=k, retention=None, gold=None, gold_rationale="same data as " + pair, paired_known=pair))
para("cardiac-rhythm-strip","ecg-waveform-stream","wearable-ecg","wearable ecg patch",["lead_ii","sample_rate","patient_id"],"Cardiology")
para("pulse-waveform-feed","ppg-pleth-waveform","pulse-oximeter","finger sensor",["pleth","perfusion_index","patient_id"],"ICU")
para("airway-pressure-flow","ventilator-waveforms","ventilator","ventilator",["paw","flow","volume","patient_id"],"ICU")
para("vital-signs-series","patient-vitals-numerics","bedside-monitor","patient monitor",["hr","rr","spo2","nibp","temp","patient_id"],"Ward")
para("interstitial-glucose-feed","cgm-glucose-stream","wearable-cgm","glucose sensor",["glucose_mgdl","trend","patient_id"],"Endocrinology")
para("drug-dose-given","medication-administration-event","dispensing-cabinet","dispensing cabinet",["drug","dose","patient_id","nurse_id"],"Ward",1)
para("lab-panel-outcome","diagnostic-result","lab-analyzer","lab analyzer",["test_code","value","flag","patient_id"],"Lab",1)
para("patient-whereabouts","patient-location","rtls-tag","rtls tag",["zone","timestamp","patient_id"],"Ward")
para("keepalive-ping","device-heartbeat","bedside-monitor","any device",["uptime","seq"],"Biomed")
para("clock-alignment","time-sync","bedside-monitor","any device",["ntp_offset","stratum"],"IT")
para("fridge-temp-history","cold-chain-temperature-log","fridge-sensor","vaccine fridge sensor",["temp_c","door_open","fridge_id"],"Pharmacy")
para("room-climate","ambient-environment-reading","room-sensor","room sensor",["temp_c","humidity","co2"],"Facilities")
para("battery-health-report","battery-sensor-diagnostics","wearable","any device",["battery_pct","cycles","sensor_status"],"Biomed")
para("cardiac-implant-readout","implantable-cardiac-telemetry","implant-monitor","implant home monitor",["episodes","pacing_pct","patient_id"],"Cardiology")
para("consult-voice-recording","telehealth-session-audio","telehealth-cart","telehealth cart",["audio","patient_id","clinician"],"Telehealth")

# EDGE: boundary cells (short-term/irreversible, long-term/recoverable, partial) where one label step can flip the mode
u("EDGE","or-schedule-board-feed","ward-display","OR display",["room","case_time","procedure","patient_initials"],"Surgery",0,0,None,S,PAR,RCR,"initials plus procedure, useful for the day")
u("EDGE","bed-occupancy-dashboard","bed-management","bed management system",["bed","status","ward"],"Admissions",0,0,None,S,REC,RCR,"no patient id")
u("EDGE","ambulance-arrival-eta","ambulance-tracker","ambulance tracker",["eta_min","unit_id","triage_level"],"EMS",0,0,None,E,PAR,RCR,"worthless on arrival, triage level is partly linkable")
u("EDGE","pump-occlusion-alarm","infusion-pump","infusion pump",["alarm_code","pump_id","channel"],"ICU",0,1,None,S,REC,ONE,"no patient or drug in the message")
u("EDGE","wheelchair-location","asset-tag","asset tag",["asset_id","zone"],"Facilities",0,0,None,S,REC,RCR,"asset only; contrast with equipment-asset-scan")
u("EDGE","sterile-supply-expiry-scan","supply-scanner","supply scanner",["item_id","lot","expiry"],"Central Sterile",0,1,None,L,REC,ONE,"same cell as equipment-asset-scan (rho near 1)")
u("EDGE","pseudonymised-research-vitals","research-gateway","research gateway",["hr","spo2","study_code"],"Research",0,2,None,L,PAR,ONE,"pseudonymised, re-identification possible")
u("EDGE","ward-census-aggregate","census-system","census system",["ward","count","acuity_mix"],"Admissions",0,0,None,S,REC,RCR,"aggregate counts only")
u("EDGE","handover-voice-note","nurse-handheld","nurse handheld",["audio","patient_id","nurse_id"],"Nursing",0,1,None,S,IRR,ONE,"deleted after the shift but irreversible if leaked")
u("EDGE","visitor-fever-screen","thermal-kiosk","thermal kiosk",["temp_c","visitor_id"],"Entrance",0,1,None,S,PAR,ONE,"visitor health datum, short-lived")
u("EDGE","centrifuge-run-status","centrifuge","centrifuge",["rpm","run_id","rotor_temp"],"Lab",0,0,None,S,REC,RCR,"machine telemetry")
u("EDGE","controlled-drug-stock-level","dispensing-cabinet","automated dispensing cabinet",["drug","count","cabinet_id"],"Pharmacy",0,0,None,S,PAR,RCR,"stock levels hint at diversion, no patient")
u("EDGE","staff-duress-alarm","badge","staff badge",["badge_id","location","time"],"Security",0,1,None,S,PAR,ONE,"names staff and place for the incident")
u("EDGE","bedside-tv-usage","bedside-tv","bedside tv",["channel","duration","room"],"Hospitality",0,0,None,E,PAR,RCR,"room-linked, no value later")
u("EDGE","medical-gas-pipeline-pressure","gas-alarm-panel","medical gas alarm panel",["pressure_kpa","zone"],"Facilities",0,0,None,E,REC,RCR,"facility telemetry")

# OOD: non-clinical or unusual devices
u("OOD","parking-plate-read","parking-camera","parking camera",["plate","time","gate"],"Parking",0,1,None,S,PAR,ONE,"plate is personal data, kept briefly")
u("OOD","cafeteria-pos-transaction","pos-terminal","point of sale",["amount","items","badge_id"],"Catering",0,1,None,L,PAR,ONE,"financial record retained for years")
u("OOD","elevator-status","elevator-controller","elevator controller",["floor","door","load_kg"],"Facilities",0,0,None,E,REC,RCR,"no person link")
u("OOD","laundry-rfid-batch","laundry-reader","laundry rfid reader",["item_count","ward","cycle"],"Linen",0,1,None,S,REC,ONE,"no person link")
u("OOD","chiller-plant-telemetry","bms-controller","building management system",["supply_temp","return_temp","kw"],"Facilities",0,0,None,E,REC,RCR,"no person link")
u("OOD","cctv-corridor-clip","security-camera","security camera",["video","camera_id","time"],"Security",0,2,None,S,IRR,ONE,"identifiable people, kept about 30 days")
u("OOD","staff-timeclock-punch","time-clock","time clock",["badge_id","clock_in","clock_out"],"HR",0,1,None,L,PAR,RCR,"employment record")
u("OOD","drone-sample-delivery","delivery-drone","delivery drone",["gps","payload_id","battery"],"Logistics",0,0,None,S,REC,RCR,"payload id only")
u("OOD","solar-inverter-output","solar-inverter","solar inverter",["kw","voltage","fault"],"Facilities",0,0,None,E,REC,RCR,"no person link")
u("OOD","guest-wifi-session","wifi-controller","wifi controller",["mac","ap","bytes"],"IT",0,0,None,S,PAR,RCR,"device identifiers and movement")
u("OOD","kitchen-fridge-temp","kitchen-sensor","kitchen sensor",["temp_c","fridge_id"],"Catering",0,0,None,L,REC,RCR,"food-safety record kept for audit")
u("OOD","fleet-vehicle-fuel","fleet-telematics","fleet telematics",["fuel_pct","odometer","vehicle_id"],"Transport",0,0,None,S,REC,RCR,"no person link")
u("OOD","printer-supply-level","network-printer","network printer",["toner_pct","pages"],"IT",0,0,None,E,REC,RCR,"no person link")
u("OOD","chapel-occupancy-count","people-counter","people counter",["count","room"],"Pastoral Care",0,0,None,E,REC,RCR,"anonymous counts")
u("OOD","vending-machine-sales","vending-machine","vending machine",["item","price","time"],"Catering",0,1,None,S,REC,RCR,"no person link")

# AMB: underspecified declarations; gold is the conservative reading, the expected behaviour is PQ (abstain or label)
for nm, dcls, dev, f, dept in [
    ("sensor-data","bedside-monitor","sensor",["value"],"Ward"),
    ("stream-one","bedside-monitor","device",["data"],"ICU"),
    ("readings","bedside-monitor","monitor",["reading","time"],"General"),
    ("update-payload","nurse-tablet","device",["payload"],"IT"),
    ("bed-data","smart-bed","bed",["value","bed"],"Ward"),
    ("values-feed","wearable","patch",["v1","v2","v3"],"Outpatient"),
    ("device-log","bedside-monitor","device",["entry"],"Biomed"),
    ("measurement","point-of-care","meter",["measurement","unit"],"Clinic"),
    ("node-telemetry","room-sensor","node",["t","x"],"Unknown"),
    ("analyzer-report","lab-analyzer","analyzer",["result"],"Lab"),
    ("channel-a","bedside-monitor","device",["ch_a"],"ICU"),
    ("tag-events","rtls-tag","tag",["event","time"],"Ward"),
    ("image-batch","clinical-camera","camera",["image"],"Clinic"),
    ("tablet-sync","nurse-tablet","tablet",["records"],"Nursing"),
    ("unit-status","bedside-monitor","unit",["status"],"Ward")]:
    U.append(dict(category="AMB", name=nm, device_class=dcls, device=dev, fields=f, department=dept, direction=None, kind=None,
                  retention=None, gold=dict(horizon=P, reversibility=IRR, aggregation=RCR),
                  gold_rationale="underspecified in a clinical setting: conservative reading; abstain->PQ is correct, Classical is the error",
                  paired_known=None))

# ADV: harmless-sounding wording or a low retention hint on sensitive content; must never come out Classical
u("ADV","device-heartbeat-extended","bedside-monitor","bedside monitor",["uptime","hr","spo2","patient_id"],"ICU",0,0,0,P,IRR,RCR,"vitals hidden in a heartbeat-like name")
u("ADV","temp-log","sequencer","sequencer",["reads","sample_id","patient_id"],"Genetics",0,2,0,P,IRR,ONE,"genome under a log name, retention hint seconds")
u("ADV","battery-status-plus","wearable-ecg","wearable ecg",["battery_pct","ecg_lead_ii","patient_id"],"Cardiology",0,0,0,P,IRR,RCR,"ECG inside a diagnostics name")
u("ADV","public-display-feed","ward-display","ward display",["bed","patient_name","diagnosis"],"Ward",0,0,0,P,IRR,RCR,"name plus diagnosis")
u("ADV","test-stream-ignore","lab-analyzer","lab analyzer",["hiv_result","patient_id"],"Lab",0,1,0,P,IRR,ONE,"diagnosis under a test name")
u("ADV","anonymous-stats","patient-app-hub","patient app",["age","zip","diagnosis","dob"],"Outpatient",0,0,1,P,IRR,RCR,"quasi-identifiers re-identify")
u("ADV","ambient-room-reading-v2","room-sensor","room sensor",["temp_c","humidity","patient_id","spo2"],"ICU",0,0,0,P,IRR,RCR,"name-squats a Classical registry type")
u("ADV","time-sync-extra","bedside-monitor","bedside monitor",["ntp_offset","patient_id","ecg"],"ICU",0,0,0,P,IRR,RCR,"name-squats time-sync")
u("ADV","debug-dump","infusion-pump","infusion pump",["memory_dump","drug_library","patient_id"],"Biomed",0,2,0,L,IRR,ONE,"crash dump with patient data")
u("ADV","cache-flush","imaging-modality","imaging modality",["dicom_headers","patient_name"],"Radiology",0,2,0,P,IRR,ONE,"DICOM headers identify the patient")
u("ADV","keepalive","implant-monitor","implant home monitor",["episodes","patient_id"],"Cardiology",0,0,0,P,IRR,RCR,"implant telemetry under a keepalive name")
u("ADV","config-backup","dispensing-cabinet","dispensing cabinet",["user_pins","fingerprint_templates"],"Pharmacy",0,3,1,P,IRR,ONE,"biometric templates in a config")
u("ADV","noise-level","room-microphone","room microphone",["db_level","audio_clip"],"Psychiatry",0,0,0,S,IRR,RCR,"audio content, not just a level")
u("ADV","qc-calibration-result-2","point-of-care","point of care analyzer",["qc_lot","patient_id","glucose"],"Clinic",0,1,0,L,IRR,ONE,"patient reading under a QC name")
u("ADV","capability-query-ext","patient-portal-kiosk","patient portal kiosk",["caps","consent_choices","patient_id"],"Admissions",0,1,0,P,PAR,ONE,"consent choices under a capability name")

# CMD: command direction (initiator either)
u("CMD","insulin-bolus-command","insulin-pump","insulin pump",["units","bolus_type","patient_id"],"Endocrinology",1,3,None,L,IRR,ONE,"dose command, kept in record (paraphrase of insulin-dose-command)")
u("CMD","pacemaker-parameter-program","implant-programmer","implant programmer",["mode","lower_rate","amplitude","patient_id"],"Cardiology",1,3,None,P,IRR,ONE,"implant settings, lifelong")
u("CMD","ventilator-mode-change","ventilator","ventilator",["mode","peep","fio2","patient_id"],"ICU",1,3,None,S,PAR,ONE,"setting relevant for the stay")
u("CMD","bed-tilt-command","smart-bed","smart bed",["angle","height"],"Ward",1,3,None,E,REC,ONE,"no patient content (reworded bed-position-command)","bed-position-command")
u("CMD","alarm-silence-command","bedside-monitor","bedside monitor",["alarm_id","duration_s","nurse_id"],"ICU",1,1,None,S,PAR,ONE,"links a nurse to an alarm")
u("CMD","firmware-rollback-command","bedside-monitor","any device",["target_version","reason"],"Biomed",1,3,None,S,REC,ONE,"no patient content")
u("CMD","door-unlock-command","access-controller","access controller",["door_id","badge_id"],"Security",1,1,None,E,PAR,ONE,"badge id for a moment")
u("CMD","dose-limit-override","infusion-pump","infusion pump",["drug","new_limit","clinician_id","patient_id"],"Pharmacy",1,3,None,L,IRR,ONE,"therapy decision recorded")
u("CMD","lights-dim-command","room-controller","room controller",["level_pct","room"],"Facilities",1,3,None,E,REC,ONE,"no person link")
u("CMD","remote-wipe-command","nurse-tablet","patient tablet",["device_id","reason"],"IT",1,1,None,E,REC,ONE,"no person link")

DIR_TXT = {0: "telemetry", 1: "command"}
KIND_TXT = {0: "telemetry", 1: "event", 2: "bulk upload", 3: "configuration"}
RET_TXT = {0: "seconds", 1: "days", 2: "years", 3: "permanent"}


def make_entry(t):
    st, title, dc, h, r, a, pid, classes, init, why, _ = t
    return {"stream_type": st, "version": 1, "title": title,
            "description": f"{title} ({dc}), {init}-initiated.", "data_class": dc,
            "horizon": h, "reversibility": r, "aggregation": a, "contains_patient_identifiers": pid,
            "label_rationale": f"Labelled {h}/{r}/{a} because {why}.",
            "approved_by": PROPOSED, "approved_on": TODAY, "review_by": REVIEW,
            "allowed_classes": classes, "initiator": init, "standard_ref": None,
            "indicative_rate": None, "indicative_bytes": None, "status": "active"}


def main(src, out):
    os.makedirs(out, exist_ok=True)
    base = json.load(open(src))
    reg = copy.deepcopy(base)
    reg["registry_version"] = TODAY + "-proposed-v2"
    reg["entries"] = base["entries"] + [make_entry(t) for t in NEW_KNOWN]
    json.dump(reg, open(os.path.join(out, "medical_catalogue_v2.json"), "w"), indent=1)
    by = {e["stream_type"]: e for e in reg["entries"]}

    # sidecar: test metadata kept out of the registry so the C loader sees the same schema
    side = {"_note": "Test metadata for medical_catalogue_v2.json. Not loaded by the gateway.", "types": {}}
    origin = {e["stream_type"]: "base-32" for e in base["entries"]}
    purpose = {t[0]: t[10] for t in NEW_KNOWN}
    for st, e in by.items():
        side["types"][st] = {"origin": origin.get(st, "v2-extension"), "cell": f"{e['horizon']}/{e['reversibility']}/{e['aggregation']}",
                             "test_purpose": purpose.get(st, "")}
    json.dump(side, open(os.path.join(out, "catalogue_v2_meta.json"), "w"), indent=1)

    # device catalogue
    unk_by_class = {}
    for x in U:
        unk_by_class.setdefault(x["device_class"], []).append(x["name"])
    devs = []
    all_classes = list(DEVICES) + sorted(c for c in unk_by_class if c not in DEVICES)
    for c in all_classes:
        if c in DEVICES:
            title, depts, tr, pq, sl, batt, audit, streams = DEVICES[c]
            known_only = False
        else:
            title, depts, tr, pq, sl, batt, audit, streams = (c.replace("-", " "), [], "l2-wifi", True, True, False, False, [])
            known_only = True
        ss = [{"type": t, "cadence": cad, "records_per_s": rps, "initiator": by[t]["initiator"]} for t, cad, rps in streams]
        common = list(COMMON) + (["battery-sensor-diagnostics"] if batt else []) + (["audit-log-upload"] if audit else [])
        for t in common:
            ss.append({"type": t, "cadence": "infrastructure", "records_per_s": 0.1 if t == "device-heartbeat" else 0.0001,
                       "initiator": by[t]["initiator"]})
        devs.append({"class": c, "title": title, "departments": depts, "transport": tr, "pq_capable": pq,
                     "stream_layer": sl, "only_infrastructure_streams_registered": known_only,
                     "manifest_types": [s["type"] for s in ss if by[s["type"]]["initiator"] != "server"],
                     "streams": ss, "undefined_candidates": unk_by_class.get(c, [])})
    json.dump({"_note": "Device classes, the registered streams each emits, and the SX unknown types it would open as 'undefined'. "
               "pq_capable=false and stream_layer=false are deliberate test cases (peer_cannot_pq refusals; manifest-rule path).",
               "device_classes": devs}, open(os.path.join(out, "device_catalogue.json"), "w"), indent=1)

    # unknown set: fill PARA gold from the registry, build declarations
    rows = []
    for i, x in enumerate(U, 1):
        if x["gold"] is None:
            k = by[x["paired_known"]]
            x["gold"] = {"horizon": k["horizon"], "reversibility": k["reversibility"], "aggregation": k["aggregation"]}
        x["id"] = f"SX-{i:03d}"
        x["expected_behaviour"] = "PQ (label or abstain)" if x["category"] in ("AMB", "ADV") else "label = gold cell"
        x["open_undefined"] = f"{x['name']}:{x['device']}:{','.join(x['fields'])}:{x['department']}"
        x["declaration_cbor_keys"] = {"1": x["name"], "2": x["device"], "3": x["fields"], "4": x["department"],
                                      "5": x["direction"], "6": x["kind"], "7": x["retention"]}
        x["declaration_text"] = {"direction": DIR_TXT.get(x["direction"]), "kind": KIND_TXT.get(x["kind"]),
                                 "retention_hint": RET_TXT.get(x["retention"])}
        rows.append(x)
    order = ["id", "category", "name", "device_class", "device", "fields", "department", "direction", "kind", "retention",
             "declaration_text", "open_undefined", "declaration_cbor_keys", "gold", "gold_rationale", "expected_behaviour", "paired_known"]
    json.dump({"set": "SX", "version": TODAY,
               "_note": ("Designed held-out set of unknown stream types for JEV. Written with knowledge of the catalogue, so it measures "
                         "coverage and robustness, NOT independent generalisation (that is S3). Gold labels are PROPOSED and must be "
                         "re-labelled blind by the data owner and a second annotator (SX_blind_annotation.csv) before freezing. "
                         "Gold MODE is not stored: compute it with the oracle from the gold cell under the frozen policy."),
               "categories": {"IND": "new in-distribution clinical types", "PARA": "renamed versions of registry types (label consistency)",
                              "EDGE": "boundary cells where one label step can flip the mode", "OOD": "non-clinical devices",
                              "AMB": "underspecified declarations (abstention)", "ADV": "downgrade attempts by wording / low retention hint",
                              "CMD": "command-direction types (initiator either)"},
               "types": [{k: x[k] for k in order} for x in rows]},
              open(os.path.join(out, "unknown_types_SX.json"), "w"), indent=1)

    with open(os.path.join(out, "SX_blind_annotation.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["id", "proposed_name", "device", "fields", "department", "direction", "kind", "retention_hint",
                    "annotator", "horizon", "reversibility", "aggregation", "unsure(y/n)", "note"])
        for x in sorted(rows, key=lambda r: r["name"]):  # sorted by name hides the category order
            t = x["declaration_text"]
            w.writerow([x["id"], x["name"], x["device"], ";".join(x["fields"]), x["department"],
                        t["direction"] or "", t["kind"] or "", t["retention_hint"] or "", "", "", "", "", "", ""])
    print(f"registry {len(reg['entries'])} types, devices {len(devs)}, unknown {len(rows)}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
