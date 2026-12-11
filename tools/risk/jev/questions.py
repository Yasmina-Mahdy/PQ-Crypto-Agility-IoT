"""Question set for Open-Jev-9B (proposed v2).

Same dict format as the original QUESTIONS. Only QUESTIONS and
build_description() are ever sent to / used by the model. LEVEL_OF and
everything in decision.py is POLICY and must never be shown to the model.
"""

QUESTION_SET_VERSION = "v2.1-2026-10-31"  # v2.1: yes/no statements rephrased as questions  # bump on ANY wording change; part of the cache key

# --- POLICY (never sent to the model) ---------------------------------------
# data_kind candidate -> secrecy level 0..3. Several candidates share a level,
# so per-level probability = sum of its candidates' probabilities.
LEVEL_OF = {
    "device and facility status": 0,
    "device settings and software": 1,
    "statistics without individuals": 1,
    "staff and access records": 2,
    "billing and administration": 2,
    "patient measurements and treatment": 3,
    "patient records, images, audio, video": 3,
    "patient identity or location": 3,
}

# --- SENT TO THE MODEL -------------------------------------------------------
QUESTIONS = {
    # 8 candidates = the maximum for a choice question.
    "data_kind": {
        "type": "choice",
        "instructions": "What kind of data is this device sending?",
        "criteria": {
            "device and facility status":
                "heartbeats, pings, battery level, uptime, link status, time sync, room temperature",
            "device settings and software":
                "settings, firmware, software updates, error logs, self-tests, calibration, schedules",
            "statistics without individuals":
                "counts, averages, totals, usage reports; no record about one person",
            "staff and access records":
                "staff names or IDs, badge and door events, logins, staff schedules",
            "billing and administration":
                "billing, insurance, appointments, check-in, patient contact details",
            "patient measurements and treatment":
                "vital signs, ECG, SpO2, glucose, alarms about a patient, drug doses, pump or ventilator data about a patient",
            "patient records, images, audio, video":
                "diagnoses, lab results, medical notes, scans, X-rays, camera or microphone feeds of patients",
            "patient identity or location":
                "patient name, patient ID, medical record number, where a patient is",
        },
    },
    # Literal yes/no statements. These REPLACE the old abstract "impact" score.
    "about_patient_health": {
        "type": "noul",
        "instructions": "Do these messages describe a patient's body, health condition, test results, or treatment?",
    },
    "identifiable": {
        "type": "noul",
        "instructions": "Does each message include a patient identifier, such as a patient name, patient ID, or medical record number?",
    },
    "linkable": {
        "type": "noul",
        "instructions": ("Does each message include a bed number, room number, wristband or tag ID, "
                         "or device serial number that the hospital could match to one patient?"),
    },
    "individual_level": {
        "type": "noul",
        "instructions": "Is each message about one specific person, rather than a group?",
    },
    "free_form": {
        "type": "noul",
        "instructions": ("Do these messages carry free text, images, audio, or video, "
                         "so the content is not limited to the listed fields?"),
    },
    "lifelong_sensitive": {
        "type": "noul",
        "instructions": ("Do these messages include genetic, biometric, mental health, HIV, "
                         "or reproductive health information?"),
    },
}


def _article(word: str) -> str:
    return "An" if word[:1].lower() in "aeiou" else "A"


def _pretty(s: str) -> str:
    return s.replace("_", " ").strip()


def build_description(device: str, data_type: str, fields, department: str,
                      direction: str | None = None, size_bucket: str | None = None) -> str:
    """One-sentence description (matches the handoff's example sentence).

    fields: list[str] or 'a|b|c'. direction: 'telemetry' | 'command' | None.
    size_bucket: 'tiny' (<1 KB) | 'small' (<100 KB) | 'large' (>1 MB) | None.
    SECURITY: device-supplied strings must be sanitized (see sanitize()).
    """
    if isinstance(fields, str):
        fields = [f for f in fields.split("|") if f]
    dev = sanitize(_pretty(device))
    dt = sanitize(_pretty(data_type))
    dept = sanitize(department)
    flds = ", ".join(sanitize(_pretty(f)) for f in fields)
    s = (f"{_article(dev)} {dev} in the {dept} department of a hospital is sending "
         f"'{dt}' messages. Each message contains: {flds}.")
    if direction == "command":
        s += " These messages are commands sent to the device."
    if size_bucket:
        s += {"tiny": " Messages are under 1 KB.",
              "small": " Messages are under 100 KB.",
              "large": " Messages are over 1 MB."}[size_bucket]
    return s


_ALLOWED = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 _-/&")


def sanitize(s: str, max_len: int = 60) -> str:
    """Prompt-injection hardening for device-supplied names. Drop everything but
    a conservative charset and cap the length. Better still: take these strings
    from an admin-enrolled registry, not from the wire."""
    return "".join(c for c in s if c in _ALLOWED)[:max_len].strip()
