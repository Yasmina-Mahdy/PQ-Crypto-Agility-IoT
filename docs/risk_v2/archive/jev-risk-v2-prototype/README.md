# Jev risk component, question set v2

v2 comes from the other Claude's handoff (`HANDOFF.md`). It has 8 data kinds, and the abstract "impact" score is replaced by 6 literal yes/no questions. Rules R1 to R7 are in `decision.py`, and there are 49 test rows. `jev_adapter.py` is new: it connects all of this to the running Open-Jev server.

Run on the thesis PC, with the Open-Jev server already running in another window:

```
cd C:\thesis\jev-risk-v2
C:\thesis\Open-Jev\.venv\Scripts\Activate.ps1
$env:JEV_URL="http://127.0.0.1:8791/v1/systemone"
python decision.py                         # rule self-test, no model
python jev_adapter.py                      # asks the model about all 49 rows (about 1 minute)
python evaluate.py --cache answers.json    # scores the answers against labels.csv
```

`raw_answers.json` keeps every sentence sent to the model and its full reply, for the thesis appendix.
The labels were written by Claude and are not reviewed yet (see HANDOFF.md section 6).
