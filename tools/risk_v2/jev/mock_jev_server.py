#!/usr/bin/env python3
"""MOCK stand-in for the Open-Jev server, for tests only. NOT Jev: answers come from a keyword fake
(evaluate.mock_answers), and every response says "mock": true and model "MOCK". Never use for results.

  python mock_jev_server.py --port 8792
  python mock_jev_server.py --port 8792 --delay 60      # to test the timeout path
  python mock_jev_server.py --port 8792 --fail          # always HTTP 500
"""
import argparse
import json
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

from evaluate import mock_answers
from questions import QUESTIONS


def parse_description(desc):
    m = re.search(r"sending '([^']*)' messages\. Each message contains: (.*?)\.", desc)
    dt = m.group(1).replace(" ", "_") if m else ""
    fields = "|".join(f.strip().replace(" ", "_") for f in m.group(2).split(",")) if m else ""
    return {"data_type": dt, "fields": fields}


def make_response(desc):
    a = mock_answers(parse_description(desc))
    out = {"data_kind": {"probabilities": a["data_kind"]["probs"], "confidence": a["data_kind"]["confidence"]}}
    for qid, q in QUESTIONS.items():
        if q["type"] == "noul":
            out[qid] = {"noul": a[qid]}
    return {"model": "MOCK", "mock": True, "answers": out}


def make_handler(delay, fail):
    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
            if delay:
                time.sleep(delay)
            if fail:
                self.send_response(500); self.end_headers(); self.wfile.write(b"mock failure"); return
            data = json.dumps(make_response(body["state"])).encode()
            self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers()
            self.wfile.write(data)

        def log_message(self, *a):
            pass
    return H


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8792)
    ap.add_argument("--delay", type=float, default=0)
    ap.add_argument("--fail", action="store_true")
    a = ap.parse_args()
    print(f"MOCK Jev on 127.0.0.1:{a.port} (not the real model)")
    HTTPServer(("127.0.0.1", a.port), make_handler(a.delay, a.fail)).serve_forever()
