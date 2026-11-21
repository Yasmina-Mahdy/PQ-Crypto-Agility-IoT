#!/usr/bin/env python3
"""TCP proxy that adds a fixed one-way delay (plus optional jitter) in both directions. No root needed.

Software-only stand-in for the KR260 -> GPU PC network hop in X4:
    python3 tools/delay_proxy.py --listen 127.0.0.1:8793 --target 127.0.0.1:8791 --delay-ms 2 --jitter-ms 1
    export JEV_URL=http://127.0.0.1:8793/v1/systemone

It does not emulate the board's slower ARM CPU (enroll_type.py and the registry reload run on the gateway), so a
PC run with the proxy is a LOWER bound on the board's enrolment time. Record the delay used in the run label.
"""
import argparse, asyncio, random


async def pipe(reader, writer, delay, jitter):
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            await asyncio.sleep(max(0.0, delay + random.uniform(-jitter, jitter)))
            writer.write(data)
            await writer.drain()
    except (ConnectionError, asyncio.CancelledError):
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--listen", default="127.0.0.1:8793"); ap.add_argument("--target", default="127.0.0.1:8791")
    ap.add_argument("--delay-ms", type=float, default=2.0); ap.add_argument("--jitter-ms", type=float, default=0.0)
    a = ap.parse_args()
    lh, lp = a.listen.rsplit(":", 1); th, tp = a.target.rsplit(":", 1)
    d, j = a.delay_ms / 1000, a.jitter_ms / 1000

    async def handle(cr, cw):
        try:
            sr, sw = await asyncio.open_connection(th, int(tp))
        except OSError:
            cw.close(); return
        await asyncio.gather(pipe(cr, sw, d, j), pipe(sr, cw, d, j))

    srv = await asyncio.start_server(handle, lh, int(lp))
    print(f"delay_proxy {a.listen} -> {a.target}, one-way {a.delay_ms} ms +/- {a.jitter_ms} ms", flush=True)
    async with srv:
        await srv.serve_forever()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
