"""User-perspective byte counters. Daily buckets use China Standard Time."""
import asyncio
from collections import deque
from datetime import datetime, timedelta, timezone
import logging
import os
from pathlib import Path
import shutil
import time

CST = timezone(timedelta(hours=8))


def day(ts):
    return datetime.fromtimestamp(ts, CST).date()


def initialize(db):
    db.executescript("""
        CREATE TABLE IF NOT EXISTS traffic_daily(
          day TEXT, username TEXT, up INTEGER, down INTEGER, PRIMARY KEY(day,username));
        CREATE TABLE IF NOT EXISTS traffic_live(
          sid TEXT PRIMARY KEY, up INTEGER, down INTEGER, seen INTEGER);
        CREATE TABLE IF NOT EXISTS traffic_meta(started INTEGER);
    """)
    with db:
        if db.execute("SELECT 1 FROM traffic_meta").fetchone() is None:
            now = int(time.time())
            db.execute("INSERT INTO traffic_meta VALUES(?)", (now,))
            db.execute("""INSERT INTO traffic_daily
                SELECT date(closed_at,'unixepoch','+8 hours'),username,sum(bytes_up),sum(bytes_down)
                FROM conn_logs WHERE status!='active' AND (bytes_up>0 OR bytes_down>0)
                AND date(closed_at,'unixepoch','+8 hours')>=? GROUP BY 1,2""",
                ((day(now)-timedelta(days=6)).isoformat(),))


def account(db, sid, user, up, down, now, final=False):
    previous = db.execute("SELECT up,down FROM traffic_live WHERE sid=?", (sid,)).fetchone()
    old_up, old_down = previous or (0, 0)
    delta = max(0, up-old_up), max(0, down-old_down)
    if any(delta):
        db.execute("""INSERT INTO traffic_daily VALUES(?,?,?,?) ON CONFLICT(day,username)
                   DO UPDATE SET up=up+excluded.up,down=down+excluded.down""",
                   (day(now).isoformat(), user, *delta))
    if final:
        db.execute("DELETE FROM traffic_live WHERE sid=?", (sid,))
    elif any(delta) or not previous:
        db.execute("INSERT OR REPLACE INTO traffic_live VALUES(?,?,?,?)",
                   (sid, max(up, old_up), max(down, old_down), now))


def vpn_clients(path, now):
    try:
        if now - path.stat().st_mtime > 15:
            return []
        lines = path.read_text(errors="replace").splitlines()
        if not lines or lines[-1] != "END":
            return None
        return [dict(id="vpn:"+p[1]+":"+p[2], username=p[1], proto="openvpn",
                     client=p[2].rsplit(":",1)[0], target=p[3], bytes_up=int(p[5]),
                     bytes_down=int(p[6]), started_at=int(p[8]))
                for p in (line.split(",") for line in lines if line.startswith("CLIENT_LIST,"))]
    except (ValueError, IndexError):
        return None
    except OSError:
        return []


def hardware(path):
    mem = {p[0].rstrip(":"): int(p[1])*1024 for p in
           (line.split() for line in Path("/proc/meminfo").read_text().splitlines())}
    disk = shutil.disk_usage(path)
    cpu = list(map(int, Path("/proc/stat").read_text().splitlines()[0].split()[1:9]))
    return (sum(cpu), sum(cpu[3:5])), dict(cores=os.cpu_count(), load=os.getloadavg()[0],
        ram=mem["MemTotal"], available=mem["MemAvailable"], swap=mem["SwapTotal"],
        swap_free=mem["SwapFree"], disk=disk.total, free=disk.free)


class Traffic:
    def __init__(self, store, sessions, vpn):
        self.store, self.sessions, self.vpn = store, sessions, vpn
        self.snapshot = {}
        self.samples = deque(maxlen=4)
        self.cleaned = None

    def sample(self):
        now = time.time()
        rows = vpn_clients(self.vpn.status_path, now)
        if rows is None:
            return
        dates = [(day(now)-timedelta(days=i)).isoformat() for i in reversed(range(7))]
        db = self.store._conn
        active = {}
        with self.store._lock, db:
            db.execute("BEGIN IMMEDIATE")
            if self.cleaned != dates[-1]:
                db.execute("DELETE FROM traffic_daily WHERE day<?", (dates[0],))
                self.cleaned = dates[-1]
            for row in rows + self.sessions.active():
                sid = row["id"]
                if row["proto"] == "openvpn":
                    # A stale status file can outlive the disconnect callback.
                    match = db.execute("""SELECT id,username,started_at FROM conn_logs
                        WHERE session_id=? AND status='active' ORDER BY id DESC LIMIT 1""",(sid,)).fetchone()
                    if not match:
                        continue
                    row["username"] = match["username"]
                    key = "vpn-log:" + str(match["id"])
                else:
                    key = sid
                account(db,key,row["username"],row["bytes_up"],row["bytes_down"],int(now))
                active[sid] = row
            daily = [dict(r) for r in db.execute("SELECT * FROM traffic_daily WHERE day>=?", (dates[0],))]
            started = db.execute("SELECT started FROM traffic_meta").fetchone()[0]
        cpu, host = hardware(self.store.path.parent)
        totals = {d:[0,0] for d in dates}
        for r in daily:
            if r["day"] in totals:
                totals[r["day"]][0] += r["up"]
                totals[r["day"]][1] += r["down"]
        tick = time.monotonic()
        rates = [None,None]
        if self.samples:
            before, old_cpu, old = self.samples[0]
            rates = [sum(max(0,vals[i]-old.get(d,[0,0])[i]) for d,vals in totals.items()) /
                     max(.001,tick-before) for i in range(2)]
            host["cpu"] = round(100*(1-(cpu[1]-old_cpu[1])/max(1,cpu[0]-old_cpu[0])),1)
        self.samples.append((tick,cpu,totals))
        self.snapshot = dict(at=int(now), started=started, dates=dates, daily=daily, rates=rates,
                             active=active, host=host)

    async def run(self):
        while True:
            try:
                await asyncio.to_thread(self.sample)
            except Exception:
                logging.exception("Traffic sampling failed")
            await asyncio.sleep(2)
