"""Problems of NTA itself (a router that does not answer, a dead sniffer, an error that stopped the program),
kept in the table system_log of NTA.db. Everything logged as a warning or worse is stored, except alerts
about attacks and quarantine decisions, which have their own tables. clean_db.py empties it. The last problems:

    sudo ./NTA/bin/python3 -m _DB.system_log"""
import logging
import queue
import sqlite3
import sys
import time
from contextlib import closing
from datetime import datetime, timezone
from logging.handlers import QueueHandler, QueueListener

from _DB import devices

MAX_PER_MINUTE = 100              # an error repeated for every packet must not fill the database
# logger -> level of messages which are not problems and are stored elsewhere
NOT_PROBLEMS = {"NTA.IDS": logging.WARNING, "NTA.quarantine": logging.CRITICAL}

_listener = None


class DatabaseHandler(logging.Handler):
    """Runs in the thread of the QueueListener, so NTA never waits for this table"""
    def __init__(self):
        super().__init__()
        self.minute, self.count = None, 0

    def emit(self, record):
        minute = int(time.time() // 60)
        if minute != self.minute:
            self.minute, self.count = minute, 0
        self.count += 1
        if self.count > MAX_PER_MINUTE:
            return
        message = record.getMessage()
        if self.count == MAX_PER_MINUTE:
            message += " (further problems of this minute are only on the screen)"
        try:
            with devices.connect() as db, db:
                db.execute("CREATE TABLE IF NOT EXISTS system_log (id INTEGER PRIMARY KEY AUTOINCREMENT, "
                           "timestamp TIMESTAMP, level TEXT, module TEXT, message TEXT)")
                db.execute("INSERT INTO system_log (timestamp, level, module, message) VALUES (?, ?, ?, ?)",
                           (datetime.fromtimestamp(record.created, timezone.utc).isoformat(),
                            record.levelname, record.name, message))
        except sqlite3.Error as e:
            print(f"Problem not saved in system_log: {e}", file=sys.stderr)


def _targets():
    # Scapy reports the death of the sniffer only to its own logger, which does not pass messages on
    return logging.getLogger(), logging.getLogger("scapy")


def start():
    global _listener
    if _listener is not None:
        return
    records = queue.SimpleQueue()
    handler = QueueHandler(records)
    handler.setLevel(logging.WARNING)
    handler.addFilter(lambda record: record.levelno < NOT_PROBLEMS.get(record.name, logging.CRITICAL + 1))
    for target in _targets():
        target.addHandler(handler)
    _listener = QueueListener(records, DatabaseHandler())
    _listener.handler = handler
    _listener.start()


def stop():
    """Saves what is still waiting"""
    global _listener
    if _listener is None:
        return
    for target in _targets():
        target.removeHandler(_listener.handler)
    _listener.stop()
    _listener = None


def last(count=50):
    with devices.connect() as db:
        rows = db.execute("SELECT timestamp, level, module, message FROM system_log ORDER BY id DESC LIMIT ?",
                          (count,)).fetchall()
    return rows[::-1]


if __name__ == "__main__":
    try:
        for timestamp, level, module, message in last():
            local = datetime.fromisoformat(timestamp).astimezone()
            print(f"{local:%Y-%m-%d %H:%M:%S} [{level}] {module}: {message}")
    except sqlite3.OperationalError as error:
        sys.exit(f"No problems saved yet ({error})")
