"""NTA web panel - a SEPARATE, READ-ONLY process next to the IDS engine.

Isolation from the IDS engine (packet analysis must never be slowed down or affected):
  * own process, started on its own (./NTA/bin/python3 -m _WebUI), lower CPU priority (nice 10)
  * NTA.db is opened read-only (mode=ro + PRAGMA query_only) - the panel cannot write to it
  * WAL mode lets the panel read while the engine writes, without blocking the engine
  * the panel imports no engine module (sniffer, detectors, analyzer, SNMP pollers, async DB writer)
  * only GET/HEAD requests are served - there is nothing the panel could change
"""
