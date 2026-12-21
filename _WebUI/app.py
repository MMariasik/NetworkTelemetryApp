# Flask application of the NTA panel. Strictly read-only towards NTA.db 
import ipaddress
from datetime import datetime

from flask import Flask, abort, jsonify, render_template, request

from _WebUI.db_readonly import ReadOnlyDB, iso_since, short_ts

LEVELS = ["critical", "high", "medium", "low", "info"]
RANGES = [(1, "1 h"), (6, "6 h"), (24, "24 h"), (168, "7 dni"), (720, "30 dni")]
MAX_HOURS = 720


def _allowed_networks():
    """Only a plain value from startup_config (no engine code is imported)"""
    import startup_config as cfg
    return cfg.WEBUI.get("allowed_networks", [])


def create_app(db_path=None, allowed_networks=None):
    app = Flask(__name__)
    db = ReadOnlyDB(db_path)
    nets = [ipaddress.ip_network(n, strict=False) for n in
            (allowed_networks if allowed_networks is not None else _allowed_networks())]
    nets.append(ipaddress.ip_network("127.0.0.0/8"))

    def hours_arg(default=24):
        return max(1, min(request.args.get("hours", default, type=int) or default, MAX_HOURS))

    # ------------------------------------------------------------ access control
    @app.before_request
    def only_mgmt_and_read_only():
        try:
            addr = ipaddress.ip_address(request.remote_addr)
        except ValueError:
            abort(403)
        if not any(addr in n for n in nets):
            abort(403)
        if request.method not in ("GET", "HEAD"):
            abort(405)                                   # the panel never changes anything

    @app.context_processor
    def globals_():
        return {"short_ts": short_ts, "db_ok": db.exists(), "ranges": RANGES}

    # ------------------------------------------------------------ pages
    @app.route("/")
    def dashboard():
        hours = hours_arg()
        since = iso_since(hours)
        levels = {r["threat_level"]: r["n"] for r in db.alerts_by_level(since)}
        return render_template("dashboard.html", hours=hours, levels=levels, level_order=LEVELS,
                                in_range=sum(levels.values()), total=db.total_alerts(),
                                last=db.last_alert(), dev=db.device_counts(),
                                sources=db.top_sources(since), recent=db.alerts(limit=10)[0])

    @app.route("/alerts")
    def alerts():
        page = max(1, request.args.get("page", 1, type=int))
        filters = {k: request.args.get(k) or None for k in ("type", "level", "ip")}
        rows, total = db.alerts(limit=50, offset=(page - 1) * 50, alert_type=filters["type"],
                                level=filters["level"], ip=filters["ip"])
        return render_template("alerts.html", rows=rows, total=total, page=page, pages=max(1, -(-total // 50)),
                                filters=filters, types=db.alert_types(), levels=LEVELS)

    @app.route("/alerts/<int:alert_id>")
    def alert_detail(alert_id):
        alert = db.alert(alert_id)
        if not alert:
            abort(404)
        same_src = []
        if alert.get("src_ip"):
            same_src = db.alerts(limit=15, ip=alert["src_ip"])[0]
        return render_template("alert.html", a=alert, same_src=same_src)

    @app.route("/devices")
    def devices():
        return render_template("devices.html", devices=db.devices())

    @app.route("/metrics")
    def metrics():
        devs = db.metric_devices()
        ip = request.args.get("ip") or (devs[0] if devs else None)
        return render_template("metrics.html", devices=devs, ip=ip, hours=hours_arg())

    # ------------------------------------------------------------ JSON for charts
    @app.route("/api/alerts/timeline")
    def api_timeline():
        hours = hours_arg()
        since = iso_since(hours)
        bucket, step = timeline_bucket(hours)
        suffix = {"minute": ":00Z", "hour": ":00:00Z", "day": "T00:00:00Z"}[bucket]
        return jsonify(bucket=bucket, step_ms=step * 1000, since=since + "Z",
                        points=[[r["t"] + suffix, r["n"]] for r in db.alerts_timeline(since, bucket)],
                        by_type=db.alerts_by_type(since))

    @app.route("/api/metrics")
    def api_metrics():
        ip = request.args.get("ip")
        if not ip:
            return jsonify(performance={}, interfaces={})
        since = iso_since(hours_arg())
        perf = db.performance(ip, since)
        keys = [k for k in ("cpu_5sec", "cpu_1min", "cpu_5min", "cpu_load_1m", "cpu_user", "cpu_system",
                            "mem_pool_processor_used", "ram_free", "tcp_in_errors")
                if any(r.get(k) is not None for r in perf)]
        series = {k: [[r["timestamp"], r[k]] for r in perf if r.get(k) is not None] for k in keys}
        return jsonify(performance=series, interfaces=interface_rates(db.interfaces(ip, since)))

    @app.errorhandler(403)
    def forbidden(_):
        return "403 - panel NTA dostępny tylko z sieci zarządzania (MGMT)", 403

    @app.errorhandler(405)
    def read_only(_):
        return "405 - panel NTA działa tylko w trybie odczytu", 405

    return app


def timeline_bucket(hours):
    """Bar width of the alert timeline, so a chart never has more than ~360 bars"""
    if hours <= 6:
        return "minute", 60
    if hours <= 168:
        return "hour", 3600
    return "day", 86400


def interface_rates(rows):
    """SNMP octet counters -> rates (bytes/s) between consecutive samples of each interface.
    A counter that went down (wrap or device reboot) is skipped instead of drawing a spike."""
    out, last = {}, {}
    for r in rows:
        name = r.get("if_descr") or str(r.get("if_number"))
        prev, last[name] = last.get(name), r
        if not prev:
            continue
        dt = _seconds(prev["timestamp"], r["timestamp"])
        if dt <= 0:
            continue
        entry = out.setdefault(name, {"in": [], "out": [], "errors": []})
        for key, col in (("in", "in_octets"), ("out", "out_octets")):
            if r.get(col) is not None and prev.get(col) is not None and r[col] >= prev[col]:
                entry[key].append([r["timestamp"], (r[col] - prev[col]) / dt])
        entry["errors"].append([r["timestamp"], (r.get("in_errors") or 0) + (r.get("out_errors") or 0)])
    return out


def _seconds(a, b):
    try:
        ta = datetime.fromisoformat(a.replace("Z", "+00:00"))
        tb = datetime.fromisoformat(b.replace("Z", "+00:00"))
        return (tb - ta).total_seconds()
    except (ValueError, AttributeError, TypeError):
        return 0
