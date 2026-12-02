#!/usr/bin/env python3
"""
Brussels MeshCore Composite Health Index
Fetches live telemetry from CoreScope (analyzer.on8ar.eu), scores repeaters
primarily from recent packet path hops and relay activity (90%) with a small
EU 47h advert health signal (10%), factors recent 1h relay activity into
repeater weights and rankings, stores history in SQLite, and renders a
standalone HTML dashboard.
"""
from __future__ import annotations

import html as html_lib
import json
import math
import re
import sqlite3
import statistics
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

BASE_URL = "https://analyzer.on8ar.eu"
DB_PATH = Path("brussels_mesh_health.db")
HTML_PATH = Path("brussels_mesh_health.html")

# Brussels center + ~15-20 km radius rule of thumb (18 km default)
BRU_CENTER_LAT = 50.8503
BRU_CENTER_LON = 4.3517
MAX_RADIUS_KM = 18.0

BRU_REGION_CODES = {"BRU", "BE-BRU", "BRUSSELS", "BRUXELLES"}
EXCLUDED_PREFIXES = ("NL-", "NL_", "DE-", "DE_", "LU-", "LU_")
BRU_NAME_TOKENS = (
    "BE-BRU",
    "BRU-",
    "BRU_",
    "BRUSSEL",
    "BRUXEL",
    "IXELLES",
    "ELSENE",
    "UCCLE",
    "UKKEL",
    "SCHAERBEEK",
    "SCHAARBEEK",
    "ANDERLECHT",
    "MOLENBEEK",
    "ETTERBEEK",
    "FOREST",
    "VORST",
    "EVERE",
    "GANSHOREN",
    "KOEKELBERG",
    "WATERMAAL",
    "BOITSFORT",
    "WOLUWE",
    "JETTE",
    "AUDERGHEM",
    "OUDERGEM",
    "SAINT-GILLES",
    "SINT-GILLIS",
    "SAINT-JOSSE",
    "SINT-JOOST",
)
BRU_STANDALONE_RE = re.compile(r"(?<![A-Z0-9])BRU(?![A-Z0-9])")

# Reactive packet/relay activity thresholds (hours since last observed packet/relay)
ACTIVE_THRESHOLD_H = 2.0    # <= 2h: Active (1.0)
QUIET_THRESHOLD_H = 12.0    # 2-12h: Quiet (0.7)
SILENT_THRESHOLD_H = 24.0   # 12-24h: Silent (0.3), > 24h: Down (0.0)

# European repeater advert cadence = 47 hours (+3h buffer before marking stale)
EU_ADVERT_INTERVAL_H = 47.0
STALE_THRESHOLD_H = 50.0   # <= 50h: Advert Healthy (1.0)
DOWN_THRESHOLD_H = 72.0    # 50-72h: Advert Stale (0.5), > 72h: Advert Down (0.0)

PACKET_WEIGHT_SHARE = 0.90
ADVERT_WEIGHT_SHARE = 0.10


# ---------------------------------------------------------------------------
# 1. CoreScope API Client & Schema-Agnostic Helpers
# ---------------------------------------------------------------------------
def fetch_json(endpoint: str, params: dict | None = None, timeout: int = 20):
    url = f"{BASE_URL}{endpoint}"
    if params:
        url += "?" + urllib.parse.urlencode(params)
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "BrusselsMeshHealthMonitor/3.2",
            "Accept": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, json.JSONDecodeError) as exc:
        print(f"[WARN] Failed fetching {url}: {exc}")
        return None


def extract_list(payload, candidate_keys=("nodes", "observers", "packets", "items", "data")):
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for k in candidate_keys:
            if isinstance(payload.get(k), list):
                return payload[k]
    return []


def get_first(d: dict, keys: tuple[str, ...]):
    """Return the first non-None value matching any candidate key (snake_case/camelCase tolerant)."""
    if not isinstance(d, dict):
        return None
    for k in keys:
        if d.get(k) is not None:
            return d[k]
    norm_map = {str(k).replace("_", "").lower(): v for k, v in d.items() if v is not None}
    for k in keys:
        norm_k = k.replace("_", "").lower()
        if norm_k in norm_map:
            return norm_map[norm_k]
    return None


def parse_json_field(raw):
    if isinstance(raw, (dict, list)):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            return raw
    return None


def extract_observer_ids(pkt: dict) -> list[str]:
    """Extract observer identifiers from a CoreScope packet observation."""
    ids: list[str] = []
    for key in ("observer_id", "observerId", "observer", "obs_id", "obs", "receiver", "gateway"):
        val = pkt.get(key)
        if isinstance(val, dict):
            val = get_first(val, ("id", "observer_id", "observerId", "public_key", "pubkey", "name"))
        s = str(val or "").strip().lower()
        if s:
            ids.append(s)
    return list(dict.fromkeys(ids))


def parse_timestamp(raw) -> datetime | None:
    if raw is None:
        return None
    if isinstance(raw, dict):
        raw = get_first(raw, ("timestamp", "ts", "time", "date", "iso"))
    if isinstance(raw, (int, float)):
        if raw <= 0:
            return None
        ts = raw / 1000.0 if raw > 1e12 else float(raw)
        return datetime.fromtimestamp(ts, tz=timezone.utc)
    if isinstance(raw, str):
        s = raw.strip()
        if not s:
            return None
        try:
            num = float(s)
            if num <= 0:
                return None
            ts = num / 1000.0 if num > 1e12 else num
            return datetime.fromtimestamp(ts, tz=timezone.utc)
        except ValueError:
            pass
        try:
            dt = datetime.fromisoformat(s.replace("Z", "+00:00").replace(" ", "T"))
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            return None
    return None


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2.0) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2.0) ** 2
    return 2.0 * r * math.asin(math.sqrt(a))


def repeater_url(pubkey: str) -> str:
    """Build hash-routed CoreScope URL for a node/repeater on analyzer.on8ar.eu."""
    clean = urllib.parse.quote(pubkey.strip(), safe="")
    return f"{BASE_URL}/#/nodes/{clean}" if clean else BASE_URL


def in_brussels(item: dict) -> bool:
    name = str(get_first(item, ("name", "node_name", "nodeName", "label")) or "").upper().strip()
    region = str(get_first(item, ("region", "region_code", "regionCode", "iata", "observer_iata")) or "").upper().strip()

    if name.startswith(EXCLUDED_PREFIXES) or region.startswith(EXCLUDED_PREFIXES):
        return False

    lat = get_first(item, ("lat", "latitude"))
    lon = get_first(item, ("lon", "lng", "longitude"))
    try:
        if lat is not None and lon is not None:
            lat_f, lon_f = float(lat), float(lon)
            if lat_f != 0.0 or lon_f != 0.0:
                return haversine_km(BRU_CENTER_LAT, BRU_CENTER_LON, lat_f, lon_f) <= MAX_RADIUS_KM
    except (TypeError, ValueError):
        pass

    if region in BRU_REGION_CODES:
        return True
    if any(tok in name for tok in BRU_NAME_TOKENS):
        return True
    if BRU_STANDALONE_RE.search(name):
        return True
    return False


def is_repeater(node: dict) -> bool:
    role = str(get_first(node, ("role", "type", "device_role", "deviceRole", "nodeRole")) or "").lower()
    if any(r in role for r in ("repeater", "router", "room")):
        return True
    if get_first(node, ("is_repeater", "isRepeater")) is True or get_first(node, ("role_id", "roleId")) == 2:
        return True
    name = str(get_first(node, ("name", "node_name", "nodeName")) or "").upper()
    return "RPT" in name or "REPEATER" in name


def inspect_api_schemas():
    for ep, params in [
        ("/api/observers", None),
        ("/api/packets", {"limit": 2}),
        ("/api/nodes", {"limit": 2}),
    ]:
        payload = fetch_json(ep, params)
        items = extract_list(payload)
        sample = items[0] if items else payload
        print(f"=== {ep} ===")
        print(json.dumps(sample, indent=2, default=str)[:2000])


# ---------------------------------------------------------------------------
# 2. Data Collection & Reactive Packet + Advert Health Calculation
# ---------------------------------------------------------------------------
def collect_and_score():
    now = datetime.now(timezone.utc)

    raw_nodes = fetch_json("/api/nodes", {"limit": 2500})
    raw_observers = fetch_json("/api/observers")
    raw_packets = fetch_json("/api/packets", {"limit": 5000})
    raw_stats = fetch_json("/api/stats") or {}

    nodes = extract_list(raw_nodes)
    observers = extract_list(raw_observers)
    packets = extract_list(raw_packets)

    bru_nodes = [n for n in nodes if in_brussels(n)]
    bru_repeaters = [n for n in bru_nodes if is_repeater(n)]
    bru_observers = [o for o in observers if in_brussels(o)]

    hop_counts: dict[str, int] = {}
    recent_1h_hops: dict[str, int] = {}
    last_pkt_seen: dict[str, datetime] = {}
    observer_sets: dict[str, set[str]] = {}
    snr_values: list[float] = []
    hop_lengths: list[int] = []
    bru_packet_count_sample = 0
    seen_packet_observers: set[str] = set()

    bru_pubkeys = {
        str(get_first(n, ("public_key", "publicKey", "pubkey", "id", "hash")) or "").lower()
        for n in bru_nodes
    }
    bru_pubkeys.discard("")
    bru_prefixes = {pk[:2] for pk in bru_pubkeys if len(pk) >= 2}

    def record_last_pkt(key: str, dt: datetime | None):
        if not key or not dt:
            return
        prev = last_pkt_seen.get(key)
        if prev is None or dt > prev:
            last_pkt_seen[key] = dt

    for pkt in packets:
        obs_ids = extract_observer_ids(pkt)
        decoded = parse_json_field(get_first(pkt, ("decoded_json", "decoded")))
        src_pk = str(
            (decoded.get("pubKey") if isinstance(decoded, dict) else None)
            or get_first(pkt, ("from", "src", "source", "public_key", "publicKey", "sender"))
            or ""
        ).strip().lower()

        pkt_dt = parse_timestamp(
            get_first(pkt, ("timestamp", "ts", "received_at", "receivedAt", "first_seen", "firstSeen", "created_at"))
        )
        pkt_age_h = ((now - pkt_dt).total_seconds() / 3600.0) if pkt_dt else None

        raw_path = parse_json_field(get_first(pkt, ("path_json", "path", "hops", "route", "path_hashes", "hop_hashes")))
        if isinstance(raw_path, str):
            if "," in raw_path:
                path = [h.strip().lower() for h in raw_path.split(",") if h.strip()]
            else:
                clean = raw_path.strip().lower()
                path = [clean[i:i + 2] for i in range(0, len(clean), 2)] if len(clean) >= 2 else []
        elif isinstance(raw_path, list):
            path = [str(h).strip().lower() for h in raw_path if h is not None and str(h).strip()]
        else:
            path = []

        obs_iata = str(get_first(pkt, ("observer_iata", "iata")) or "").upper().strip()
        is_bru_pkt = (
            obs_iata in BRU_REGION_CODES
            or (src_pk and src_pk in bru_pubkeys)
            or any(h[:2] in bru_prefixes for h in path if h)
        )
        if not is_bru_pkt:
            continue

        bru_packet_count_sample += 1
        for oid in obs_ids:
            seen_packet_observers.add(oid)

        snr = get_first(pkt, ("snr", "rx_snr", "last_snr"))
        if isinstance(snr, (int, float)):
            snr_values.append(float(snr))

        if path:
            hop_lengths.append(len(path))
            for hop in path:
                prefix = hop[:2]
                if prefix in bru_prefixes:
                    hop_counts[prefix] = hop_counts.get(prefix, 0) + 1
                    if pkt_age_h is not None and pkt_age_h <= 1.0:
                        recent_1h_hops[prefix] = recent_1h_hops.get(prefix, 0) + 1
                    record_last_pkt(prefix, pkt_dt)
                    for oid in obs_ids:
                        observer_sets.setdefault(prefix, set()).add(oid)

        if src_pk and src_pk in bru_pubkeys:
            hop_counts[src_pk] = hop_counts.get(src_pk, 0) + 1
            if pkt_age_h is not None and pkt_age_h <= 1.0:
                recent_1h_hops[src_pk] = recent_1h_hops.get(src_pk, 0) + 1
            record_last_pkt(src_pk, pkt_dt)
            for oid in obs_ids:
                observer_sets.setdefault(src_pk, set()).add(oid)

    has_packet_observer_data = len(seen_packet_observers) > 0

    repeater_rows = []
    total_weight = 0.0
    weighted_avail_sum = 0.0
    redundant_repeaters = 0
    known_obs_count_repeaters = 0

    for rpt in bru_repeaters:
        pk = str(get_first(rpt, ("public_key", "publicKey", "pubkey", "id")) or "").strip().lower()
        prefix = pk[:2]
        name = str(get_first(rpt, ("name", "node_name", "nodeName", "label")) or pk[:8] or "Unnamed")

        # 1) Recent packet/relay activity (primary driver)
        pkt_candidate_dts = [
            dt for dt in (
                last_pkt_seen.get(pk),
                last_pkt_seen.get(prefix),
                parse_timestamp(get_first(rpt, ("last_certain_relay", "lastCertainRelay"))),
                parse_timestamp(get_first(rpt, ("last_relayed", "lastRelayed"))),
                parse_timestamp(get_first(rpt, ("last_heard", "lastHeard"))),
                parse_timestamp(get_first(rpt, ("last_seen", "lastSeen", "updated_at", "updatedAt"))),
            )
            if dt is not None
        ]
        latest_pkt_dt = max(pkt_candidate_dts) if pkt_candidate_dts else None
        pkt_age_hours = (now - latest_pkt_dt).total_seconds() / 3600.0 if latest_pkt_dt else 999.0

        # 2) EU 47h advert health (minor secondary signal; neutral 1.0 if CoreScope omits advert timestamps)
        advert_raw = get_first(
            rpt,
            (
                "last_advert",
                "lastAdvert",
                "last_advert_at",
                "lastAdvertAt",
                "advert_timestamp",
                "advertTimestamp",
                "last_heard",
                "lastHeard",
                "last_seen",
                "lastSeen",
            ),
        )
        advert_dt = parse_timestamp(advert_raw)
        if advert_dt is not None:
            advert_age_hours: float | None = round((now - advert_dt).total_seconds() / 3600.0, 1)
            if advert_age_hours <= STALE_THRESHOLD_H:
                advert_status = "Adv OK"
                advert_factor = 1.0
            elif advert_age_hours <= DOWN_THRESHOLD_H:
                advert_status = "Adv Stale"
                advert_factor = 0.5
            else:
                advert_status = "Adv Down"
                advert_factor = 0.0
        else:
            advert_age_hours = None
            advert_status = "Adv —"
            advert_factor = 1.0

        relay_24h = float(get_first(rpt, ("relay_count_24h", "relayCount24h")) or 0)
        relay_1h_api = float(get_first(rpt, ("relay_count_1h", "relayCount1h")) or 0)
        relay_1h_pkt = float(recent_1h_hops.get(pk, 0) + recent_1h_hops.get(prefix, 0))
        relay_1h = max(relay_1h_api, relay_1h_pkt)
        advert_cnt = float(get_first(rpt, ("advert_count", "advertCount")) or 0)
        recent_hops = float(hop_counts.get(pk, 0) + hop_counts.get(prefix, 0))
        traffic = max(relay_24h, relay_1h * 12.0, advert_cnt) + recent_hops

        if latest_pkt_dt is None:
            status = "Silent" if pkt_age_hours <= SILENT_THRESHOLD_H else "Down"
            packet_factor = 0.25 if status == "Silent" else 0.0
        elif pkt_age_hours <= ACTIVE_THRESHOLD_H:
            status = "Active"
            packet_factor = 1.0
        elif pkt_age_hours <= QUIET_THRESHOLD_H:
            status = "Quiet"
            packet_factor = 0.7
            if relay_24h >= 60 and relay_1h == 0:
                packet_factor = 0.45
        elif pkt_age_hours <= SILENT_THRESHOLD_H:
            status = "Silent"
            packet_factor = 0.3
        else:
            status = "Down"
            packet_factor = 0.0

        avail_factor = round(
            PACKET_WEIGHT_SHARE * packet_factor + ADVERT_WEIGHT_SHARE * advert_factor,
            4,
        )
        # Weight repeaters by cumulative traffic plus recent 1-hour relay activity
        weight = (
            1.0
            + 0.15 * (max(0.0, traffic) ** 0.65)
            + 0.35 * (max(0.0, relay_1h) ** 0.75)
        )

        sampled_obs_heard = len(observer_sets.get(pk, set()) | observer_sets.get(prefix, set()))
        if sampled_obs_heard > 0:
            obs_heard: int | None = sampled_obs_heard
            known_obs_count_repeaters += 1
            if obs_heard >= 2:
                redundant_repeaters += 1
        elif has_packet_observer_data:
            obs_heard = 0
            known_obs_count_repeaters += 1
        else:
            obs_heard = None

        total_weight += weight
        weighted_avail_sum += weight * avail_factor

        repeater_rows.append({
            "pubkey": pk,
            "name": name,
            "status": status,
            "advert_status": advert_status,
            "age_hours": round(pkt_age_hours, 1),
            "advert_age_hours": advert_age_hours,
            "traffic": int(traffic),
            "relay_1h": int(relay_1h),
            "weight": round(weight, 2),
            "avail_factor": avail_factor,
            "observers_heard": obs_heard,
            "snr": get_first(rpt, ("snr", "last_snr")),
        })

    repeater_rows.sort(key=lambda r: (r["weight"], r["relay_1h"], -r["age_hours"]), reverse=True)

    # --- Pillar 1: Traffic-Weighted Repeater Activity (35 pts) ---
    avail_ratio = (weighted_avail_sum / total_weight) if total_weight > 0 else 0.0
    score_availability = round(avail_ratio * 35.0, 2)

    # --- Pillar 2: Reachability & Observer Coverage (20 pts) ---
    active_bru_obs = 0
    for o in bru_observers:
        obs_dt = parse_timestamp(
            get_first(o, ("last_packet_at", "lastPacketAt", "last_seen", "lastSeen", "updated_at", "updatedAt", "timestamp"))
        )
        obs_status = str(get_first(o, ("status", "state")) or "").lower()
        is_online_flag = get_first(o, ("online", "is_online", "isOnline", "active"))
        if (
            (obs_dt and (now - obs_dt).total_seconds() < 3600)
            or obs_status in ("online", "active", "connected")
            or is_online_flag is True
        ):
            active_bru_obs += 1

    obs_uptime_ratio = (active_bru_obs / len(bru_observers)) if bru_observers else 0.5
    if known_obs_count_repeaters > 0 and bru_repeaters:
        redundancy_ratio = redundant_repeaters / len(bru_repeaters)
        score_reachability = round((0.6 * redundancy_ratio + 0.4 * obs_uptime_ratio) * 20.0, 2)
    else:
        redundancy_ratio = None
        score_reachability = round(obs_uptime_ratio * 20.0, 2)

    # --- Pillar 3: Packet Volume & Continuity (20 pts) ---
    packets_1h = int(
        get_first(raw_stats, ("packets_last_hour", "packetsLastHour", "packets_1h", "packets1h"))
        or bru_packet_count_sample
    )
    packets_24h = int(
        get_first(raw_stats, ("packets_last_24h", "packetsLast24h", "packets_24h", "packets24h"))
        or (bru_packet_count_sample * 12)
    )
    hourly_expected = max(packets_24h / 24.0, 1.0)
    flow_ratio = min(packets_1h / hourly_expected, 1.25) / 1.25
    score_volume = round(flow_ratio * 20.0, 2)

    # --- Pillar 4: RF & Path Quality (25 pts) ---
    median_snr = round(statistics.median(snr_values), 2) if snr_values else 0.0
    avg_hops = round(statistics.mean(hop_lengths), 2) if hop_lengths else 0.0
    snr_norm = max(0.0, min(1.0, (median_snr + 12.0) / 22.0)) if snr_values else 0.5
    hop_norm = 1.0 if avg_hops <= 3.0 else max(0.3, 1.0 - (avg_hops - 3.0) * 0.15)
    score_rf = round((0.7 * snr_norm + 0.3 * hop_norm) * 25.0, 2)

    composite_score = round(score_availability + score_reachability + score_volume + score_rf, 1)

    # Filter to genuinely notable / material events only
    weights = [r["weight"] for r in repeater_rows]
    high_impact_cutoff = max(12.0, statistics.quantiles(weights, n=4)[2]) if len(weights) >= 4 else 12.0

    drivers = []
    down_meaningful = [
        r for r in repeater_rows
        if r["status"] == "Down" and r["weight"] >= high_impact_cutoff
    ][:3]
    silent_meaningful = [
        r for r in repeater_rows
        if r["status"] in ("Silent", "Quiet") and r["weight"] >= high_impact_cutoff
    ][:3]
    top_backbone_active = [
        r for r in repeater_rows
        if r["status"] == "Active" and r["weight"] >= high_impact_cutoff
    ][:3]

    if down_meaningful:
        names = ", ".join(f"{r['name']} (w={r['weight']}, {r['age_hours']}h ago)" for r in down_meaningful)
        drivers.append(("negative", f"Key repeaters silent >24h on packets/relays: {names}"))
    if silent_meaningful:
        names = ", ".join(f"{r['name']} ({r['status'].lower()}, {r['age_hours']}h ago, {r['relay_1h']} rel/1h)" for r in silent_meaningful)
        drivers.append(("warning", f"Key repeaters slowing down on recent packets: {names}"))
    if top_backbone_active:
        names = ", ".join(f"{r['name']} (w={r['weight']}, {r['relay_1h']} rel/1h)" for r in top_backbone_active)
        drivers.append(("positive", f"Top backbone repeaters actively forwarding: {names}"))
    if redundancy_ratio is not None and bru_repeaters and redundancy_ratio < 0.25:
        drivers.append(
            ("warning", f"Low multi-observer redundancy: only {redundant_repeaters}/{len(bru_repeaters)} repeaters heard by ≥2 observers")
        )
    if packets_1h < hourly_expected * 0.5:
        drivers.append(("negative", f"Traffic drop: {packets_1h} pkts/1h vs {hourly_expected:.0f} pkts/h 24h baseline"))

    return {
        "timestamp": now.isoformat(),
        "composite_score": composite_score,
        "score_availability": score_availability,
        "score_reachability": score_reachability,
        "score_volume": score_volume,
        "score_rf": score_rf,
        "total_bru_nodes": len(bru_nodes),
        "total_bru_repeaters": len(bru_repeaters),
        "healthy_repeaters": sum(1 for r in repeater_rows if r["status"] in ("Active", "Quiet")),
        "stale_repeaters": sum(1 for r in repeater_rows if r["status"] == "Silent"),
        "down_repeaters": sum(1 for r in repeater_rows if r["status"] == "Down"),
        "active_observers": active_bru_obs,
        "total_observers": len(bru_observers),
        "packets_1h": packets_1h,
        "packets_24h": packets_24h,
        "median_snr": median_snr,
        "avg_hops": avg_hops,
        "repeaters": repeater_rows,
        "drivers": drivers,
    }


# ---------------------------------------------------------------------------
# 3. SQLite Persistence & Evolution Queries
# ---------------------------------------------------------------------------
def init_db(conn: sqlite3.Connection):
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS health_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            composite_score REAL NOT NULL,
            score_availability REAL NOT NULL,
            score_reachability REAL NOT NULL,
            score_volume REAL NOT NULL,
            score_rf REAL NOT NULL,
            total_bru_nodes INTEGER,
            total_bru_repeaters INTEGER,
            healthy_repeaters INTEGER,
            stale_repeaters INTEGER,
            down_repeaters INTEGER,
            active_observers INTEGER,
            total_observers INTEGER,
            packets_1h INTEGER,
            packets_24h INTEGER,
            median_snr REAL,
            avg_hops REAL,
            drivers_json TEXT
        );

        CREATE TABLE IF NOT EXISTS repeater_snapshots (
            run_id INTEGER NOT NULL,
            pubkey TEXT NOT NULL,
            name TEXT,
            status TEXT,
            age_hours REAL,
            traffic INTEGER,
            weight REAL,
            observers_heard INTEGER,
            FOREIGN KEY (run_id) REFERENCES health_runs(id)
        );
    """)
    conn.commit()


def save_and_compare(conn: sqlite3.Connection, metrics: dict):
    cur = conn.cursor()
    cur.execute("SELECT * FROM health_runs ORDER BY id DESC LIMIT 1")
    prev_row = cur.fetchone()
    prev_cols = [d[0] for d in cur.description] if cur.description else []
    prev_run = dict(zip(prev_cols, prev_row)) if prev_row else None

    prev_repeaters = {}
    if prev_run:
        cur.execute("SELECT * FROM repeater_snapshots WHERE run_id = ?", (prev_run["id"],))
        r_cols = [d[0] for d in cur.description]
        for row in cur.fetchall():
            item = dict(zip(r_cols, row))
            prev_repeaters[item["pubkey"]] = item

    cur.execute(
        """
        INSERT INTO health_runs (
            timestamp, composite_score, score_availability, score_reachability,
            score_volume, score_rf, total_bru_nodes, total_bru_repeaters,
            healthy_repeaters, stale_repeaters, down_repeaters,
            active_observers, total_observers, packets_1h, packets_24h,
            median_snr, avg_hops, drivers_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            metrics["timestamp"],
            metrics["composite_score"],
            metrics["score_availability"],
            metrics["score_reachability"],
            metrics["score_volume"],
            metrics["score_rf"],
            metrics["total_bru_nodes"],
            metrics["total_bru_repeaters"],
            metrics["healthy_repeaters"],
            metrics["stale_repeaters"],
            metrics["down_repeaters"],
            metrics["active_observers"],
            metrics["total_observers"],
            metrics["packets_1h"],
            metrics["packets_24h"],
            metrics["median_snr"],
            metrics["avg_hops"],
            json.dumps(metrics["drivers"]),
        ),
    )
    run_id = cur.lastrowid

    for r in metrics["repeaters"]:
        cur.execute(
            """
            INSERT INTO repeater_snapshots (
                run_id, pubkey, name, status, age_hours, traffic, weight, observers_heard
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                run_id,
                r["pubkey"],
                r["name"],
                r["status"],
                r["age_hours"],
                r["traffic"],
                r["weight"],
                r["observers_heard"],
            ),
        )
        old = prev_repeaters.get(r["pubkey"])
        if not old:
            r["delta_note"] = "New repeater"
        elif old["status"] != r["status"]:
            r["delta_note"] = f"{old['status']} → {r['status']}"
        else:
            traffic_diff = r["traffic"] - (old["traffic"] or 0)
            r["delta_note"] = f"{traffic_diff:+d} pkts" if traffic_diff != 0 else "Unchanged"

    conn.commit()

    cur.execute(
        "SELECT timestamp, composite_score, score_availability, score_reachability, score_volume, score_rf "
        "FROM health_runs ORDER BY id DESC LIMIT 30"
    )
    history = [
        {
            "timestamp": row[0],
            "composite_score": row[1],
            "score_availability": row[2],
            "score_reachability": row[3],
            "score_volume": row[4],
            "score_rf": row[5],
        }
        for row in reversed(cur.fetchall())
    ]
    return prev_run, history


# ---------------------------------------------------------------------------
# 4. HTML Report Generator
# ---------------------------------------------------------------------------
def fmt_delta(current: float, previous: float | None, unit: str = "") -> str:
    if previous is None:
        return '<span class="delta neutral">First run</span>'
    diff = round(current - previous, 2)
    if diff > 0:
        return f'<span class="delta up">▲ +{diff}{unit}</span>'
    if diff < 0:
        return f'<span class="delta down">▼ {diff}{unit}</span>'
    return f'<span class="delta neutral">■ 0{unit}</span>'


def render_score_gauge(score: float, prev_score: float | None) -> str:
    clamped = max(0.0, min(100.0, float(score)))
    if clamped >= 75:
        stroke_color = "#34d399"
        tone_cls = "good"
        label = "Healthy"
    elif clamped >= 50:
        stroke_color = "#fbbf24"
        tone_cls = "warn"
        label = "Degraded"
    else:
        stroke_color = "#f87171"
        tone_cls = "bad"
        label = "Critical"

    r = 92
    arc_len = math.pi * r
    filled_len = (clamped / 100.0) * arc_len
    delta_html = fmt_delta(score, prev_score)

    return f"""
    <div class="gauge-box {tone_cls}">
      <div class="gauge-header-row">
        <span class="gauge-kicker">COMPOSITE HEALTH SCORE</span>
        {delta_html}
      </div>
      <div class="gauge-main-row">
        <svg viewBox="0 0 228 118" class="gauge-svg" role="img" aria-label="Composite Health Score {score} out of 100">
          <defs>
            <linearGradient id="gaugeGrad" x1="0%" y1="0%" x2="100%" y2="0%">
              <stop offset="0%" stop-color="{stroke_color}" stop-opacity="0.75"/>
              <stop offset="100%" stop-color="{stroke_color}" stop-opacity="1"/>
            </linearGradient>
          </defs>
          <path d="M 22 104 A {r} {r} 0 0 1 206 104" fill="none" stroke="#334155" stroke-width="18" stroke-linecap="round"/>
          <path d="M 22 104 A {r} {r} 0 0 1 206 104" fill="none" stroke="url(#gaugeGrad)" stroke-width="18" stroke-linecap="round"
                stroke-dasharray="{filled_len:.2f} {arc_len:.2f}"/>
          <text x="114" y="78" text-anchor="middle" class="gauge-value">{score}</text>
          <text x="114" y="101" text-anchor="middle" class="gauge-sub">/ 100 · {label}</text>
        </svg>
      </div>
    </div>
    """


def _format_run_date_label(raw_ts: str) -> str:
    dt = parse_timestamp(raw_ts)
    if dt:
        return dt.strftime("%m-%d %H:%M")
    clean = str(raw_ts or "").replace("T", " ")
    return clean[5:16] if len(clean) >= 16 else clean[:16]


def render_svg_sparkline(history: list[dict]) -> str:
    if len(history) < 2:
        return "<p class='muted'>Run the script at least twice to see historical trend curves.</p>"
    w, h = 820, 184
    pad_left, pad_right, pad_top, pad_bottom = 44, 24, 16, 28
    plot_w = w - pad_left - pad_right
    plot_h = h - pad_top - pad_bottom

    scores = [max(0.0, min(100.0, float(pt["composite_score"]))) for pt in history]
    step_x = plot_w / (len(scores) - 1)
    plot_bottom_y = pad_top + plot_h

    grid_svg = []
    for tick in (100, 75, 50, 25, 0):
        y = pad_top + ((100.0 - tick) / 100.0) * plot_h
        dash = ' stroke-dasharray="4 4"' if tick in (75, 50, 25) else ""
        grid_svg.append(
            f'<line x1="{pad_left}" y1="{y:.1f}" x2="{w - pad_right}" y2="{y:.1f}" stroke="#334155" stroke-width="1"{dash}/>'
            f'<text x="{pad_left - 8}" y="{y + 4:.1f}" text-anchor="end" fill="#94a3b8" font-size="11">{tick}</text>'
        )

    max_labels = 6
    stride = max(1, math.ceil((len(scores) - 1) / (max_labels - 1)))
    tick_indices = list(range(0, len(scores), stride))
    if tick_indices[-1] != len(scores) - 1:
        if (len(scores) - 1 - tick_indices[-1]) * step_x < 56 and len(tick_indices) > 1:
            tick_indices[-1] = len(scores) - 1
        else:
            tick_indices.append(len(scores) - 1)

    x_ticks_svg = []
    for idx in tick_indices:
        x = pad_left + idx * step_x
        label_str = html_lib.escape(_format_run_date_label(str(history[idx].get("timestamp", ""))))
        anchor = "start" if idx == 0 else ("end" if idx == len(scores) - 1 else "middle")
        x_ticks_svg.append(
            f'<line x1="{x:.1f}" y1="{plot_bottom_y:.1f}" x2="{x:.1f}" y2="{plot_bottom_y + 4:.1f}" stroke="#64748b" stroke-width="1"/>'
            f'<text x="{x:.1f}" y="{h - 6}" text-anchor="{anchor}" fill="#94a3b8" font-size="10.5">{label_str}</text>'
        )

    coords = []
    dots_svg = []
    for i, sc in enumerate(scores):
        x = pad_left + i * step_x
        y = pad_top + ((100.0 - sc) / 100.0) * plot_h
        coords.append(f"{x:.1f},{y:.1f}")
        dots_svg.append(
            f'<circle cx="{x:.1f}" cy="{y:.1f}" r="3.5" fill="#38bdf8" stroke="#0f172a" stroke-width="1.5">'
            f'<title>Run {i + 1}: {sc}/100 ({html_lib.escape(str(history[i].get("timestamp", "")))})</title></circle>'
        )

    polyline = " ".join(coords)

    return f"""
    <svg viewBox="0 0 {w} {h}" class="sparkline" role="img" aria-label="Graduated score evolution across recent runs with dates">
      {''.join(grid_svg)}
      {''.join(x_ticks_svg)}
      <polyline fill="none" stroke="#38bdf8" stroke-width="3" stroke-linejoin="round" stroke-linecap="round" points="{polyline}" />
      {''.join(dots_svg)}
    </svg>
    """


STATUS_SORT_RANK = {"Active": 3, "Quiet": 2, "Silent": 1, "Down": 0}


def generate_html(metrics: dict, prev_run: dict | None, history: list[dict]):
    score = metrics["composite_score"]
    prev_score = prev_run["composite_score"] if prev_run else None

    driver_items = "".join(
        f'<li class="driver-{kind}">{html_lib.escape(text)}</li>'
        for kind, text in metrics["drivers"]
    ) or '<li class="driver-positive">No notable anomalies or backbone disruptions detected.</li>'

    repeater_trs = []
    for r in metrics["repeaters"]:
        st_lower = r["status"].lower()
        st_cls = "healthy" if st_lower in ("active", "quiet") else ("stale" if st_lower == "silent" else "down")
        safe_name = html_lib.escape(r["name"])
        safe_pk_short = html_lib.escape(r["pubkey"][:12])
        safe_delta = html_lib.escape(r.get("delta_note", "—"))
        node_href = html_lib.escape(repeater_url(r["pubkey"]))
        status_rank = STATUS_SORT_RANK.get(r["status"], -1)
        obs_val = r["observers_heard"]
        obs_display = str(obs_val) if obs_val is not None else "—"
        obs_sort = obs_val if obs_val is not None else -1
        adv_note = f"{r['advert_age_hours']}h" if r["advert_age_hours"] is not None else "—"

        repeater_trs.append(f"""
        <tr>
          <td data-sort="{safe_name.lower()}">
            <a class="node-link" href="{node_href}" target="_blank" rel="noopener noreferrer" title="Open node details on analyzer.on8ar.eu">{safe_name} ↗</a><br>
            <span class="mono">{safe_pk_short}…</span>
          </td>
          <td data-sort="{status_rank}">
            <span class="pill {st_cls}">{html_lib.escape(r['status'])}</span><br>
            <span class="mono">{html_lib.escape(r['advert_status'])} ({html_lib.escape(adv_note)})</span>
          </td>
          <td data-sort="{r['age_hours']}">{r['age_hours']} h</td>
          <td data-sort="{r['traffic']}">{r['traffic']} ({r['relay_1h']}/1h)</td>
          <td data-sort="{r['weight']}"><strong>{r['weight']}</strong></td>
          <td data-sort="{obs_sort}">{obs_display}</td>
          <td data-sort="{safe_delta.lower()}">{safe_delta}</td>
        </tr>
        """)

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Brussels MeshCore Health Index</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 24px; }}
  .container {{ max-width: 1100px; margin: 0 auto; }}
  .disclaimer {{ background: #422006; border: 1px solid #f59e0b; color: #fde68a; padding: 12px 16px; border-radius: 10px; margin-bottom: 20px; font-size: 0.95rem; font-weight: 500; }}
  .header {{ display: flex; justify-content: space-between; align-items: stretch; border-bottom: 1px solid #1e293b; padding-bottom: 20px; margin-bottom: 24px; gap: 24px; flex-wrap: wrap; }}
  .header-meta {{ flex: 1 1 340px; display: flex; flex-direction: column; justify-content: center; }}
  .gauge-box {{ flex: 1.35 1 420px; max-width: 540px; background: #1e293b; border: 1px solid #334155; border-radius: 16px; padding: 14px 22px 12px; display: flex; flex-direction: column; justify-content: space-between; }}
  .gauge-box.good {{ border-color: rgba(52, 211, 153, 0.5); box-shadow: 0 0 28px rgba(52, 211, 153, 0.08); }}
  .gauge-box.warn {{ border-color: rgba(251, 191, 36, 0.5); box-shadow: 0 0 28px rgba(251, 191, 36, 0.08); }}
  .gauge-box.bad  {{ border-color: rgba(248, 113, 113, 0.5); box-shadow: 0 0 28px rgba(248, 113, 113, 0.08); }}
  .gauge-header-row {{ display: flex; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 4px; }}
  .gauge-kicker {{ font-size: 0.78rem; font-weight: 700; letter-spacing: 0.08em; color: #94a3b8; }}
  .gauge-main-row {{ display: flex; align-items: center; justify-content: center; }}
  .gauge-svg {{ width: 100%; max-width: 340px; height: 124px; display: block; margin: 0 auto; }}
  .gauge-value {{ fill: #f8fafc; font-size: 36px; font-weight: 800; }}
  .gauge-sub {{ fill: #94a3b8; font-size: 13px; font-weight: 600; }}
  .gauge-delta {{ font-size: 0.88rem; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 16px; margin-bottom: 24px; }}
  .card {{ background: #1e293b; border-radius: 10px; padding: 16px; }}
  .card h3 {{ margin: 0 0 8px; font-size: 0.9rem; color: #94a3b8; text-transform: uppercase; }}
  .card .val {{ font-size: 1.7rem; font-weight: 700; }}
  .delta {{ font-size: 0.85rem; margin-left: 8px; }}
  .up {{ color: #4ade80; }} .down {{ color: #f87171; }} .neutral {{ color: #94a3b8; }}
  .drivers {{ list-style: none; padding: 0; margin: 0 0 24px; }}
  .drivers li {{ padding: 10px 14px; border-radius: 8px; margin-bottom: 8px; background: #1e293b; border-left: 4px solid #38bdf8; }}
  .drivers li.driver-negative {{ border-left-color: #f87171; }}
  .drivers li.driver-warning {{ border-left-color: #fbbf24; }}
  .drivers li.driver-positive {{ border-left-color: #4ade80; }}
  details.methodology {{ background: #1e293b; border-radius: 10px; margin-bottom: 24px; border: 1px solid #334155; }}
  details.methodology summary {{ list-style: none; cursor: pointer; padding: 14px 18px; font-size: 1.1rem; font-weight: 700; display: flex; align-items: center; justify-content: space-between; user-select: none; }}
  details.methodology summary::-webkit-details-marker {{ display: none; }}
  details.methodology summary::after {{ content: "▾"; color: #94a3b8; font-size: 1rem; transition: transform 0.2s ease; }}
  details.methodology[open] summary::after {{ transform: rotate(180deg); }}
  details.methodology summary:hover {{ color: #38bdf8; }}
  .methodology-body {{ padding: 0 20px 18px; border-top: 1px solid #334155; }}
  .methodology-body p {{ color: #cbd5e1; line-height: 1.5; margin: 14px 0 12px; }}
  .methodology-body ul {{ margin: 0; padding-left: 20px; color: #cbd5e1; line-height: 1.6; }}
  .methodology-body li {{ margin-bottom: 6px; }}
  table {{ width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 10px; overflow: hidden; }}
  th, td {{ padding: 12px 14px; text-align: left; border-bottom: 1px solid #334155; }}
  th {{ background: #0f172a; color: #94a3b8; font-size: 0.85rem; user-select: none; }}
  th.sortable {{ cursor: pointer; transition: color 0.15s ease, background 0.15s ease; }}
  th.sortable:hover {{ color: #f8fafc; background: #162033; }}
  th.sortable::after {{ content: " ↕"; opacity: 0.45; font-size: 0.75rem; }}
  th.sortable.asc::after {{ content: " ▲"; opacity: 1; color: #38bdf8; }}
  th.sortable.desc::after {{ content: " ▼"; opacity: 1; color: #38bdf8; }}
  a.node-link {{ color: #38bdf8; font-weight: 700; text-decoration: none; }}
  a.node-link:hover {{ text-decoration: underline; color: #7dd3fc; }}
  .pill {{ padding: 3px 10px; border-radius: 999px; font-size: 0.8rem; font-weight: 600; }}
  .pill.healthy {{ background: #065f46; color: #6ee7b7; }}
  .pill.stale {{ background: #92400e; color: #fde68a; }}
  .pill.down {{ background: #991b1b; color: #fecaca; }}
  .mono {{ font-family: monospace; font-size: 0.8rem; color: #94a3b8; }}
  .sparkline {{ width: 100%; height: 184px; background: #1e293b; border-radius: 10px; margin-bottom: 24px; }}
</style>
</head>
<body>
<div class="container">
  <div class="disclaimer">
    ⚠️ Disclaimer: This is AI slop and should be taken with a grain of sand.
  </div>

  <div class="header">
    <div class="header-meta">
      <h1>Brussels MeshCore Composite Health Index</h1>
      <p>Source: <code>analyzer.on8ar.eu</code> · Radius: {MAX_RADIUS_KM} km · Run UTC: {html_lib.escape(metrics['timestamp'])} · Mix: {int(PACKET_WEIGHT_SHARE*100)}% Packet/Relay + {int(ADVERT_WEIGHT_SHARE*100)}% EU {EU_ADVERT_INTERVAL_H}h Advert</p>
    </div>
    {render_score_gauge(score, prev_score)}
  </div>

  <div class="grid">
    <div class="card">
      <h3>Weighted Repeater Activity</h3>
      <div class="val">{metrics['score_availability']} / 35 {fmt_delta(metrics['score_availability'], prev_run['score_availability'] if prev_run else None)}</div>
      <p>{metrics['healthy_repeaters']} active/quiet · {metrics['stale_repeaters']} silent · {metrics['down_repeaters']} down</p>
    </div>
    <div class="card">
      <h3>Reachability &amp; Observers</h3>
      <div class="val">{metrics['score_reachability']} / 20 {fmt_delta(metrics['score_reachability'], prev_run['score_reachability'] if prev_run else None)}</div>
      <p>{metrics['active_observers']}/{metrics['total_observers']} BRU observers online</p>
    </div>
    <div class="card">
      <h3>Packet Volume &amp; Flow</h3>
      <div class="val">{metrics['score_volume']} / 20 {fmt_delta(metrics['score_volume'], prev_run['score_volume'] if prev_run else None)}</div>
      <p>{metrics['packets_1h']} pkts (1h) · {metrics['packets_24h']} pkts (24h)</p>
    </div>
    <div class="card">
      <h3>RF &amp; Path Efficiency</h3>
      <div class="val">{metrics['score_rf']} / 25 {fmt_delta(metrics['score_rf'], prev_run['score_rf'] if prev_run else None)}</div>
      <p>Median SNR: {metrics['median_snr']} dB · Avg hops: {metrics['avg_hops']}</p>
    </div>
  </div>

  <details class="methodology">
    <summary>How the Total Score Is Calculated (0–100)</summary>
    <div class="methodology-body">
      <p>
        The composite score is the sum of four weighted pillars covering Brussels repeaters and observers within a <strong>{MAX_RADIUS_KM} km</strong> radius of central Brussels. Each repeater's activity factor blends <strong>{int(PACKET_WEIGHT_SHARE*100)}%</strong> recent packet/relay activity (<strong>Active</strong> &le;{ACTIVE_THRESHOLD_H}h = 1.0, <strong>Quiet</strong> {ACTIVE_THRESHOLD_H}–{QUIET_THRESHOLD_H}h = 0.7 or 0.45 with 0 relays/1h on busy nodes, <strong>Silent</strong> {QUIET_THRESHOLD_H}–{SILENT_THRESHOLD_H}h = 0.3, <strong>Down</strong> &gt;{SILENT_THRESHOLD_H}h = 0.0) and <strong>{int(ADVERT_WEIGHT_SHARE*100)}%</strong> EU <strong>{EU_ADVERT_INTERVAL_H}h</strong> advert health (&le;{STALE_THRESHOLD_H}h = 1.0, {STALE_THRESHOLD_H}–{DOWN_THRESHOLD_H}h = 0.5, &gt;{DOWN_THRESHOLD_H}h = 0.0, or neutral 1.0 if omitted). Each repeater is weighted by cumulative traffic and recent 1-hour relays via <code>1 + 0.15 * (traffic ** 0.65) + 0.35 * (relay_1h ** 0.75)</code>.
      </p>
      <ul>
        <li><strong>Weighted Repeater Activity (0–35 pts):</strong> Traffic- and 1h-relay-weighted average of combined packet/advert repeater factors multiplied by 35.</li>
        <li><strong>Reachability &amp; Observers (0–20 pts):</strong> When per-repeater observer counts are available, 60% share of repeaters heard by &ge;2 observers plus 40% share of active Brussels observers; if observer-per-repeater telemetry is absent in the API payload, falls back to active Brussels observer share, multiplied by 20.</li>
        <li><strong>Packet Volume &amp; Flow (0–20 pts):</strong> Ratio of 1-hour packet volume to the 24-hour hourly average (capped at 1.25&times; baseline), multiplied by 20.</li>
        <li><strong>RF &amp; Path Efficiency (0–25 pts):</strong> 70% normalized median SNR (mapped from -12 dB to +10 dB) plus 30% hop-count efficiency (full credit up to 3 average hops, gently penalized above 3 hops), multiplied by 25.</li>
      </ul>
    </div>
  </details>

  <h2>Notable Events &amp; Score Drivers</h2>
  <ul class="drivers">{driver_items}</ul>

  <h2>Score Evolution (Last {len(history)} Runs)</h2>
  {render_svg_sparkline(history)}

  <h2>Brussels Repeaters (Click Column Header to Sort)</h2>
  <table id="repeaters-table">
    <thead>
      <tr>
        <th class="sortable" data-col="0" data-type="text">Repeater</th>
        <th class="sortable" data-col="1" data-type="num">Packet &amp; Advert Status</th>
        <th class="sortable" data-col="2" data-type="num">Last Packet/Relay</th>
        <th class="sortable" data-col="3" data-type="num">Traffic (1h Relays)</th>
        <th class="sortable desc" data-col="4" data-type="num">Influence Weight</th>
        <th class="sortable" data-col="5" data-type="num">Observers Hearing</th>
        <th class="sortable" data-col="6" data-type="text">Run Evolution</th>
      </tr>
    </thead>
    <tbody>
      {''.join(repeater_trs) or '<tr><td colspan="7">No Brussels repeaters matched filter.</td></tr>'}
    </tbody>
  </table>
</div>
<script>
(function() {{
  const table = document.getElementById("repeaters-table");
  if (!table) return;
  const tbody = table.querySelector("tbody");
  const headers = table.querySelectorAll("th.sortable");

  function cellVal(row, colIdx, type) {{
    const cell = row.children[colIdx];
    const raw = cell ? (cell.getAttribute("data-sort") ?? cell.textContent.trim()) : "";
    if (type === "num") {{
      const num = parseFloat(raw);
      return Number.isNaN(num) ? -Infinity : num;
    }}
    return String(raw).toLowerCase();
  }}

  headers.forEach((th) => {{
    th.addEventListener("click", () => {{
      const colIdx = parseInt(th.getAttribute("data-col"), 10);
      const type = th.getAttribute("data-type") || "text";
      const currentDir = th.classList.contains("asc") ? "asc" : (th.classList.contains("desc") ? "desc" : null);
      const nextDir = currentDir === "desc" ? "asc" : "desc";

      headers.forEach((h) => h.classList.remove("asc", "desc"));
      th.classList.add(nextDir);

      const rows = Array.from(tbody.querySelectorAll("tr")).filter((r) => r.children.length > 1);
      rows.sort((a, b) => {{
        const va = cellVal(a, colIdx, type);
        const vb = cellVal(b, colIdx, type);
        if (va < vb) return nextDir === "asc" ? -1 : 1;
        if (va > vb) return nextDir === "asc" ? 1 : -1;
        return 0;
      }});
      rows.forEach((r) => tbody.appendChild(r));
    }});
  }});
}})();
</script>
</body>
</html>
"""
    HTML_PATH.write_text(html, encoding="utf-8")


def main():
    if "--inspect" in sys.argv:
        inspect_api_schemas()
        return

    metrics = collect_and_score()
    conn = sqlite3.connect(DB_PATH)
    init_db(conn)
    prev_run, history = save_and_compare(conn, metrics)
    conn.close()
    generate_html(metrics, prev_run, history)
    print(f"Brussels Mesh Health Score: {metrics['composite_score']}/100")
    print(f"Saved DB -> {DB_PATH.resolve()} | HTML -> {HTML_PATH.resolve()}")


if __name__ == "__main__":
    main()
