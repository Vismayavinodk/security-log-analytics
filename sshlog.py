"""sshlog.py - parsing and detection helpers for OpenSSH syslog data (Loghub format).

Design notes
------------
* One failed login attempt is logged by sshd as several lines (``Failed password``,
  a PAM ``authentication failure`` line, ``check pass`` ...). To avoid double counting,
  the canonical "failed login" event is the ``Failed password`` line. Everything else
  is used only as supporting evidence.
* ``message repeated N times`` lines (rsyslog compression) are expanded using a
  ``weight`` column, so the counts are not under-reported.
* Syslog timestamps have no year and no timezone. ``parse_lines`` takes the year as a
  parameter, handles Dec -> Jan rollover, and keeps timestamps as naive server time.
"""
from __future__ import annotations

import re

import numpy as np
import pandas as pd

# --------------------------------------------------------------------------- parsing
LINE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[^\s\[:]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)$"
)
IPV4 = r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
IP_ONLY = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
REPEAT = re.compile(r"^message repeated (?P<n>\d+) times: \[ (?P<inner>.*?)\s*\]$")

# (event_type, compiled regex). First match wins, so order matters.
RULES = [
    ("failed_password", re.compile(
        r"^Failed password for (?P<inv>invalid user )?(?P<user>.*?) from " + IPV4 + r" port (?P<port>\d+)")),
    ("failed_none", re.compile(
        r"^Failed none for (?P<inv>invalid user )?(?P<user>.*?) from " + IPV4 + r" port (?P<port>\d+)")),
    ("accepted_login", re.compile(
        r"^Accepted (?P<method>[\w-]+) for (?P<user>\S+) from " + IPV4 + r" port (?P<port>\d+)")),
    ("invalid_user", re.compile(r"^Invalid user (?P<user>.*?) from " + IPV4 + r"\s*$")),
    ("invalid_user_probe", re.compile(r"^input_userauth_request: invalid user (?P<user>.*?) \[preauth\]")),
    ("pam_more_failures", re.compile(
        r"^PAM (?P<n>\d+) more authentication failures?;.*?rhost=(?P<rhost>\S*)(?:\s+user=(?P<user>\S+))?\s*$")),
    ("pam_auth_failure", re.compile(
        r"^pam_unix\(sshd:auth\): authentication failure;.*?rhost=(?P<rhost>\S*)\s*(?:user=(?P<user>\S+))?\s*$")),
    ("pam_check_pass", re.compile(r"^pam_unix\(sshd:auth\): check pass;")),
    ("breakin_warning", re.compile(
        r"^reverse mapping checking getaddrinfo for (?P<rdns>\S+) \[" + IPV4 + r"\] failed")),
    ("breakin_warning", re.compile(
        r"^Address " + IPV4 + r" maps to (?P<rdns>\S+), but this does not map back")),
    ("disconnect", re.compile(
        r"^(?:error: )?Received disconnect from " + IPV4 + r": (?P<code>\d+): (?P<reason>.*?)(?: \[preauth\])?$")),
    ("connection_closed", re.compile(r"^Connection closed by " + IPV4)),
    ("connection_closed", re.compile(r"^fatal: (?:Read from socket|Write) failed: Connection reset by peer")),
    ("bad_protocol", re.compile(r"^Bad protocol version identification .*? from " + IPV4)),
    ("no_ident", re.compile(r"^Did not receive identification string from " + IPV4)),
    ("too_many_failures", re.compile(r"^Disconnecting: Too many authentication failures for (?P<user>\S+)")),
    ("session_opened", re.compile(r"^pam_unix\(sshd:session\): session opened for user (?P<user>\S+) by")),
    ("session_closed", re.compile(r"^pam_unix\(sshd:session\): session closed for user (?P<user>\S+)")),
    ("max_retries_ignored", re.compile(r"^PAM service\(sshd\) ignoring max retries")),
    ("server_status", re.compile(r"^Server listening on ")),
]

COLUMNS = ["line_no", "ts", "host", "proc", "pid", "event", "user", "src_ip", "port",
           "invalid_user", "rdns", "weight", "msg"]


def classify(msg: str) -> tuple[str, dict]:
    """Return (event_type, captured_fields) for one syslog message body."""
    for name, rx in RULES:
        m = rx.match(msg)
        if m:
            return name, m.groupdict()
    return "other", {}


def parse_lines(lines, year: int = 2015):
    """Parse raw syslog lines.

    Returns (events_df, unparsed_df, stats_dict). ``unparsed_df`` holds lines that did not
    look like syslog at all (or had an impossible date); lines that are syslog but match no
    rule are kept as event == "other" so nothing is silently dropped.
    """
    rows, unparsed = [], []
    for i, raw in enumerate(lines):
        raw = raw.rstrip("\r\n")
        m = LINE.match(raw)
        if not m:
            unparsed.append((i, raw))
            continue
        d = m.groupdict()
        msg = d["msg"]
        weight = 1
        rep = REPEAT.match(msg)
        if rep:  # rsyslog: the previous message happened N more times
            weight, msg = int(rep["n"]), rep["inner"]
        event, f = classify(msg)
        rhost = f.get("rhost")
        ip = f.get("ip") or (rhost if rhost and IP_ONLY.match(rhost) else None)
        rows.append({
            "line_no": i, "mon": d["mon"], "day": int(d["day"]), "time": d["time"],
            "host": d["host"], "proc": d["proc"], "pid": d["pid"], "event": event,
            "user": (f.get("user") or "").strip() or None, "src_ip": ip,
            "port": int(f["port"]) if f.get("port") else None,
            "invalid_user": bool(f.get("inv")) or event in ("invalid_user", "invalid_user_probe"),
            "rdns": f.get("rdns") or (rhost if rhost and not IP_ONLY.match(rhost) else None),
            "weight": weight, "msg": msg,
        })
    df = pd.DataFrame(rows)
    bad = pd.DataFrame(unparsed, columns=["line_no", "raw"])
    if df.empty:
        return pd.DataFrame(columns=COLUMNS), bad, {"total_lines": len(lines), "parsed": 0}

    # --- timestamps: infer year, handle Dec -> Jan rollover (assumes chronological order)
    mon_no = pd.to_datetime(df["mon"], format="%b").dt.month
    year_col = year + (mon_no < mon_no.shift(fill_value=mon_no.iloc[0])).cumsum()
    df["ts"] = pd.to_datetime(
        year_col.astype(str) + " " + df["mon"] + " " + df["day"].astype(str) + " " + df["time"],
        format="%Y %b %d %H:%M:%S", errors="coerce")
    bad_ts = df[df["ts"].isna()]
    if len(bad_ts):
        bad = pd.concat([bad, bad_ts[["line_no"]].assign(raw="<invalid date>")], ignore_index=True)
        df = df[df["ts"].notna()]

    # --- attribute IP-less lines (PAM, disconnects, session lines) per sshd connection session.
    # PIDs wrap around across multi-day logs, so split a PID into a new session after a
    # connection-ending event or a >120s idle gap (except session_closed, which arrives on exit).
    has_pid = df["pid"].notna()
    if has_pid.any():
        sub = df.loc[has_pid, ["pid", "ts", "event", "src_ip"]].copy()
        prev_ts = sub.groupby("pid")["ts"].shift(1)
        prev_ev = sub.groupby("pid")["event"].shift(1)
        ended = prev_ev.isin(["disconnect", "connection_closed", "session_closed"])
        idle_gap = (sub["ts"] - prev_ts).dt.total_seconds().gt(120).fillna(True) & (sub["event"] != "session_closed")
        sess_id = (ended | idle_gap).groupby(sub["pid"]).cumsum()
        df.loc[has_pid, "src_ip"] = sub["src_ip"].fillna(sub.groupby(["pid", sess_id])["src_ip"].transform("first"))

    df = df[COLUMNS].reset_index(drop=True)
    stats = {
        "total_lines": len(lines),
        "parsed": len(df),
        "unparsed": len(bad),
        "other_events": int((df["event"] == "other").sum()),
        "exact_duplicate_lines": int(pd.Series([x.rstrip() for x in lines]).duplicated().sum()),
        "lines_without_ip": int(df["src_ip"].isna().sum()),
    }
    return df, bad, stats


def expand(df: pd.DataFrame) -> pd.DataFrame:
    """Repeat rows by ``weight`` so rsyslog-compressed events count correctly."""
    return df.loc[df.index.repeat(df["weight"])].reset_index(drop=True)


# --------------------------------------------------------------------------- analysis
def failed_logins(df: pd.DataFrame) -> pd.DataFrame:
    """Canonical failed-login events (one row per failed password attempt)."""
    return expand(df[df["event"] == "failed_password"])


def hourly_profile(events: pd.DataFrame, col: str = "ts") -> pd.Series:
    return events[col].dt.hour.value_counts().reindex(range(24), fill_value=0).sort_index()


def off_hours(events: pd.DataFrame, start: int = 8, end: int = 20) -> pd.DataFrame:
    """Events whose server-local hour falls outside [start, end)."""
    h = events["ts"].dt.hour
    return events[(h < start) | (h >= end)]


def spike_detect(counts: pd.Series, window: int = 12, thresh: float = 3.5) -> pd.DataFrame:
    """Robust spike detection using a rolling median / MAD (modified z-score).

    Rolling median/MAD is used instead of mean/std because the spikes we look for would
    inflate a mean/std baseline and hide themselves.
    """
    med = counts.rolling(window, min_periods=max(3, window // 3), center=False).median().shift(1)
    mad = (counts - med).abs().rolling(window, min_periods=max(3, window // 3)).median().shift(1)
    scale = np.maximum(1.4826 * mad, 1.0)  # floor: sparse series have MAD == 0
    z = (counts - med) / scale
    out = pd.DataFrame({"count": counts, "baseline": med, "robust_z": z})
    out["is_spike"] = out["robust_z"] > thresh
    return out


def burst_table(failed: pd.DataFrame, window: str = "5min", threshold: int = 10) -> pd.DataFrame:
    """IPs with >= ``threshold`` failed logins inside any sliding ``window``."""
    out = []
    for ip, g in failed.dropna(subset=["src_ip"]).groupby("src_ip"):
        s = pd.Series(1, index=pd.DatetimeIndex(g["ts"]).sort_values())
        roll = s.rolling(window).sum()
        peak = int(roll.max())
        if peak >= threshold:
            end = roll.idxmax()
            out.append({"src_ip": ip, "peak_in_window": peak, "window_end": end,
                        "total_failures": len(g), "distinct_users": g["user"].nunique()})
    cols = ["src_ip", "peak_in_window", "window_end", "total_failures", "distinct_users"]
    if not out:
        return pd.DataFrame(columns=cols)
    return pd.DataFrame(out).sort_values("peak_in_window", ascending=False).reset_index(drop=True)


def attack_style(attempts: int, distinct_users: int, top_user_share: float) -> str:
    """Rough MITRE-style label from the shape of an IP's failures.

    * one account takes most of the guesses  -> password guessing / brute force (T1110.001)
    * many accounts, few guesses each        -> spraying / username enumeration (T1110.003)
    * anything else                          -> generic credential guessing (T1110)
    """
    if attempts < 3:
        return "probe"
    if top_user_share >= 0.8:
        return "brute force on one account (T1110.001)"
    if distinct_users >= 5 and attempts / distinct_users <= 3:
        return "spraying / username enumeration (T1110.003)"
    return "mixed guessing (T1110)"


def success_after_failures(df: pd.DataFrame, min_fail: int = 5, lookback: str = "1h") -> pd.DataFrame:
    """Successful logins preceded by many failures, matched by IP and (as fallback) by user.

    A success after a burst of failures is the highest-value signal in this task: it is
    what a *compromise* looks like. Matching by user as well as IP matters because some
    success lines carry no IP.
    """
    fails = failed_logins(df)
    accepted = df[df["event"] == "accepted_login"]
    wins = accepted if len(accepted) else df[df["event"] == "session_opened"]
    lb = pd.Timedelta(lookback)
    rows = []
    for _, w in wins.iterrows():
        window = fails[(fails["ts"] <= w["ts"]) & (fails["ts"] >= w["ts"] - lb)]
        by_ip = window[window["src_ip"] == w["src_ip"]] if pd.notna(w["src_ip"]) else window.iloc[0:0]
        by_user = window[window["user"] == w["user"]] if w["user"] else window.iloc[0:0]
        rows.append({"ts": w["ts"], "event": w["event"], "user": w["user"], "src_ip": w["src_ip"],
                     "fails_same_ip": len(by_ip), "fails_same_user": len(by_user),
                     "suspicious": max(len(by_ip), len(by_user)) >= min_fail})
    return pd.DataFrame(rows, columns=["ts", "event", "user", "src_ip", "fails_same_ip",
                                       "fails_same_user", "suspicious"])


def ip_features(df: pd.DataFrame) -> pd.DataFrame:
    """One row per source IP, for ranking / anomaly detection."""
    d = df.dropna(subset=["src_ip"])
    f = failed_logins(d)
    g_all = d.groupby("src_ip")
    feats = pd.DataFrame({
        "events": g_all["weight"].sum(),
        "sessions": g_all["pid"].nunique(),
        "first_seen": g_all["ts"].min(),
        "last_seen": g_all["ts"].max(),
        "preauth_disconnects": d[d["event"].isin(["disconnect", "connection_closed"])].groupby("src_ip")["weight"].sum(),
        "no_ident": d[d["event"] == "no_ident"].groupby("src_ip")["weight"].sum(),
        "breakin_warning": d[d["event"] == "breakin_warning"].groupby("src_ip")["weight"].sum(),
    })
    gf = f.groupby("src_ip")
    feats["failures"] = gf.size()
    feats["invalid_user_ratio"] = gf["invalid_user"].mean()
    probes = d[d["event"].isin(["failed_password", "invalid_user"])]
    feats["distinct_users"] = probes.groupby("src_ip")["user"].nunique()
    rdns = d.dropna(subset=["rdns"]).groupby("src_ip")["rdns"].first()
    feats["rdns"] = rdns
    feats = feats.fillna({c: 0 for c in ["preauth_disconnects", "no_ident", "breakin_warning",
                                         "failures", "invalid_user_ratio", "distinct_users"]})
    dur = (feats["last_seen"] - feats["first_seen"]).dt.total_seconds() / 60
    feats["duration_min"] = dur
    feats["fails_per_min"] = feats["failures"] / np.maximum(dur, 1.0)
    feats["fails_per_session"] = feats["failures"] / feats["sessions"].clip(lower=1)
    def _top_user_share(s: pd.Series) -> float:
        vc = s.dropna().value_counts(normalize=True)
        return float(vc.iloc[0]) if len(vc) else 0.0

    top_share = f.groupby("src_ip")["user"].agg(_top_user_share)
    feats["top_user_share"] = top_share
    feats["top_user_share"] = feats["top_user_share"].fillna(0.0)
    feats["attack_style"] = [attack_style(int(a), int(u), float(t)) for a, u, t in
                             zip(feats["failures"], feats["distinct_users"], feats["top_user_share"])]
    return feats.sort_values("failures", ascending=False)


MODEL_COLS = ["failures", "distinct_users", "invalid_user_ratio", "sessions",
              "fails_per_min", "fails_per_session", "duration_min"]


def score_ips(feats: pd.DataFrame, contamination: float = 0.1, seed: int = 42) -> pd.DataFrame:
    """Rank IPs by Isolation Forest anomaly score (higher = more unusual)."""
    from sklearn.ensemble import IsolationForest

    X = np.log1p(feats[MODEL_COLS].clip(lower=0))
    model = IsolationForest(n_estimators=300, contamination=contamination, random_state=seed)
    model.fit(X)
    out = feats.copy()
    out["anomaly_score"] = -model.score_samples(X)  # flip sign: bigger = more anomalous
    out["model_flag"] = model.predict(X) == -1
    return out.sort_values("anomaly_score", ascending=False)


def login_hour_check(wins: pd.DataFrame, business=(8, 20), min_history: int = 5,
                     tol_hours: float = 4.0) -> pd.DataFrame:
    """Flag successful logins at unusual hours - globally *and* against each user's own habit.

    ``outside_business_hours`` is the simple global rule. ``unusual_for_user`` compares the
    login hour with the user's earlier logins (circular mean, so 23:00 and 01:00 are close)
    and is only computed once the user has ``min_history`` earlier logins; until then it is
    ``None`` (no baseline) rather than a guess.
    """
    cols = ["ts", "user", "src_ip", "hour", "outside_business_hours", "history_n",
            "hours_from_usual", "unusual_for_user"]
    rows = []
    for user, g in wins.sort_values("ts").groupby("user"):
        hrs = (g["ts"].dt.hour + g["ts"].dt.minute / 60).to_numpy()
        for i, (_, w) in enumerate(g.iterrows()):
            h, hist = float(hrs[i]), hrs[:i]
            dist, unusual = np.nan, None
            if len(hist) >= min_history:
                usual = (np.angle(np.exp(2j * np.pi * hist / 24).mean()) * 24 / (2 * np.pi)) % 24
                dist = abs((h - usual + 12) % 24 - 12)
                unusual = bool(dist > tol_hours)
            rows.append({"ts": w["ts"], "user": user, "src_ip": w["src_ip"], "hour": int(h),
                         "outside_business_hours": h < business[0] or h >= business[1],
                         "history_n": i, "hours_from_usual": dist, "unusual_for_user": unusual})
    return pd.DataFrame(rows, columns=cols)