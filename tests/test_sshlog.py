"""Unit tests for sshlog parsing, attribution, and detection helpers."""
from __future__ import annotations

import pandas as pd

import sshlog as s


def test_parse_repeat_expansion_and_rollover():
    lines = [
        "Dec 31 23:59:58 LabSZ sshd[100]: Failed password for root from 1.2.3.4 port 1111 ssh2",
        "Jan  1 00:00:02 LabSZ sshd[100]: message repeated 4 times: [ Failed password for root from 1.2.3.4 port 1111 ssh2 ]",
        "Jan  1 00:00:03 LabSZ sshd[100]: Received disconnect from 1.2.3.4: 11: Bye Bye [preauth]",
        "not a syslog line",
    ]
    df, bad, stats = s.parse_lines(lines, year=2015)
    assert stats["total_lines"] == 4
    assert stats["parsed"] == 3
    assert stats["unparsed"] == 1
    assert len(bad) == 1
    assert df["ts"].iloc[0].year == 2015
    assert df["ts"].iloc[1].year == 2016
    failed = s.failed_logins(df)
    assert len(failed) == 5


def test_pid_reuse_does_not_leak_ip_across_sessions():
    lines = [
        "Dec 10 08:00:00 LabSZ sshd[42]: Accepted password for alice from 10.0.0.1 port 5000 ssh2",
        "Dec 10 08:00:00 LabSZ sshd[42]: pam_unix(sshd:session): session opened for user alice by (uid=0)",
        "Dec 10 09:30:00 LabSZ sshd[42]: pam_unix(sshd:session): session closed for user alice",
        "Dec 20 12:00:00 LabSZ sshd[42]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=  user=root",
        "Dec 20 12:00:02 LabSZ sshd[42]: Failed password for root from 203.0.113.9 port 6000 ssh2",
        "Dec 20 12:00:03 LabSZ sshd[42]: Received disconnect from 203.0.113.9: 11: Bye Bye [preauth]",
    ]
    df, _, _ = s.parse_lines(lines, year=2015)
    assert df.loc[df["event"] == "session_opened", "src_ip"].iloc[0] == "10.0.0.1"
    assert df.loc[df["event"] == "session_closed", "src_ip"].iloc[0] == "10.0.0.1"
    assert df.loc[df["event"] == "pam_auth_failure", "src_ip"].iloc[0] == "203.0.113.9"


def test_ip_features_handles_empty_username():
    lines = [
        "Dec 10 10:00:00 LabSZ sshd[55]: Failed password for invalid user  from 198.51.100.7 port 1234 ssh2",
        "Dec 10 10:00:01 LabSZ sshd[56]: Failed password for root from 198.51.100.8 port 1235 ssh2",
    ]
    df, _, _ = s.parse_lines(lines, year=2015)
    feats = s.ip_features(df)
    assert feats.loc["198.51.100.7", "failures"] == 1
    assert feats.loc["198.51.100.7", "top_user_share"] == 0.0
    assert feats.loc["198.51.100.8", "top_user_share"] == 1.0


def test_success_after_failures_no_double_count():
    lines = [
        "Dec 10 10:00:00 LabSZ sshd[70]: Failed password for bob from 192.0.2.5 port 2222 ssh2",
        "Dec 10 10:00:01 LabSZ sshd[70]: message repeated 4 times: [ Failed password for bob from 192.0.2.5 port 2222 ssh2 ]",
        "Dec 10 10:01:00 LabSZ sshd[71]: Accepted password for bob from 192.0.2.5 port 2223 ssh2",
        "Dec 10 10:01:00 LabSZ sshd[71]: pam_unix(sshd:session): session opened for user bob by (uid=0)",
    ]
    df, _, _ = s.parse_lines(lines, year=2015)
    sus = s.success_after_failures(df, min_fail=5, lookback="1h")
    assert len(sus) == 1
    assert bool(sus["suspicious"].iloc[0]) is True
    assert sus["fails_same_ip"].iloc[0] == 5


def test_login_hour_check_circular_midnight():
    ts = pd.to_datetime([
        "2015-12-10 23:30:00",
        "2015-12-11 00:15:00",
        "2015-12-12 23:45:00",
        "2015-12-13 00:30:00",
        "2015-12-14 23:50:00",
        "2015-12-15 00:10:00",
        "2015-12-16 12:00:00",
    ])
    wins = pd.DataFrame({"ts": ts, "user": "nightowl", "src_ip": "10.0.0.2"})
    out = s.login_hour_check(wins, business=(8, 20), min_history=5, tol_hours=4.0)
    assert out["unusual_for_user"].iloc[:5].isna().all()
    assert bool(out["unusual_for_user"].iloc[5]) is False  # 00:10 is close to ~00:00
    assert bool(out["unusual_for_user"].iloc[6]) is True   # 12:00 is ~12h from midnight


def test_spike_and_burst_detect():
    idx = pd.date_range("2015-12-10 00:00", periods=20, freq="1h")
    counts = pd.Series([5] * 15 + [100] + [5] * 4, index=idx)
    sp = s.spike_detect(counts, window=6, thresh=3.5)
    assert sp["is_spike"].sum() == 1
    assert sp.index[sp["is_spike"]][0] == idx[15]

    lines = [
        f"Dec 10 05:00:{sec:02d} LabSZ sshd[{100+sec}]: Failed password for root from 203.0.113.50 port 1000 ssh2"
        for sec in range(12)
    ]
    df, _, _ = s.parse_lines(lines, year=2015)
    bursts = s.burst_table(s.failed_logins(df), window="5min", threshold=10)
    assert len(bursts) == 1
    assert bursts["src_ip"].iloc[0] == "203.0.113.50"
    assert bursts["peak_in_window"].iloc[0] == 12

