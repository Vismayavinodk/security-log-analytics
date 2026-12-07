# SSH Server & Authentication Log Analysis

End-to-end exploratory security analysis of public OpenSSH syslog data (`LabSZ` host from the [Loghub](https://github.com/logpai/loghub) dataset, `2015-12-10` to `2016-01-07`, 28 days / 655,147 raw lines).

## Objectives
- **Clean & parse raw syslog** into structured events with full line-accounting (parsed, unmatched `other`, malformed, rsyslog repeat expansions, and connection-scoped IP attribution).
- **Failed logins:** quantify volume, valid-vs-invalid username targeting, and top targeted accounts.
- **Top sources:** profile source IPs by volume, speed, username diversity, and MITRE ATT&CK credential-access style (`T1110.001` password guessing vs `T1110.003` spraying/enumeration).
- **Activity spikes:** detect surges using a causal rolling median/MAD baseline (`robust z > 3.5`) and attribute each incident wave to its driving IPs.
- **Unusual login hours:** evaluate both attack traffic and successful logins against static business hours (`08:00-20:00`) and each user's circular-mean historical login hour.
- **Beyond basics:** 5-minute burst detection, post-failure login compromise check (`T1078`), and Isolation Forest anomaly ranking compared against threshold rules.

## Key Findings (`data/SSH.log`)
- **Parsing & data quality:** 655,147 / 655,147 lines parsed (`0` malformed); only `16` lines (`0.002%`) fell into `other`; rsyslog `message repeated N times` expansion recovered **147,044** compressed failed attempts.
- **Failed logins:** **344,631** failed attempts from **1,008** source IPs across **1,745** distinct usernames (`94.0%` targeted `root`, `5.8%` targeted non-existent usernames).
- **Top sources:** `59.63.188.30` alone generated **86,294** attempts (`25.0%` of all failures); the top 3 IPs caused `44.8%` and the top 10 caused `74.9%`.
- **Spikes & bursts:** **35** hourly spike incidents (`robust z > 3.5`, peak `5,638` attempts/hour on `2016-01-04`), and **186** IPs hit `>= 10` failures inside a 5-minute sliding window (peak `240` attempts / 5 min). **88** IPs matched password-spraying / enumeration (`T1110.003`).
- **Unusual hours & compromise check:** `52.3%` of failed attempts occurred outside `08:00-20:00` (peaking at `04:00`). Among **182** accepted logins across 9 users, `54` (`29.7%`) were outside business hours and `57` deviated `> 4h` from that user's personal baseline; **1** login (`curi` on `2015-12-20 17:26:55` from `123.255.103.142`) was preceded by 5 recent failures.

## Project Structure
- `ssh_log_analysis.ipynb` — Executed analysis notebook with tables, charts, findings, recommendations, and limitations.
- `sshlog.py` — Reusable parsing, session-scoped PID attribution, spike/burst detection, login-hour baseline, and Isolation Forest scoring helpers.
- `tests/test_sshlog.py` — Unit tests for syslog parsing, year rollover, PID reuse isolation, empty usernames, circular-mean hours, and spike/burst detection.
- `outputs/figures/` — Saved high-DPI charts (`01_targeted_accounts.png` through `06_ip_behaviour.png`).
- `outputs/` — Exported `ip_summary.csv` and `spike_incidents.csv`.

## Reproducing
```bash
pip install -r requirements.txt
pytest -v
```
Open and run `ssh_log_analysis.ipynb` top-to-bottom (uses `data/SSH.log` when present, or automatically falls back to downloading Loghub's 2,000-line sample `data/OpenSSH_2k.log`).

