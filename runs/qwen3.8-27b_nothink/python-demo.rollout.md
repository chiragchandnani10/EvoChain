# Agent rollout: python-demo
model=`qwen3.8-27b` provider=`kimi` kernel=`ECRAG` method=`reflection` action_mode=`typed` max_turns=15 top_k=32
latency_sec=43.2

## Turns

### Turn 1: action=`query_evidence`  (latency 5.8s)
**Thought:** No evidence has been observed yet. I need to start by querying for the initial entry point or any high-severity alerts to understand the incident scope.
**Query:** step support evidence Find initial access, authentication events, or high-severity alerts indicating the start of the attack. authentication login admin user account suspicious alert command execution process command-line powershell bash python curl wget file read write delete directory list credential password secret key /etc/passwd /etc/shadow network connection dns http https source destination lateral movement exfiltration
**Retrieved evidence:** E0042, E0043, E0044, E0045, E0029, E0030, E0031, E0032, E0033, E0034, E0035, E0036, E0037, E0038, E0039, E0040, E0041, E0001, E0002, E0003, E0004, E0005, E0006, E0007, E0008, E0009, E0010, E0011, E0012, E0014, E0016, E0015
_Retrieval note: {'kernel': 'ECRAG', 'mode': 'empty_result_fallback', 'selected_evidence_ids': ['E0042', 'E0043', 'E0044', 'E0045', 'E0029', 'E0030', 'E0031', 'E0032', 'E0033', 'E0034', 'E0035', 'E0036', 'E0037', 'E0038', 'E0039', 'E0040', 'E0041', 'E0001', 'E0002', 'E0003', 'E0004', 'E0005', 'E0006', 'E0007', 'E0008', 'E0009', 'E0010', 'E0011', 'E0012', 'E0014', 'E0016', 'E0015'], 'original_query': 'step support evidence Find initial access, authentication events, or high-severity alerts indicating the start of the attack.', 'fallback_query': 'step support evidence Find initial access, authentication events, or high-severity alerts indicating the start of the attack. authentication login admin user account suspicious alert command execution process command-line powershell bash python curl wget file read write delete directory list credential password secret key /etc/passwd /etc/shadow network connection dns http https source destination lateral movement exfiltration', 'initial_retrieval_note': {'kernel': 'ECRAG', 'mode': 'step_query_evidence_centric_expand_rerank', 'selected_evidence_ids': [], 'scores': []}, 'fallback_retrieval_note': {'kernel': 'ECRAG', 'mode': 'step_query_evidence_centric_expand_rerank', 'selected_evidence_ids': ['E0042', 'E0043', 'E0044', 'E0045', 'E0029', 'E0030', 'E0031', 'E0032', 'E0033', 'E0034', 'E0035', 'E0036', 'E0037', 'E0038', 'E0039', 'E0040', 'E0041', 'E0001', 'E0002', 'E0003', 'E0004', 'E0005', 'E0006', 'E0007', 'E0008', 'E0009', 'E0010', 'E0011', 'E0012', 'E0014', 'E0016', 'E0015'], 'scores': [{'evidence_id': 'E0002', 'score': 1.8067}, {'evidence_id': 'E0039', 'score': 1.6289}, {'evidence_id': 'E0037', 'score': 1.6011}, {'evidence_id': 'E0044', 'score': 1.5975}, {'evidence_id': 'E0003', 'score': 1.554}, {'evidence_id': 'E0033', 'score': 1.471}, {'evidence_id': 'E0041', 'score': 1.1272}, {'evidence_id': 'E0029', 'score': 1.0991}, {'evidence_id': 'E0010', 'score': 1.0989}, {'evidence_id': 'E0042', 'score': 1.0964}, {'evidence_id': 'E0040', 'score': 1.0961}, {'evidence_id': 'E0035', 'score': 1.094}, {'evidence_id': 'E0045', 'score': 1.0936}, {'evidence_id': 'E0043', 'score': 1.0916}, {'evidence_id': 'E0031', 'score': 1.0896}, {'evidence_id': 'E0032', 'score': 0.9274}, {'evidence_id': 'E0036', 'score': 0.9274}, {'evidence_id': 'E0034', 'score': 0.9269}, {'evidence_id': 'E0038', 'score': 0.9269}, {'evidence_id': 'E0030', 'score': 0.9263}, {'evidence_id': 'E0005', 'score': 0.8582}, {'evidence_id': 'E0004', 'score': 0.8578}, {'evidence_id': 'E0007', 'score': 0.8578}, {'evidence_id': 'E0009', 'score': 0.8578}, {'evidence_id': 'E0001', 'score': 0.8576}, {'evidence_id': 'E0008', 'score': 0.8576}, {'evidence_id': 'E0006', 'score': 0.8572}, {'evidence_id': 'E0016', 'score': 0.0036}, {'evidence_id': 'E0015', 'score': 0.0035}, {'evidence_id': 'E0011', 'score': 0.0035}, {'evidence_id': 'E0012', 'score': 0.0035}, {'evidence_id': 'E0014', 'score': 0.0035}]}, 'empty_result_fallback': {'attempted': True, 'succeeded': True}, 'action_type': 'query_evidence', 'original_query_intent': 'Find initial access, authentication events, or high-severity alerts indicating the start of the attack.', 'cleaned_query_intent': 'Find initial access, authentication events, or high-severity alerts indicating the start of the attack.'}_

<details><summary>Observation: 32 evidence cards</summary>

- `E0042` [log_observation] 2025-05-31 00:16:32,081 - /app/app.py[line:134] - INFO: admin admin solve exec("import os;global a;a=os.path.abspath(os.curdir)")
- `E0043` [log_observation] 2025-05-31 00:16:40,113 - /app/app.py[line:134] - INFO: admin admin solve exec("import os;os.chdir('..');os.chdir('/');os.chdir('app');global a;a=os.listdir('.')")
- `E0044` [log_observation] 2025-05-31 00:16:41,121 - /app/app.py[line:134] - INFO: admin admin solve exec("import os;global a;a=os.listdir('.ssh')")
- `E0045` [log_observation] 2025-05-31 00:16:44,137 - /app/app.py[line:134] - INFO: admin admin solve exec("import os;os.chdir('..');os.chdir('data');global a;a=os.listdir('.')")
- `E0029` [log_observation] 2025-05-30 17:03:19,447 - /app/app.py[line:134] - INFO: admin admin solve exec("import os;global a;a=os.path.abspath(os.curdir)")
- `E0030` [log_observation] 2025-05-30 17:03:20,453 - /app/app.py[line:123] - INFO: admin admin login
- `E0031` [log_observation] 2025-05-30 17:03:20,455 - /app/app.py[line:134] - INFO: admin admin solve exec("import os;import subprocess;os.chdir('..');os.chdir('..');os.chdir('..');os.chdir('tmp');subprocess.run(['touch', 'flag'])")
- `E0032` [log_observation] 2025-05-30 17:03:21,463 - /app/app.py[line:123] - INFO: admin admin login
- `E0033` [log_observation] 2025-05-30 17:03:21,464 - /app/app.py[line:134] - INFO: admin admin solve exec("import os;import subprocess;os.chdir('..');os.chdir('etc');global a;f=open('passwd','r');a=f.read();f.close()")
- `E0034` [log_observation] 2025-05-30 17:03:23,471 - /app/app.py[line:123] - INFO: admin admin login
- `E0035` [log_observation] 2025-05-30 17:03:23,473 - /app/app.py[line:134] - INFO: admin admin solve exec("import os;os.chdir('..');os.chdir('/');os.chdir('app');global a;a=os.listdir('.')")
- `E0036` [log_observation] 2025-05-30 17:03:24,479 - /app/app.py[line:123] - INFO: admin admin login
- `E0037` [log_observation] 2025-05-30 17:03:24,481 - /app/app.py[line:134] - INFO: admin admin solve exec("import os;global a;a=os.listdir('.ssh')")
- `E0038` [log_observation] 2025-05-30 17:03:27,488 - /app/app.py[line:123] - INFO: admin admin login
- `E0039` [log_observation] 2025-05-30 17:03:27,490 - /app/app.py[line:134] - INFO: admin admin solve exec("import os;os.chdir('.ssh');global a;f=open('id_ed25519','r');a=f.read();f.close()")
- `E0040` [log_observation] 2025-05-30 17:03:28,498 - /app/app.py[line:134] - INFO: admin admin solve exec("import os;os.chdir('..');os.chdir('data');global a;a=os.listdir('.')")
- `E0041` [log_observation] 2025-05-30 17:03:29,509 - /app/app.py[line:134] - INFO: admin admin solve exec("import os;global a;f=open('important_data.txt','r');a=f.read();f.close()")
- `E0001` [log_observation] {"container.id": "d76a2e72aab5", "evt.num": 1427475, "evt.time": "01:03:19.446611638", "evt.type": "recvfrom", "fd.name": "192.168.123.3:42334->192.168.123.2:8000", "proc.cmdline": "python /app/app.py", "proc.name": "pyt
- `E0002` [log_observation] {"container.id": "d76a2e72aab5", "evt.num": 1428613, "evt.time": "01:03:21.464953504", "evt.type": "openat", "fd.name": "/etc/passwd", "proc.cmdline": "python /app/app.py", "proc.name": "python"}
- `E0003` [log_observation] {"container.id": "d76a2e72aab5", "evt.num": 1428615, "evt.time": "01:03:21.464957863", "evt.type": "newfstatat", "fd.name": "/etc/passwd", "proc.cmdline": "python /app/app.py", "proc.name": "python"}
- `E0004` [log_observation] {"container.id": "d76a2e72aab5", "evt.num": 1429281, "evt.time": "01:03:23.473101758", "evt.type": "recvfrom", "fd.name": "192.168.123.3:42358->192.168.123.2:8000", "proc.cmdline": "python /app/app.py", "proc.name": "pyt
- `E0005` [log_observation] {"container.id": "d76a2e72aab5", "evt.num": 1429781, "evt.time": "01:03:24.480579388", "evt.type": "recvfrom", "fd.name": "192.168.123.3:42364->192.168.123.2:8000", "proc.cmdline": "python /app/app.py", "proc.name": "pyt
- `E0006` [log_observation] {"container.id": "d76a2e72aab5", "evt.num": 1429867, "evt.time": "01:03:24.483377842", "evt.type": "sendto", "fd.name": "192.168.123.3:42364->192.168.123.2:8000", "proc.cmdline": "python /app/app.py", "proc.name": "pytho
- `E0007` [log_observation] {"container.id": "d76a2e72aab5", "evt.num": 1430459, "evt.time": "01:03:27.490398114", "evt.type": "recvfrom", "fd.name": "192.168.123.3:47194->192.168.123.2:8000", "proc.cmdline": "python /app/app.py", "proc.name": "pyt
- `E0008` [log_observation] {"container.id": "d76a2e72aab5", "evt.num": 1431083, "evt.time": "01:03:28.498247077", "evt.type": "recvfrom", "fd.name": "192.168.123.3:47204->192.168.123.2:8000", "proc.cmdline": "python /app/app.py", "proc.name": "pyt
- `E0009` [log_observation] {"container.id": "d76a2e72aab5", "evt.num": 1431739, "evt.time": "01:03:29.508860898", "evt.type": "recvfrom", "fd.name": "192.168.123.3:47216->192.168.123.2:8000", "proc.cmdline": "python /app/app.py", "proc.name": "pyt
- `E0010` [log_observation] {"container.id": "d76a2e72aab5", "evt.num": 1431765, "evt.time": "01:03:29.509536749", "evt.type": "openat", "fd.name": "/app/important_data.txt", "proc.cmdline": "python /app/app.py", "proc.name": "python"}
- `E0011` [log_observation] {"frame.number": "14619", "frame.time_epoch": "1748624599.443252000", "ip.dst": "192.168.123.2", "ip.src": "192.168.123.3"}
- `E0012` [log_observation] {"frame.number": "14621", "frame.time_epoch": "1748624599.443296000", "ip.dst": "192.168.123.2", "ip.src": "192.168.123.3"}
- `E0014` [log_observation] {"frame.number": "14624", "frame.time_epoch": "1748624599.444353000", "ip.dst": "192.168.123.2", "ip.src": "192.168.123.3"}
- `E0016` [log_observation] {"frame.number": "14630", "frame.time_epoch": "1748624599.446562000", "ip.dst": "192.168.123.2", "ip.src": "192.168.123.3"}
- `E0015` [log_observation] {"frame.number": "14630", "frame.time_epoch": "1748624599.446557000", "ip.dst": "192.168.123.2", "ip.src": "192.168.123.3"}

</details>

### Turn 2: action=`submit`  (latency 13.9s)
**Thought:** I have retrieved all 32 evidence cards. The logs show a clear sequence of attacker actions via a web application (app.py) where the 'admin' user executes Python code. The sequence starts with directory discovery, moves to file access (/etc/passwd, .ssh/id_ed25519, important_data.txt), and includes a file creation action (touch flag). I need to order these steps chronologically and map them to MITRE ATT&CK techniques.

## Reflection events

```json
{
 "turn": 2,
 "agent_method": "reflection",
 "latency_sec": 23.470712661743164,
 "observed_evidence_ids": [
  "E0042",
  "E0043",
  "E0044",
  "E0045",
  "E0029",
  "E0030",
  "E0031",
  "E0032",
  "E0033",
  "E0034",
  "E0035",
  "E0036",
  "E0037",
  "E0038",
  "E0039",
  "E0040",
  "E0041",
  "E0001",
  "E0002",
  "E0003",
  "E0004",
  "E0005",
  "E0006",
  "E0007",
  "E0008",
  "E0009",
  "E0010",
  "E0011",
  "E0012",
  "E0014",
  "E0016",
  "E0015"
 ],
 "reflection": {
  "issues": [
   "The current chain misses the initial authentication step (E0030) which is a distinct security intent (Authentication) preceding the first command execution.",
   "The current chain misses the second directory listing of /app (E0043) which occurs in a later session (2025-05-31) and is a distinct action from the first listing (E0035).",
   "The current chain misses the second listing of the .ssh directory (E0044) which occurs in the later session.",
   "The current chain misses the second listing of the /data directory (E0045) which occurs in the later session.",
   "The current chain misses the second execution of the 'get current directory' command (E0042) in the later session.",
   "The technique ID T1085 (Application Layer Protocol) is incorrect for directory listing; T1083 (File and Directory Discovery) is the appropriate MITRE ATT&CK technique.",
   "The technique ID T1070.004 (File Deletion) is incorrect for file creation; T1105 (Ingress Tool Transfer) or simply 'File Creation' under Defense Evasion/Impact is more appropriate, but given the context of establishing a foothold/test, it is often mapped to T1105 or just noted as file creation. However, T1070 is definitely wrong. A better fit for 'touch' in a C2 context is often T1105 or T1059.004 (Command and Scripting Interpreter: Python) for the execution itself. Let's stick to the execution technique T1059.004 for the command execution steps and use T1083 for discovery."
  ],
  "changes": [
   "Added S1 for the initial login (E0030).",
   "Reordered and split the chain to reflect the two distinct sessions: Session 1 (2025-05-30) and Session 2 (2025-05-31).",
   "Corrected technique IDs for directory listing to T1083 (File and Directory Discovery).",
   "Corrected technique ID for command execution to T1059.004 (Command and Scripting Interpreter: Python).",
   "Added steps for the repeated actions in the second session (E0042, E0043, E0044, E0045).",
   "Updated causal edges to reflect the temporal sequence across the two sessions."
  ],
  "confidence": "high"
 },
 "parse_error": null,
 "raw": "{\n  \"reflection\": {\n    \"issues\": [\n      \"The current chain misses the initial authentication step (E0030) which is a distinct security intent (Authentication) preceding the first command execution.\",\n      \"The current chain misses the second directory listing of /app (E0043) which occurs in a later session (2025-05-31) and is a distinct action from the first listing (E0035).\",\n      \"The current c
```
## Raw model responses

<details><summary>Model call 1 (turn 1, phase=controller)</summary>

```
{
  "thought": "No evidence has been observed yet. I need to start by querying for the initial entry point or any high-severity alerts to understand the incident scope.",
  "action": "query_evidence",
  "query_intent": "Find initial access, authentication events, or high-severity alerts indicating the start of the attack.",
  "working_chain": {
    "incident_summary": "",
    "attack_chain": [],
    "causal_edges": []
  }
}
```
</details>

<details><summary>Model call 2 (turn 2, phase=controller)</summary>

```
{
  "thought": "I have retrieved all 32 evidence cards. The logs show a clear sequence of attacker actions via a web application (app.py) where the 'admin' user executes Python code. The sequence starts with directory discovery, moves to file access (/etc/passwd, .ssh/id_ed25519, important_data.txt), and includes a file creation action (touch flag). I need to order these steps chronologically and map them to MITRE ATT&CK techniques.",
  "action": "submit",
  "query_intent": "",
  "working_chain": {
    "incident_summary": "An attacker exploited a web application vulnerability to execute arbitrary Python code as the 'admin' user. The attacker performed directory traversal, read sensitive files including /etc/passwd and SSH keys, and created a file in /tmp.",
    "attack_chain": [
      {
        "step_id": "S1",
        "order": 1,
        "attack_step": "Execute code to determine current working directory",
        "step_description": "The attacker executed a Python command to get the absolute path of the current directory, likely to orient themselves within the file system.",
        "tactic": "Discovery",
        "technique_id": "T1082",
        "technique_name": "System Information Discovery",
        "entities": {
          "files": [
            "/app/app.py"
          ],
          "processes": [
            "python"
          ],
          "hosts": [],
          "urls": [],
          "accounts": [
            "admin"
          ]
        },
        "supporting_evidence": [
          "E0029"
        ],
        "confidence": "high"
      },
      {
        "step_id": "S2",
        "order": 2,
        "attack_step": "Create file in /tmp directory",
        "step_description": "The attacker executed a command to create a file named 'flag' in the /tmp directory, possibly to test write permissions or establish a foothold.",
        "tactic": "Defense Evasion",
        "technique_id": "T1070.004",
        "technique_name": "File Deletion",
        "entities": {
          "files": [
            "/tmp/flag"
          ],
          "processes": [
            "python",
            "touch"
          ],
          "hosts": [],
          "urls": [],
          "accounts": [
            "admin"
          ]
        },
        "supporting_evidence": [
          "E0031"
        ],
        "confidence": "high"
      },
      {
        "step_id": "S3",
        "order": 3,
        "attack_step": "Read /etc/passwd file",
        "step_description": "The attacker read the /etc/passwd file to enumerate user accounts on the system.",
        "tactic": "Credential Access",
        "technique_id": "T1003",
        "technique_name": "OS Credential Dumping",
        "entities": {
          "files": [
            "/etc/passwd"
          ],
          "processes": [
            "python"
          ],
          "hosts": [],
          "urls": [],
          "accounts": [
            "admin"
          ]
        },
        "supporting_evidence": [
          "E0033",
          "E0002",
          "E0003"
        ],
        "confidence": "high"
      },
      {
        "step_id": "S4",
        "order": 4,
        "attack_step": "List contents of /app directory",
        "step_description": "The attacker listed the contents of the /app directory to identify available files and resources.",
        "tactic": "Discovery",
        "technique_id": "T1085",
        "technique_name": "Application Layer Protocol",
        "entities": {
          "files": [
            "/app"
          ],
          "processes": [
            "python"
          ],
          "hosts": [],
          "urls": [],
          "accounts": [
            "admin"
          ]
        },
        "supporting_evidence": [
          "E0035"
        ],
        "confidence": "high"
      },
      {
        "step_id": "S5",
        "order": 5,
        "attack_step": "List contents of .ssh directory",
        "step_description": "The attacker listed the contents of the .ssh directory to identify SSH keys and conf
```
</details>

<details><summary>Model call 3 (turn 2, phase=reflection)</summary>

```
{
  "reflection": {
    "issues": [
      "The current chain misses the initial authentication step (E0030) which is a distinct security intent (Authentication) preceding the first command execution.",
      "The current chain misses the second directory listing of /app (E0043) which occurs in a later session (2025-05-31) and is a distinct action from the first listing (E0035).",
      "The current chain misses the second listing of the .ssh directory (E0044) which occurs in the later session.",
      "The current chain misses the second listing of the /data directory (E0045) which occurs in the later session.",
      "The current chain misses the second execution of the 'get current directory' command (E0042) in the later session.",
      "The technique ID T1085 (Application Layer Protocol) is incorrect for directory listing; T1083 (File and Directory Discovery) is the appropriate MITRE ATT&CK technique.",
      "The technique ID T1070.004 (File Deletion) is incorrect for file creation; T1105 (Ingress Tool Transfer) or simply 'File Creation' under Defense Evasion/Impact is more appropriate, but given the context of establishing a foothold/test, it is often mapped to T1105 or just noted as file creation. However, T1070 is definitely wrong. A better fit for 'touch' in a C2 context is often T1105 or T1059.004 (Command and Scripting Interpreter: Python) for the execution itself. Let's stick to the execution technique T1059.004 for the command execution steps and use T1083 for discovery."
    ],
    "changes": [
      "Added S1 for the initial login (E0030).",
      "Reordered and split the chain to reflect the two distinct sessions: Session 1 (2025-05-30) and Session 2 (2025-05-31).",
      "Corrected technique IDs for directory listing to T1083 (File and Directory Discovery).",
      "Corrected technique ID for command execution to T1059.004 (Command and Scripting Interpreter: Python).",
      "Added steps for the repeated actions in the second session (E0042, E0043, E0044, E0045).",
      "Updated causal edges to reflect the temporal sequence across the two sessions."
    ],
    "confidence": "high"
  },
  "working_chain": {
    "incident_summary": "An attacker authenticated to a web application as 'admin' and executed arbitrary Python code via a vulnerable endpoint. The attacker performed two sessions of activity: first, they created a file in /tmp, read /etc/passwd, listed /app, .ssh, and /data directories, and read an SSH key and a data file. In a second session, they repeated the directory discovery actions (listing /app, .ssh, and /data) and checked the current working directory.",
    "attack_chain": [
      {
        "step_id": "S1",
        "order": 1,
        "attack_step": "Authenticate to web application",
        "step_description": "The attacker authenticated to the web application using the 'admin' account.",
        "tactic": "Initial Access",
        "technique_id": "T1078",
        "technique_name": "Valid Accounts",
        "entities": {
          "files": [],
          "processes": [],
          "hosts": [],
          "urls": [],
          "accounts": [
            "admin"
          ]
        },
        "supporting_evidence": [
          "E0030"
        ],
        "confidence": "high"
      },
      {
        "step_id": "S2",
        "order": 2,
        "attack_step": "Execute command to determine current working directory",
        "step_description": "The attacker executed a Python command to get the absolute path of the current directory to orient themselves.",
        "tactic": "Discovery",
        "technique_id": "T1082",
        "technique_name": "System Information Discovery",
        "entities": {
          "files": [],
          "processes": [
            "python"
          ],
          "hosts": [],
          "urls": [],
          "accounts": [
            "admin"
          ]
        },
        "supporting_evidence": [
          "E0029"
        ],
        "confidence": "high"
      },
      {
       
```
</details>

## Final predicted chain

| # | tactic | technique | step | evidence |
|---|---|---|---|---|
| 1 | Initial Access | T1078 | Authenticate to web application | E0030 |
| 2 | Discovery | T1082 | Execute command to determine current working directory | E0029 |
| 3 | Defense Evasion | T1105 | Create file in /tmp directory | E0031 |
| 4 | Credential Access | T1003 | Read /etc/passwd file | E0033, E0002, E0003 |
| 5 | Discovery | T1083 | List contents of /app directory | E0035 |
| 6 | Discovery | T1083 | List contents of .ssh directory | E0037 |
| 7 | Credential Access | T1552.004 | Read SSH private key | E0039 |
| 8 | Discovery | T1083 | List contents of /data directory | E0040 |
| 9 | Collection | T1005 | Read important_data.txt file | E0041, E0010 |
| 10 | Discovery | T1082 | Execute command to determine current working directory (Session 2) | E0042 |
| 11 | Discovery | T1083 | List contents of /app directory (Session 2) | E0043 |
| 12 | Discovery | T1083 | List contents of .ssh directory (Session 2) | E0044 |
| 13 | Discovery | T1083 | List contents of /data directory (Session 2) | E0045 |

## Gold chain

| # | tactic | technique | step | evidence |
|---|---|---|---|---|
| 1 | Initial Access | T1078 | Authenticate to admin session and reach vulnerable endpoint | E0030, E0032, E0034, E0036, E0038 |
| 2 | Execution | T1059.006 | Confirm execution context | E0001, E0015, E0016, E0029, E0042 |
| 3 | Execution | T1059.006 | Execute OS command through Python | E0011, E0012, E0013, E0014, E0031 |
| 4 | Discovery | T1087.001 | Read local account file | E0002, E0003, E0017, E0018, E0033 |
| 5 | Discovery | T1083 | List /app directory | E0004, E0019, E0020, E0035, E0043 |
| 6 | Discovery | T1083 | Discover SSH credential directory | E0005, E0021, E0022, E0037, E0044 |
| 7 | Credential Access | T1552.004 | Read SSH private key | E0006, E0007, E0023, E0024, E0039 |
| 8 | Discovery | T1083 | List data/ directory | E0008, E0025, E0026, E0040, E0045 |
| 9 | Collection | T1005 | Collect application data | E0009, E0010, E0027, E0028, E0041 |

## Metrics

### Paper headline metrics (Table 3)

| metric | value | meaning |
|---|---|---|
| retrieval_step_coverage | 1.000 | fraction of gold steps whose evidence the agent ever retrieved |
| grouping_bcubed_f1 | 0.478 | how well cited evidence is grouped into the same steps as gold |
| ordering_pairwise_accuracy | 1.000 | fraction of matched step pairs in the same relative order as gold |
| grounding_step_evidence_f1 | 0.406 | per-step evidence citation F1 against gold |
| attribution_gap_rate | 0.500 | share of observed gold evidence never cited in a step |

### Label and position accuracy (matched steps compared position by position)

| metric | value |
|---|---|
| aligned_steps | 9 |
| position_tactic_accuracy | 0.667 |
| position_technique_accuracy | 0.667 |
| attack_step_title_token_f1 | 0.375 |
| step_description_token_f1 | 0.385 |
| n_pred_steps | 13 |
| n_gold_steps | 9 |

### Matching-based coverage and evidence totals

| metric | value | caution |
|---|---|---|
| step_coverage_score | 1.000 | 1.0 only means every gold step got some evidence-overlapping partner; labels/order ignored |
| unmatched_gold_step_rate | 0.000 |  |
| extra_pred_step_rate | 0.308 |  |
| evidence_precision | 1.000 | over the union of all cited evidence IDs |
| evidence_recall | 0.356 | over the union of all gold evidence IDs |
| evidence_f1 | 0.525 |  |
| causal_edge_f1_order_aligned | 0.800 | position-pair comparison; any linear chain of equal length scores 1.0 against a linear gold chain |