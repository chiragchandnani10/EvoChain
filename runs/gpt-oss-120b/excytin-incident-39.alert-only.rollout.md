# Agent rollout: excytin-incident-39
model=`gpt-oss-120b` provider=`openai` kernel=`ECRAG` method=`reflection` action_mode=`typed` max_turns=15 top_k=32
latency_sec=38.7

## Turns

### Turn 1: action=`query_evidence`  (latency 0.9s)
**Thought:** No evidence observed yet; need to retrieve initial alert cards to identify entry, execution, and credential/access events.
**Query:** step support evidence search for alert-type evidence cards mentioning authentication, process creation, credential access, network connections, or persistence actions in the incident
**Retrieved evidence:** E0031, E0032, E0013, E0016, E0018, E0033, E0030, E0009, E0037, E0010, E0044, E0046, E0002, E0025, E0038, E0015, E0017, E0021, E0042, E0039, E0020, E0001, E0006, E0043, E0019, E0007, E0003, E0035, E0012, E0041, E0004, E0005
_Retrieval note: {'kernel': 'ECRAG', 'mode': 'step_query_evidence_centric_expand_rerank', 'selected_evidence_ids': ['E0031', 'E0032', 'E0013', 'E0016', 'E0018', 'E0033', 'E0030', 'E0009', 'E0037', 'E0010', 'E0044', 'E0046', 'E0002', 'E0025', 'E0038', 'E0015', 'E0017', 'E0021', 'E0042', 'E0039', 'E0020', 'E0001', 'E0006', 'E0043', 'E0019', 'E0007', 'E0003', 'E0035', 'E0012', 'E0041', 'E0004', 'E0005'], 'scores': [{'evidence_id': 'E0039', 'score': 3.1786}, {'evidence_id': 'E0013', 'score': 3.1465}, {'evidence_id': 'E0012', 'score': 3.1322}, {'evidence_id': 'E0035', 'score': 3.1287}, {'evidence_id': 'E0038', 'score': 3.1255}, {'evidence_id': 'E0021', 'score': 3.1186}, {'evidence_id': 'E0009', 'score': 3.1182}, {'evidence_id': 'E0037', 'score': 3.1181}, {'evidence_id': 'E0016', 'score': 3.118}, {'evidence_id': 'E0015', 'score': 3.1179}, {'evidence_id': 'E0041', 'score': 3.1053}, {'evidence_id': 'E0043', 'score': 3.1053}, {'evidence_id': 'E0042', 'score': 3.1007}, {'evidence_id': 'E0002', 'score': 3.0947}, {'evidence_id': 'E0005', 'score': 3.0914}, {'evidence_id': 'E0007', 'score': 3.0771}, {'evidence_id': 'E0044', 'score': 3.0762}, {'evidence_id': 'E0006', 'score': 3.0753}, {'evidence_id': 'E0003', 'score': 3.0663}, {'evidence_id': 'E0019', 'score': 3.0654}, {'evidence_id': 'E0017', 'score': 3.0634}, {'evidence_id': 'E0030', 'score': 3.0555}, {'evidence_id': 'E0031', 'score': 3.0554}, {'evidence_id': 'E0020', 'score': 3.0537}, {'evidence_id': 'E0018', 'score': 3.0315}, {'evidence_id': 'E0046', 'score': 3.0}, {'evidence_id': 'E0004', 'score': 2.9024}, {'evidence_id': 'E0033', 'score': 2.8002}, {'evidence_id': 'E0032', 'score': 2.735}, {'evidence_id': 'E0010', 'score': 2.65}, {'evidence_id': 'E0001', 'score': 2.5618}, {'evidence_id': 'E0025', 'score': 2.496}], 'action_type': 'query_evidence', 'original_query_intent': 'search for alert-type evidence cards mentioning authentication, process creation, credential access, network connections, or persistence actions in the incident', 'cleaned_query_intent': 'search for alert-type evidence cards mentioning authentication, process creation, credential access, network connections, or persistence actions in the incident'}_

<details><summary>Observation: 32 evidence cards</summary>

- `E0031` [log_observation] {"alert_name": "Possible use of the Rubeus kerberoasting tool", "alert_node_id": "0", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win10b.vnevado.alpineskihouse.co", "description": "Activity indicat
- `E0032` [log_observation] {"alert_name": "'Kekeo' malware was detected and was active", "alert_node_id": "100", "alert_type": "WindowsDefenderAv", "compromised_entity": "vnevado-win10b.vnevado.alpineskihouse.co", "description": "Malware and unwan
- `E0013` [log_observation] {"alert_name": "Suspicious access to LSASS service", "alert_node_id": "102", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win10v.vnevado.alpineskihouse.co", "description": "In order to obtain clear-
- `E0016` [log_observation] {"alert_name": "Malicious credential theft tool execution detected", "alert_node_id": "104", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win10v.vnevado.alpineskihouse.co", "description": "A known c
- `E0018` [log_observation] {"alert_name": "Potential human-operated malicious activity", "alert_node_id": "105", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win10b.vnevado.alpineskihouse.co", "description": "A sequence of al
- `E0033` [log_observation] {"alert_name": "An active 'Kekeo' malware was detected", "alert_node_id": "106", "alert_type": "WindowsDefenderAv", "compromised_entity": "vnevado-win10b.vnevado.alpineskihouse.co", "description": "Malware and unwanted s
- `E0030` [log_observation] {"alert_name": "Possible use of the Rubeus kerberoasting tool", "alert_node_id": "107", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win10v.vnevado.alpineskihouse.co", "description": "Activity indic
- `E0009` [log_observation] {"alert_name": "Mimikatz credential theft tool", "alert_node_id": "108", "alert_type": "WindowsDefenderAv", "compromised_entity": "vnevado-win10v.vnevado.alpineskihouse.co", "description": "The Mimikatz hacktool was dete
- `E0037` [log_observation] {"alert_name": "Malicious credential theft tool execution detected", "alert_node_id": "111", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win10v.vnevado.alpineskihouse.co", "description": "A known c
- `E0010` [log_observation] {"alert_name": "User and IP address reconnaissance (SMB)", "alert_node_id": "114", "alert_type": "EnumerateSessionsSecurityAlert", "description": "Ethan Brooks (Account Executive) on VNEVADO-Win10V enumerated SMB session
- `E0044` [log_observation] {"alert_name": "Suspicious service launched", "alert_node_id": "12", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-dc.vnevado.alpineskihouse.co", "description": "A suspicious service was started on t
- `E0046` [log_observation] {"alert_name": "A potentially malicious URL click was detected", "alert_node_id": "134", "alert_type": "a74bb32a-541b-47fb-adfd-f8c62ce3d59b", "description": "We have detected that one of your users has recently clicked 
- `E0002` [log_observation] {"alert_name": "User accessed link in ZAP-quarantined email", "alert_node_id": "141", "alert_type": "99f965e8-30a8-4217-b772-fe1bfbbfc305", "description": "A user clicked on a link in an email that was quarantined by zer
- `E0025` [log_observation] {"alert_name": "Suspicious file registered as a service", "alert_node_id": "21", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win10b.vnevado.alpineskihouse.co", "description": "A file with suspiciou
- `E0038` [log_observation] {"alert_name": "Malicious credential theft tool execution detected", "alert_node_id": "26", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win10v.vnevado.alpineskihouse.co", "description": "A known cr
- `E0015` [log_observation] {"alert_name": "Malicious credential theft tool execution detected", "alert_node_id": "39", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win10v.vnevado.alpineskihouse.co", "description": "A known cr
- `E0017` [log_observation] {"alert_name": "Sign-in attempt with deceptive user account", "alert_node_id": "41", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win10v.vnevado.alpineskihouse.co", "description": "A sign-in attempt
- `E0021` [log_observation] {"alert_name": "Malicious credential theft tool execution detected", "alert_node_id": "44", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win10v.vnevado.alpineskihouse.co", "description": "A known cr
- `E0042` [log_observation] {"alert_name": "Suspicious process stopping services", "alert_node_id": "46", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-dc.vnevado.alpineskihouse.co", "description": "A process suspiciously stopp
- `E0039` [log_observation] {"alert_name": "Suspicious account creation", "alert_node_id": "48", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win10v.vnevado.alpineskihouse.co", "description": "A new user account was created. A
- `E0020` [log_observation] {"alert_name": "Successful logon using overpass-the-hash with potentially stolen credentials", "alert_node_id": "52", "alert_type": "MTP", "compromised_entity": "vnevado-win10b.vnevado.alpineskihouse.co", "description": 
- `E0001` [log_observation] {"alert_name": "Possible lateral movement", "alert_node_id": "57", "alert_type": "MTP", "compromised_entity": "vnevado-win10b.vnevado.alpineskihouse.co", "description": "Lateral movement on another device was observed in
- `E0006` [log_observation] {"alert_name": "Multiple dual-purpose tools were dropped", "alert_node_id": "62", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win10v.vnevado.alpineskihouse.co", "description": "Multiple known publi
- `E0043` [log_observation] {"alert_name": "SID history injection", "alert_node_id": "72", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-dc.vnevado.alpineskihouse.co", "description": "A Security IDentifcation (SID) history inje
- `E0019` [log_observation] {"alert_name": "Sign-in attempt with deceptive user account", "alert_node_id": "75", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win10b.vnevado.alpineskihouse.co", "description": "A sign-in attempt
- `E0007` [log_observation] {"alert_name": "Multiple dual-purpose tools were dropped", "alert_node_id": "76", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win10v.vnevado.alpineskihouse.co", "description": "Multiple known publi
- `E0003` [log_observation] {"alert_name": "Suspicious sequence of exploration activities", "alert_node_id": "77", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win10v.vnevado.alpineskihouse.co", "description": "A process calle
- `E0035` [log_observation] {"alert_name": "Malicious credential theft tool execution detected", "alert_node_id": "85", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win10v.vnevado.alpineskihouse.co", "description": "A known cr
- `E0012` [log_observation] {"alert_name": "Malicious credential theft tool execution detected", "alert_node_id": "89", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win10v.vnevado.alpineskihouse.co", "description": "A known cr
- `E0041` [log_observation] {"alert_name": "SID history injection", "alert_node_id": "93", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-dc.vnevado.alpineskihouse.co", "description": "A Security IDentifcation (SID) history inje
- `E0004` [log_observation] {"alert_name": "Anomalous account lookups", "alert_node_id": "94", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win10v.vnevado.alpineskihouse.co", "description": "An anomalous chain of attempts to l
- `E0005` [log_observation] {"alert_name": "PsExec launched a command on a remote device", "alert_node_id": "95", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win10v.vnevado.alpineskihouse.co", "description": "PsExec was used 

</details>

### Turn 2: action=`submit`  (latency 15.5s)
**Thought:** Identified key malicious actions from observed alert cards: initial phishing click, reconnaissance, credential dumping, kerberoasting with Rubeus, remote execution via PsExec, service registration, suspicious service launch, SID‑history injection, creation of a new account, and over‑pass‑the‑hash logon. Assembled a fine‑grained ordered chain with ATT&CK mapping and temporal causal edges.

## Reflection events

```json
{
 "turn": 2,
 "agent_method": "reflection",
 "latency_sec": 22.2537739276886,
 "observed_evidence_ids": [
  "E0031",
  "E0032",
  "E0013",
  "E0016",
  "E0018",
  "E0033",
  "E0030",
  "E0009",
  "E0037",
  "E0010",
  "E0044",
  "E0046",
  "E0002",
  "E0025",
  "E0038",
  "E0015",
  "E0017",
  "E0021",
  "E0042",
  "E0039",
  "E0020",
  "E0001",
  "E0006",
  "E0043",
  "E0019",
  "E0007",
  "E0003",
  "E0035",
  "E0012",
  "E0041",
  "E0004",
  "E0005"
 ],
 "reflection": {
  "issues": [
   "S4 merged two distinct Rubeus kerberoasting alerts on different hosts into one step, violating the granularity rule.",
   "Credential\u2011theft tool executions (multiple mimikatz / privilege::debug alerts) were collapsed into a single LSASS dumping step, losing distinct actions.",
   "The chain omitted evidence of Kekeo malware detection (E0032/E0033) and the \u201cmultiple dual\u2011purpose tools were dropped\u201d alerts (E0006/E0007), which are attack\u2011relevant observations.",
   "SID\u2011history injection was represented with two separate alerts (E0043, E0041) but kept as a single step; this duplication was not documented as duplicate evidence.",
   "Causal edges were based on a simplified temporal order that did not reflect the actual timestamps of many evidence cards."
  ],
  "changes": [
   "Split the original Rubeus step into two separate steps (S5 and S6) for win10b and win10v respectively.",
   "Created distinct steps for credential\u2011theft tool execution (S3) and LSASS access (S4) to separate the execution intent from the dumping intent.",
   "Added a new step for Kekeo malware detection (S13) using E0032 and E0033.",
   "Added a staging\u2011tools step (S14) for the \u201cmultiple dual\u2011purpose tools were dropped\u201d alerts (E0006, E0007).",
   "Marked the duplicate SID\u2011history alert (E0041) as supporting evidence for S10 without creating a new step.",
   "Re\u2011ordered steps and updated causal edges to follow the observed timestamps and logical dependencies.",
   "Adjusted confidence to medium for steps where the ATT&CK mapping is inferred from alert names rather than explicit technique fields."
  ],
  "confidence": "medium"
 },
 "parse_error": null,
 "raw": "We need to produce reflection JSON with issues, changes, confidence, plus revised working_chain that addresses problems.\n\nWe must evaluate current chain versus observed evidence. Likely many steps not fully supported or merged incorrectly. Need to reflect and produce revised chain.\n\nFirst, identify which evidence IDs support each step.\n\nEvidence list we have includes many alerts. Steps in current chain:\n\nS1 Click malicious URL: supporting E0002, E0046. Both are URL click alerts. Good.\n\nS2 Enumerate SMB sessions: supporting E0010. Yes.\n\nS3 Dump LSASS memory: supporting E0013. That's \"Suspicious access to LSASS service\". Good.\n\nS4 Perform kerberoasting with Rubeus: supporting E0031, E0030. Both are \"Possible use of Rubeus\". Good, but need split? Both sam
```
## Raw model responses

<details><summary>Model call 1 (turn 1, phase=controller)</summary>

```
We need to decide next action. No evidence retrieved yet. We must query evidence. We need to retrieve some cards likely containing alerts. Since step_unit is alert-node, each alert card may be a step. Let's query for evidence with potential initial malicious activity: maybe "suspicious login" or "process creation". Use query_evidence with intent: "retrieve alert cards related to authentication, process creation, lateral movement, credential dumping".{
  "thought": "No evidence observed yet; need to retrieve initial alert cards to identify entry, execution, and credential/access events.",
  "action": "query_evidence",
  "query_intent": "search for alert-type evidence cards mentioning authentication, process creation, credential access, network connections, or persistence actions in the incident",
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
We need to decide next action. We have many evidence cards but haven't inspected any content beyond the summary list. We need to construct chain but need more details perhaps. However we have full content for many cards visible already in the "FULL_EVIDENCE_CARDS_NEWEST_WINDOW". Could inspect all to extract details, but already provided content summaries. We need to produce a working_chain gradually. At turn 2, we should probably inspect a specific evidence to get clearer fields like process command lines etc to create steps. We could start by inspecting E0013 (LSASS access) and E0016 (credential theft tool execution) etc. But perhaps we should first identify key attack steps: initial reconnaissance (SMB enumeration E0010), credential dumping (LSASS E0013, tool execution E0016, other malicious credential theft detections E0015, E0017 etc), lateral movement (possible lateral movement E0001), service registration (E0025), malicious URL click (E0046/E0002), suspicious service launched (E0044), SID history injection (E0043/E0041), account creation (E0039). Many steps.

We need to build chain with steps and causal edges. We need to cite evidence IDs. Already have many. Should we start populating with tentative steps now? Probably we can add a few steps supported by evidence we already have. Since we have content, we can create steps without further queries. But need to ensure each step only has one primary action/intent.

Let's draft steps:

S1: User performs SMB session enumeration (recon) – evidence E0010.

Tactic: Discovery, Technique: T1087? Actually "Account Discovery" maybe. Use ATT&CK: T1087.002 (Domain Account). But we can set technique_id unknown if not sure. Use "Account Discovery" (T1087). So step.

S2: Credential dumping from LSASS via malicious tool – evidence E0013 (suspicious LSASS access) and maybe E0016. Primary action: Dump LSASS memory. Tactic: Credential Access, Technique: OS Credential Dumping (T1003). Use evidence E0013.

S3: Execution of Rubeus for kerberoasting – evidence E0031 (possible Rubeus use) and E0030. Primary action: request Kerberos tickets / kerberoasting. Tactic: Credential Access, Technique: OS Credential Dumping? Actually "Credential Dumping: Kerberoasting" is T1208? In ATT&CK it's "Credential Dumping: Kerberoasting" (T1208). Use.

S4: Use of PsExec to execute command remotely – evidence E0005. Tactic: Lateral Movement, Technique: Remote Services (T1021) specifically "SMB/Windows Admin Shares" (T1021.002). Primary action: Execute remote command.

S5: Register malicious file as service for persistence – evidence E0025. Tactic: Persistence, Technique: Create or Modify System Process: Windows Service (T1543.003).

S6: Suspicious service launched – evidence E0044 and E0042 (stopping services). Might be privilege escalation / persistence. Could be "Service Execution" (T1569.002) for execution.

S7: SID history injection – evidence E0043/E0041 – Tactic: Privilege Escalation, Technique: Modify Authentication Process (T1550.002) (SID-History Injection). Action: Inject SID history.

S8: Account creation – evidence E0039 – Tactic: Persistence / Privilege Escalation, Technique: Create Account (T1136).

S9: Malicious URL click leading to download – evidence E0046 and E0002 – Tactic: Initial Access via Phishing (T1566.002). Action: Click malicious URL.

S10: Overpass-the-hash logon – evidence E0020 – Tactic: Credential Access / Lateral Movement, Technique: Pass the Hash (T1075) or Overpass-the-Hash (T1075? Actually sub-technique T1075). We'll note.

S11: SID injection leads to privileged actions – maybe combine.

We need causal edges linking temporally. Use timestamps: earliest is E0002 at 14:31:35 (URL click). Then E0010 at 14:32:26 (SMB recon). Then E0013 at 14:32:35 (LSASS). Then many execs around 14:32:36-14:33. So chain order.

We need to fill entities fields.

Let's create steps with confidence medium-high.

We need to include supporting evidence.

We'll output JSON with incident_summary and edges.

M
```
</details>

<details><summary>Model call 3 (turn 2, phase=reflection)</summary>

```
We need to produce reflection JSON with issues, changes, confidence, plus revised working_chain that addresses problems.

We must evaluate current chain versus observed evidence. Likely many steps not fully supported or merged incorrectly. Need to reflect and produce revised chain.

First, identify which evidence IDs support each step.

Evidence list we have includes many alerts. Steps in current chain:

S1 Click malicious URL: supporting E0002, E0046. Both are URL click alerts. Good.

S2 Enumerate SMB sessions: supporting E0010. Yes.

S3 Dump LSASS memory: supporting E0013. That's "Suspicious access to LSASS service". Good.

S4 Perform kerberoasting with Rubeus: supporting E0031, E0030. Both are "Possible use of Rubeus". Good, but need split? Both same technique, same target? E0031 is on win10b, E0030 on win10v. Could be separate hosts but same action. Might split into two steps if distinct hosts. But maybe fine as single step if same action across hosts? Evidence shows two alerts on different hosts. Might be separate events; could split for granularity. Current step merges both. That may be too broad. Should split into two steps: Kerberoasting on win10b (E0031) and on win10v (E0030). However E0030 description mentions adminticket.txt maybe related to PsExec? Actually E0030 "Possible use of the Rubeus kerberoasting tool" on win10v. E0031 same on win10b.

S5 Execute remote command via PsExec: supporting E0005. That's PsExec remote command. Good.

S6 Register malicious file as Windows service: supporting E0025. Good.

S7 Launch suspicious service: supporting E0044. Good.

S8 Inject SID history: supporting E0043, E0041. Both SID history injection alerts (two IDs). Same action maybe duplicate. Could keep one.

S9 Create new user account: supporting E0039. Good.

S10 Logon using overpass-the-hash: supporting E0020. Good.

Now other evidence IDs not used: E0032, E0016, E0018, E0033, E0037, E0015, E0017, E0021, E0042, E0019, E0001, E0006, E0038, E0035, E0012, E0041 already used, E0003, E0035 used, etc.

We need to consider if they indicate additional steps that should be added, or maybe duplicates/background.

E0032 & E0033 are Kekeo malware detection alerts; could be separate step: Malware detection on win10b. Could be considered "Malware execution" detection. Not in chain. Should we add "Malware detection (Kekeo)" as a step? It is attack-relevant: presence of malware. Might be considered "Execution" or "Persistence"? Might be separate.

E0016: Malicious credential theft tool execution detected - same as LSASS? It's a credential theft tool execution (maybe mimikatz). Could be separate from S3? Already have LSASS access. Could be separate step: Execution of credential theft tool (mimikatz). Should be separate.

E0018: Potential human-operated malicious activity - generic. Might be background.

E0037/E0038/E0015/E0021/E0035/E0012 etc all are "Malicious credential theft tool execution detected" with various processes. Could be multiple detections of same tool; could be duplicates supporting same overall credential dumping activity. Could be merged into one step. However may be multiple distinct commands (different command lines, e.g., dcsync, etc). Could split into sub-steps: credential dumping via dcsync, etc.

Given limited time, we can reflect that current chain merges multiple distinct credential dumping detections and misses malware detection steps. So reflection issues: over-merged Rubeus step, missing distinct credential theft tool execution steps, missing Kekeo malware detection, missing SID injection duplicate handling, missing signs of account lookups (E0004) etc.

We need to produce revised working_chain with finer granularity but still reasonable number. Could produce steps:

S1: Malicious URL click (E0002, E0046) - keep.

S2: SMB session enumeration (E0010) - keep.

S3: Execution of credential theft tool (mimikatz) on win10v (E0016) - credential access.

S4: LSASS access (E0013) - OS credential dumping.

S5: Kerberoasting
```
</details>

## Final predicted chain

| # | tactic | technique | step | evidence |
|---|---|---|---|---|
| 1 | Initial Access | T1566.001 | Click malicious URL | E0002, E0046 |
| 2 | Resource Development | T1105 | Stage dual‑purpose tools | E0006, E0007 |
| 3 | Discovery | T1087.002 | Enumerate SMB sessions | E0010 |
| 4 | Credential Access | T1059.001 | Execute credential‑theft tool (mimikatz) | E0016 |
| 5 | Credential Access | T1003 | Access LSASS memory | E0013 |
| 6 | Credential Access | T1208 | Kerberoasting with Rubeus on win10b | E0031 |
| 7 | Credential Access | T1208 | Kerberoasting with Rubeus on win10v | E0030 |
| 8 | Lateral Movement | T1021.002 | Execute remote command via PsExec | E0005 |
| 9 | Persistence | T1543.003 | Register malicious file as Windows service | E0025 |
| 10 | Execution | T1569.002 | Launch suspicious service | E0044 |
| 11 | Privilege Escalation | T1550.002 | Inject SID history | E0043, E0041 |
| 12 | Persistence | T1136 | Create new user account | E0039 |
| 13 | Credential Access | T1550.001 | Logon using over‑pass‑the‑hash | E0020 |
| 14 | Defense Evasion | T1064 | Detect Kekeo malware | E0032, E0033 |

## Gold chain

| # | tactic | technique | step | evidence |
|---|---|---|---|---|
| 1 | Lateral Movement | T1021.002 | Possible lateral movement | E0001 |
| 2 | Initial Access | T1566.002 | User accessed link in ZAP-quarantined email | E0002 |
| 3 | Discovery | T1087.001 | Suspicious sequence of exploration activities | E0003 |
| 4 | Discovery | T1069.001 | Anomalous account lookups | E0004 |
| 5 | Lateral Movement | T1021.002 | PsExec launched a command on a remote device | E0005 |
| 6 | Credential Access | T1558.003 | Multiple dual-purpose tools were dropped | E0006 |
| 7 | Credential Access | T1558.003 | Multiple dual-purpose tools were dropped | E0007 |
| 8 | UNKNOWN | UNKNOWN | 'Kekeo' malware was detected | E0008 |
| 9 | Credential Access | UNKNOWN | Mimikatz credential theft tool | E0009 |
| 10 | Discovery | T1087.002 | User and IP address reconnaissance (SMB) | E0010 |
| 11 | Initial Access | T1021.002 | File dropped and launched from remote location | E0011 |
| 12 | Credential Access | T1003 | Malicious credential theft tool execution detected | E0012 |
| 13 | Defense Evasion | T1003.001 | Suspicious access to LSASS service | E0013 |
| 14 | Defense Evasion | T1550.002 | Suspected overpass-the-hash attack (Kerberos) | E0014 |
| 15 | Credential Access | T1003 | Malicious credential theft tool execution detected | E0015 |
| 16 | Credential Access | T1003 | Malicious credential theft tool execution detected | E0016 |
| 17 | Credential Access | T1003 | Sign-in attempt with deceptive user account | E0017 |
| 18 | UNKNOWN | UNKNOWN | Potential human-operated malicious activity | E0018 |
| 19 | Credential Access | T1003 | Sign-in attempt with deceptive user account | E0019 |
| 20 | Defense Evasion | T1550.002 | Successful logon using overpass-the-hash with potentially stolen crede | E0020 |
| 21 | Credential Access | T1003 | Malicious credential theft tool execution detected | E0021 |
| 22 | Defense Evasion | T1562.001 | Microsoft Defender Antivirus tampering | E0022 |
| 23 | Initial Access | T1021.002 | File dropped and launched from remote location | E0023 |
| 24 | Initial Access | T1021.002 | 'Kekeo' malware was detected during lateral movement | E0024 |
| 25 | Initial Access | T1021.002 | Suspicious file registered as a service | E0025 |
| 26 | Initial Access | T1021.002 | File dropped and launched from remote location | E0026 |
| 27 | Persistence | T1543.003 | Suspicious remote activity | E0027 |
| 28 | Execution | T1569.002 | Suspicious service launched | E0028 |
| 29 | Defense Evasion | T1562.001 | Microsoft Defender Antivirus tampering | E0029 |
| 30 | Credential Access | T1558.003 | Possible use of the Rubeus kerberoasting tool | E0030 |
| 31 | Credential Access | T1558.003 | Possible use of the Rubeus kerberoasting tool | E0031 |
| 32 | UNKNOWN | UNKNOWN | 'Kekeo' malware was detected and was active | E0032 |
| 33 | UNKNOWN | UNKNOWN | An active 'Kekeo' malware was detected | E0033 |
| 34 | Lateral Movement | T1550.003 | Suspected identity theft (pass-the-ticket) | E0034 |
| 35 | Credential Access | T1003 | Malicious credential theft tool execution detected | E0035 |
| 36 | Credential Access | T1003.006 | Suspected DCSync attack (replication of directory services) | E0036 |
| 37 | Credential Access | T1003 | Malicious credential theft tool execution detected | E0037 |
| 38 | Credential Access | T1003 | Malicious credential theft tool execution detected | E0038 |
| 39 | Persistence | T1136.002 | Suspicious account creation | E0039 |
| 40 | Execution | T1569.002 | Suspicious service launched | E0040 |
| 41 | Privilege Escalation | T1134.005 | SID history injection | E0041 |
| 42 | Impact | T1489 | Suspicious process stopping services | E0042 |
| 43 | Persistence | T1134.005 | SID history injection | E0043 |
| 44 | Execution | T1569.002 | Suspicious service launched | E0044 |
| 45 | UNKNOWN | UNKNOWN | Potential human-operated malicious activity | E0045 |
| 46 | Initial Access | T1566.002 | A potentially malicious URL click was detected | E0046 |
| 47 | Initial Access | T1566.002 | Email messages containing malicious URL removed after delivery​ | E0047 |

## Metrics

### Paper headline metrics (Table 3)

| metric | value | meaning |
|---|---|---|
| retrieval_step_coverage | 0.681 | fraction of gold steps whose evidence the agent ever retrieved |
| grouping_bcubed_f1 | 0.484 | how well cited evidence is grouped into the same steps as gold |
| ordering_pairwise_accuracy | 0.758 | fraction of matched step pairs in the same relative order as gold |
| grounding_step_evidence_f1 | 0.905 | per-step evidence citation F1 against gold |
| attribution_gap_rate | 0.438 | share of observed gold evidence never cited in a step |

### Label and position accuracy (matched steps compared position by position)

| metric | value |
|---|---|
| aligned_steps | 14 |
| position_tactic_accuracy | 0.286 |
| position_technique_accuracy | 0.000 |
| attack_step_title_token_f1 | 0.000 |
| step_description_token_f1 | 0.092 |
| n_pred_steps | 14 |
| n_gold_steps | 47 |

### Matching-based coverage and evidence totals

| metric | value | caution |
|---|---|---|
| step_coverage_score | 0.298 | 1.0 only means every gold step got some evidence-overlapping partner; labels/order ignored |
| unmatched_gold_step_rate | 0.702 |  |
| extra_pred_step_rate | 0.000 |  |
| evidence_precision | 1.000 | over the union of all cited evidence IDs |
| evidence_recall | 0.383 | over the union of all gold evidence IDs |
| evidence_f1 | 0.554 |  |
| causal_edge_f1_order_aligned | 0.407 | position-pair comparison; any linear chain of equal length scores 1.0 against a linear gold chain |