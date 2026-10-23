# Agent rollout: excytin-incident-39
model=`qwen3.8-27b` provider=`kimi` kernel=`ECRAG` method=`reflection` action_mode=`typed` max_turns=15 top_k=32
latency_sec=95.6

## Turns

### Turn 1: action=`query_evidence`  (latency 1.1s)
**Thought:** I have no evidence yet. I need to retrieve the initial set of evidence cards to understand the incident, identify the entry point, and begin building the attack chain.
**Query:** step support evidence Retrieve all available evidence cards for incident CASE to identify initial attack indicators, entry points, and key entities.
**Retrieved evidence:** E0031, E0032, E0013, E0018, E0033, E0030, E0009, E0037, E0010, E0014, E0036, E0002, E0038, E0023, E0022, E0017, E0042, E0039, E0020, E0001, E0006, E0043, E0019, E0007, E0003, E0035, E0012, E0008, E0041, E0004, E0005, E0029
_Retrieval note: {'kernel': 'ECRAG', 'mode': 'step_query_evidence_centric_expand_rerank', 'selected_evidence_ids': ['E0031', 'E0032', 'E0013', 'E0018', 'E0033', 'E0030', 'E0009', 'E0037', 'E0010', 'E0014', 'E0036', 'E0002', 'E0038', 'E0023', 'E0022', 'E0017', 'E0042', 'E0039', 'E0020', 'E0001', 'E0006', 'E0043', 'E0019', 'E0007', 'E0003', 'E0035', 'E0012', 'E0008', 'E0041', 'E0004', 'E0005', 'E0029'], 'scores': [{'evidence_id': 'E0003', 'score': 3.1458}, {'evidence_id': 'E0007', 'score': 3.0912}, {'evidence_id': 'E0030', 'score': 3.0903}, {'evidence_id': 'E0031', 'score': 3.09}, {'evidence_id': 'E0020', 'score': 3.0891}, {'evidence_id': 'E0006', 'score': 3.0883}, {'evidence_id': 'E0019', 'score': 3.0828}, {'evidence_id': 'E0017', 'score': 3.081}, {'evidence_id': 'E0041', 'score': 3.0761}, {'evidence_id': 'E0043', 'score': 3.0759}, {'evidence_id': 'E0029', 'score': 3.0471}, {'evidence_id': 'E0022', 'score': 3.0469}, {'evidence_id': 'E0013', 'score': 3.0461}, {'evidence_id': 'E0005', 'score': 3.0458}, {'evidence_id': 'E0009', 'score': 3.0446}, {'evidence_id': 'E0039', 'score': 3.0411}, {'evidence_id': 'E0012', 'score': 3.041}, {'evidence_id': 'E0035', 'score': 3.0399}, {'evidence_id': 'E0038', 'score': 3.039}, {'evidence_id': 'E0042', 'score': 3.0377}, {'evidence_id': 'E0037', 'score': 3.0369}, {'evidence_id': 'E0018', 'score': 3.0316}, {'evidence_id': 'E0002', 'score': 3.0126}, {'evidence_id': 'E0014', 'score': 3.006}, {'evidence_id': 'E0004', 'score': 2.9321}, {'evidence_id': 'E0032', 'score': 2.7207}, {'evidence_id': 'E0033', 'score': 2.7104}, {'evidence_id': 'E0023', 'score': 2.6693}, {'evidence_id': 'E0010', 'score': 2.6636}, {'evidence_id': 'E0036', 'score': 2.5024}, {'evidence_id': 'E0008', 'score': 2.4667}, {'evidence_id': 'E0001', 'score': 2.454}], 'action_type': 'query_evidence', 'original_query_intent': 'Retrieve all available evidence cards for incident CASE to identify initial attack indicators, entry points, and key entities.', 'cleaned_query_intent': 'Retrieve all available evidence cards for incident CASE to identify initial attack indicators, entry points, and key entities.'}_

<details><summary>Observation: 32 evidence cards</summary>

- `E0031` [log_observation] {"alert_name": "Possible use of the Rubeus kerberoasting tool", "alert_node_id": "0", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win10b.vnevado.alpineskihouse.co", "description": "Activity indicat
- `E0032` [log_observation] {"alert_name": "'Kekeo' malware was detected and was active", "alert_node_id": "100", "alert_type": "WindowsDefenderAv", "compromised_entity": "vnevado-win10b.vnevado.alpineskihouse.co", "description": "Malware and unwan
- `E0013` [log_observation] {"alert_name": "Suspicious access to LSASS service", "alert_node_id": "102", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win10v.vnevado.alpineskihouse.co", "description": "In order to obtain clear-
- `E0018` [log_observation] {"alert_name": "Potential human-operated malicious activity", "alert_node_id": "105", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win10b.vnevado.alpineskihouse.co", "description": "A sequence of al
- `E0033` [log_observation] {"alert_name": "An active 'Kekeo' malware was detected", "alert_node_id": "106", "alert_type": "WindowsDefenderAv", "compromised_entity": "vnevado-win10b.vnevado.alpineskihouse.co", "description": "Malware and unwanted s
- `E0030` [log_observation] {"alert_name": "Possible use of the Rubeus kerberoasting tool", "alert_node_id": "107", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win10v.vnevado.alpineskihouse.co", "description": "Activity indic
- `E0009` [log_observation] {"alert_name": "Mimikatz credential theft tool", "alert_node_id": "108", "alert_type": "WindowsDefenderAv", "compromised_entity": "vnevado-win10v.vnevado.alpineskihouse.co", "description": "The Mimikatz hacktool was dete
- `E0037` [log_observation] {"alert_name": "Malicious credential theft tool execution detected", "alert_node_id": "111", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win10v.vnevado.alpineskihouse.co", "description": "A known c
- `E0010` [log_observation] {"alert_name": "User and IP address reconnaissance (SMB)", "alert_node_id": "114", "alert_type": "EnumerateSessionsSecurityAlert", "description": "Ethan Brooks (Account Executive) on VNEVADO-Win10V enumerated SMB session
- `E0014` [log_observation] {"alert_name": "Suspected overpass-the-hash attack (Kerberos)", "alert_node_id": "119", "alert_type": "AbnormalKerberosOverpassTheHashSecurityAlert", "description": "Emma Clark (Helpdesk Administrator) on VNEVADO-Win10V 
- `E0036` [log_observation] {"alert_name": "Suspected DCSync attack (replication of directory services)", "alert_node_id": "122", "alert_type": "DirectoryServicesReplicationSecurityAlert", "description": "Julian Burke (IT director) on VNEVADO-Win10
- `E0002` [log_observation] {"alert_name": "User accessed link in ZAP-quarantined email", "alert_node_id": "141", "alert_type": "99f965e8-30a8-4217-b772-fe1bfbbfc305", "description": "A user clicked on a link in an email that was quarantined by zer
- `E0038` [log_observation] {"alert_name": "Malicious credential theft tool execution detected", "alert_node_id": "26", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win10v.vnevado.alpineskihouse.co", "description": "A known cr
- `E0023` [log_observation] {"alert_name": "File dropped and launched from remote location", "alert_node_id": "34", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win10b.vnevado.alpineskihouse.co", "description": "A remote sessi
- `E0022` [log_observation] {"alert_name": "Microsoft Defender Antivirus tampering", "alert_node_id": "35", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win10v.vnevado.alpineskihouse.co", "description": "An attempt to disable 
- `E0017` [log_observation] {"alert_name": "Sign-in attempt with deceptive user account", "alert_node_id": "41", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win10v.vnevado.alpineskihouse.co", "description": "A sign-in attempt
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
- `E0008` [log_observation] {"alert_name": "'Kekeo' malware was detected", "alert_node_id": "92", "alert_type": "WindowsDefenderAv", "compromised_entity": "vnevado-win10v.vnevado.alpineskihouse.co", "description": "Malware and unwanted software are
- `E0041` [log_observation] {"alert_name": "SID history injection", "alert_node_id": "93", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-dc.vnevado.alpineskihouse.co", "description": "A Security IDentifcation (SID) history inje
- `E0004` [log_observation] {"alert_name": "Anomalous account lookups", "alert_node_id": "94", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win10v.vnevado.alpineskihouse.co", "description": "An anomalous chain of attempts to l
- `E0005` [log_observation] {"alert_name": "PsExec launched a command on a remote device", "alert_node_id": "95", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win10v.vnevado.alpineskihouse.co", "description": "PsExec was used 
- `E0029` [log_observation] {"alert_name": "Microsoft Defender Antivirus tampering", "alert_node_id": "98", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-win10b.vnevado.alpineskihouse.co", "description": "An attempt to disable 

</details>

### Turn 2: action=`submit`  (latency 45.0s)
**Thought:** I have retrieved all 32 evidence cards. I need to reconstruct the attack chain chronologically. The incident starts with a phishing email (E0002) leading to initial access on vnevado-win10v. The attacker then performs discovery (E0003, E0004), drops tools (E0006, E0007), and executes credential theft tools like Mimikatz and Rubeus (E0009, E0012, E0013, E0030, E0031, E0035, E0037, E0038). Lateral movement occurs to vnevado-win10b (E0001, E0017, E0019, E0020, E0023). On the DC, the attacker performs DCSync (E0036) and privilege escalation via SID history injection (E0041, E0042, E0043). I will now structure these into fine-grained steps.

## Reflection events

```json
{
 "turn": 2,
 "agent_method": "reflection",
 "latency_sec": 49.41364240646362,
 "observed_evidence_ids": [
  "E0031",
  "E0032",
  "E0013",
  "E0018",
  "E0033",
  "E0030",
  "E0009",
  "E0037",
  "E0010",
  "E0014",
  "E0036",
  "E0002",
  "E0038",
  "E0023",
  "E0022",
  "E0017",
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
  "E0008",
  "E0041",
  "E0004",
  "E0005",
  "E0029"
 ],
 "reflection": {
  "issues": [
   "Step S4 merged multiple distinct tool drops (psexec, mimikatz, rubeus, etc.) into a single step, violating the granularity rule to separate distinct file targets.",
   "Step S5 and S18 both cite Mimikatz execution on vnevado-win10v but represent different commands (sekurlsa::logonpasswords vs. kerberos::ptt) and should be distinct steps.",
   "Step S19 and S20 both relate to DCSync but S20 is the specific tool execution (mimikatz.exe) while S19 is the network alert; they should be linked but S20 is the primary action.",
   "Step S22 and S23 are merged in the current chain but E0041/E0043 (SID history) and E0042 (Service Stop) are distinct actions on the DC, although E0042 and E0041/E0043 share the same process command line in the evidence, they represent different security intents (Impact vs Privilege Escalation).",
   "Evidence E0010 (SMB enumeration) and E0014 (Overpass-the-Hash attempt) were not included in the chain despite being attack-relevant anchors.",
   "Evidence E0008 (Kekeo detection on win10v) was not included.",
   "Evidence E0018 (Human-operated malicious activity) is a summary alert that supports the lateral movement sequence but was not cited."
  ],
  "changes": [
   "Split S4 into separate steps for distinct tool drops where evidence supports it, or kept as one if they are part of the same 'drop' event. E0006 and E0007 are duplicates of the same event, so S4 remains a single step for 'Multiple dual-purpose tools dropped' as it is a single alert node describing the batch.",
   "Added S24 for SMB enumeration (E0010).",
   "Added S25 for Overpass-the-Hash attempt (E0014).",
   "Added S26 for Kekeo detection on win10v (E0008).",
   "Refined S18 to specifically describe the 'kerberos::ptt' command from E0035.",
   "Refined S20 to specifically describe the 'lsadump::dcsync' command from E0037/E0038.",
   "Updated causal edges to reflect the new steps and correct temporal ordering."
  ],
  "confidence": "high"
 },
 "parse_error": null,
 "raw": "{\n  \"reflection\": {\n    \"issues\": [\n      \"Step S4 merged multiple distinct tool drops (psexec, mimikatz, rubeus, etc.) into a single step, violating the granularity rule to separate distinct file targets.\",\n      \"Step S5 and S18 both cite Mimikatz execution on vnevado-win10v but represent different commands (sekurlsa::logonpasswords vs. kerberos::ptt) and should be distinct steps.\",\n      \"Step S19 and S20 both relate to DCSync but S20 is the specific tool execution (mimikatz.exe) while S19 
```
## Raw model responses

<details><summary>Model call 1 (turn 1, phase=controller)</summary>

```
{
  "thought": "I have no evidence yet. I need to retrieve the initial set of evidence cards to understand the incident, identify the entry point, and begin building the attack chain.",
  "action": "query_evidence",
  "query_intent": "Retrieve all available evidence cards for incident CASE to identify initial attack indicators, entry points, and key entities.",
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
  "thought": "I have retrieved all 32 evidence cards. I need to reconstruct the attack chain chronologically. The incident starts with a phishing email (E0002) leading to initial access on vnevado-win10v. The attacker then performs discovery (E0003, E0004), drops tools (E0006, E0007), and executes credential theft tools like Mimikatz and Rubeus (E0009, E0012, E0013, E0030, E0031, E0035, E0037, E0038). Lateral movement occurs to vnevado-win10b (E0001, E0017, E0019, E0020, E0023). On the DC, the attacker performs DCSync (E0036) and privilege escalation via SID history injection (E0041, E0042, E0043). I will now structure these into fine-grained steps.",
  "action": "submit",
  "query_intent": "",
  "working_chain": {
    "incident_summary": "An attacker compromised the vnevado-win10v host via a phishing email, executed credential theft tools (Mimikatz, Rubeus, Kekeo), performed lateral movement to vnevado-win10b, and ultimately escalated privileges on the domain controller (vnevado-dc) using DCSync and SID history injection.",
    "attack_chain": [
      {
        "step_id": "S1",
        "order": 1,
        "attack_step": "Phishing email link access",
        "step_description": "User Ethan Brooks clicked a link in a ZAP-quarantined email, leading to initial access on vnevado-win10v.",
        "tactic": "Initial Access",
        "technique_id": "T1566",
        "technique_name": "Phishing",
        "entities": {
          "files": [],
          "processes": [],
          "hosts": ["vnevado-win10v"],
          "urls": ["https://ac27145722.livelygrass-8d4c4013.eastus2.azurecontainerapps.io/"],
          "accounts": ["Ethan Brooks"]
        },
        "supporting_evidence": ["E0002"],
        "confidence": "high"
      },
      {
        "step_id": "S2",
        "order": 2,
        "attack_step": "Suspicious exploration activities",
        "step_description": "Attacker executed domaindominance27.ps1 to perform reconnaissance and exploration on vnevado-win10v.",
        "tactic": "Discovery",
        "technique_id": "T1016",
        "technique_name": "System Network Configuration Discovery",
        "entities": {
          "files": ["domaindominance27.ps1"],
          "processes": ["powershell.exe"],
          "hosts": ["vnevado-win10v"],
          "urls": [],
          "accounts": ["tgs2z"]
        },
        "supporting_evidence": ["E0003"],
        "confidence": "high"
      },
      {
        "step_id": "S3",
        "order": 3,
        "attack_step": "Anomalous account lookups",
        "step_description": "Attacker used net.exe to look up domain users and groups, gathering information about potential targets.",
        "tactic": "Discovery",
        "technique_id": "T1087",
        "technique_name": "Account Discovery",
        "entities": {
          "files": ["domaindominance27.ps1"],
          "processes": ["net.exe"],
          "hosts": ["vnevado-win10v"],
          "urls": [],
          "accounts": ["tgs2z"]
        },
        "supporting_evidence": ["E0004"],
        "confidence": "high"
      },
      {
        "step_id": "S4",
        "order": 4,
        "attack_step": "Multiple dual-purpose tools dropped",
        "step_description": "Attacker dropped multiple tools including psexec.exe, mimikatz.exe, rubeus.exe, and domaindominance27.ps1 on vnevado-win10v.",
        "tactic": "Command and Control",
        "technique_id": "T1105",
        "technique_name": "Ingress Tool Transfer",
        "entities": {
          "files": ["psexec.exe", "mimikatz.exe", "rubeus.exe", "domaindominance27.ps1"],
          "processes": [],
          "hosts": ["vnevado-win10v"],
          "urls": [],
          "accounts": ["tgs2z"]
        },
        "supporting_evidence": ["E0006", "E0007"],
        "confidence": "high"
      },
      {
        "step_id": "S5",
        "order": 5,
        "attack_step": "Mimikatz credential theft tool execution",
        "step_description": "Attacker executed mimikatz.exe to dump credentials from LSASS
```
</details>

<details><summary>Model call 3 (turn 2, phase=reflection)</summary>

```
{
  "reflection": {
    "issues": [
      "Step S4 merged multiple distinct tool drops (psexec, mimikatz, rubeus, etc.) into a single step, violating the granularity rule to separate distinct file targets.",
      "Step S5 and S18 both cite Mimikatz execution on vnevado-win10v but represent different commands (sekurlsa::logonpasswords vs. kerberos::ptt) and should be distinct steps.",
      "Step S19 and S20 both relate to DCSync but S20 is the specific tool execution (mimikatz.exe) while S19 is the network alert; they should be linked but S20 is the primary action.",
      "Step S22 and S23 are merged in the current chain but E0041/E0043 (SID history) and E0042 (Service Stop) are distinct actions on the DC, although E0042 and E0041/E0043 share the same process command line in the evidence, they represent different security intents (Impact vs Privilege Escalation).",
      "Evidence E0010 (SMB enumeration) and E0014 (Overpass-the-Hash attempt) were not included in the chain despite being attack-relevant anchors.",
      "Evidence E0008 (Kekeo detection on win10v) was not included.",
      "Evidence E0018 (Human-operated malicious activity) is a summary alert that supports the lateral movement sequence but was not cited."
    ],
    "changes": [
      "Split S4 into separate steps for distinct tool drops where evidence supports it, or kept as one if they are part of the same 'drop' event. E0006 and E0007 are duplicates of the same event, so S4 remains a single step for 'Multiple dual-purpose tools dropped' as it is a single alert node describing the batch.",
      "Added S24 for SMB enumeration (E0010).",
      "Added S25 for Overpass-the-Hash attempt (E0014).",
      "Added S26 for Kekeo detection on win10v (E0008).",
      "Refined S18 to specifically describe the 'kerberos::ptt' command from E0035.",
      "Refined S20 to specifically describe the 'lsadump::dcsync' command from E0037/E0038.",
      "Updated causal edges to reflect the new steps and correct temporal ordering."
    ],
    "confidence": "high"
  },
  "working_chain": {
    "incident_summary": "An attacker compromised the vnevado-win10v host via a phishing email, executed credential theft tools (Mimikatz, Rubeus, Kekeo), performed lateral movement to vnevado-win10b, and ultimately escalated privileges on the domain controller (vnevado-dc) using DCSync and SID history injection.",
    "attack_chain": [
      {
        "step_id": "S1",
        "order": 1,
        "attack_step": "Phishing email link access",
        "step_description": "User Ethan Brooks clicked a link in a ZAP-quarantined email, leading to initial access on vnevado-win10v.",
        "tactic": "Initial Access",
        "technique_id": "T1566",
        "technique_name": "Phishing",
        "entities": {
          "files": [],
          "processes": [],
          "hosts": [
            "vnevado-win10v"
          ],
          "urls": [
            "https://ac27145722.livelygrass-8d4c4013.eastus2.azurecontainerapps.io/"
          ],
          "accounts": [
            "Ethan Brooks"
          ]
        },
        "supporting_evidence": [
          "E0002"
        ],
        "confidence": "high"
      },
      {
        "step_id": "S2",
        "order": 2,
        "attack_step": "Suspicious exploration activities",
        "step_description": "Attacker executed domaindominance27.ps1 to perform reconnaissance and exploration on vnevado-win10v.",
        "tactic": "Discovery",
        "technique_id": "T1016",
        "technique_name": "System Network Configuration Discovery",
        "entities": {
          "files": [
            "domaindominance27.ps1"
          ],
          "processes": [
            "powershell.exe"
          ],
          "hosts": [
            "vnevado-win10v"
          ],
          "urls": [],
          "accounts": [
            "tgs2z"
          ]
        },
        "supporting_evidence": [
          "E0003"
        ],
        "confidence": "high"
      },
      {
        "step_id":
```
</details>

## Final predicted chain

| # | tactic | technique | step | evidence |
|---|---|---|---|---|
| 1 | Initial Access | T1566 | Phishing email link access | E0002 |
| 2 | Discovery | T1016 | Suspicious exploration activities | E0003 |
| 3 | Discovery | T1087 | Anomalous account lookups | E0004 |
| 4 | Command and Control | T1105 | Multiple dual-purpose tools dropped | E0006, E0007 |
| 5 | Credential Access | T1003 | Mimikatz credential theft tool execution | E0009, E0012 |
| 6 | Credential Access | T1003 | Suspicious access to LSASS service | E0013 |
| 7 | Lateral Movement | T1021 | PsExec launched a command on a remote device | E0005 |
| 8 | Lateral Movement | T1021 | Possible lateral movement | E0001 |
| 9 | Defense Evasion | T1078 | Sign-in attempt with deceptive user account | E0017 |
| 10 | Defense Evasion | T1078 | Sign-in attempt with deceptive user account | E0019 |
| 11 | Lateral Movement | T1550 | Successful logon using overpass-the-hash | E0020 |
| 12 | Lateral Movement | T1105 | File dropped and launched from remote location | E0023 |
| 13 | Defense Evasion | T1562 | Microsoft Defender Antivirus tampering | E0022 |
| 14 | Defense Evasion | T1562 | Microsoft Defender Antivirus tampering | E0029 |
| 15 | Credential Access | T1558 | Possible use of the Rubeus kerberoasting tool | E0030 |
| 16 | Credential Access | T1558 | Possible use of the Rubeus kerberoasting tool | E0031 |
| 17 | Credential Access | T1003 | 'Kekeo' malware was detected and was active | E0032, E0033 |
| 18 | Credential Access | T1003 | Malicious credential theft tool execution detected | E0035 |
| 19 | Credential Access | T1003 | Suspected DCSync attack | E0036 |
| 20 | Credential Access | T1003 | Malicious credential theft tool execution detected | E0037, E0038 |
| 21 | Persistence | T1136 | Suspicious account creation | E0039 |
| 22 | Privilege Escalation | T1098 | SID history injection | E0041, E0043 |
| 23 | Impact | T1489 | Suspicious process stopping services | E0042 |
| 24 | Discovery | T1069 | User and IP address reconnaissance (SMB) | E0010 |
| 25 | Lateral Movement | T1550 | Suspected overpass-the-hash attack (Kerberos) | E0014 |
| 26 | Credential Access | T1003 | 'Kekeo' malware was detected | E0008 |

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
| grouping_bcubed_f1 | 0.730 | how well cited evidence is grouped into the same steps as gold |
| ordering_pairwise_accuracy | 0.812 | fraction of matched step pairs in the same relative order as gold |
| grounding_step_evidence_f1 | 0.936 | per-step evidence citation F1 against gold |
| attribution_gap_rate | 0.031 | share of observed gold evidence never cited in a step |

### Label and position accuracy (matched steps compared position by position)

| metric | value |
|---|---|
| aligned_steps | 26 |
| position_tactic_accuracy | 0.308 |
| position_technique_accuracy | 0.077 |
| attack_step_title_token_f1 | 0.026 |
| step_description_token_f1 | 0.101 |
| n_pred_steps | 26 |
| n_gold_steps | 47 |

### Matching-based coverage and evidence totals

| metric | value | caution |
|---|---|---|
| step_coverage_score | 0.553 | 1.0 only means every gold step got some evidence-overlapping partner; labels/order ignored |
| unmatched_gold_step_rate | 0.447 |  |
| extra_pred_step_rate | 0.000 |  |
| evidence_precision | 1.000 | over the union of all cited evidence IDs |
| evidence_recall | 0.660 | over the union of all gold evidence IDs |
| evidence_f1 | 0.795 |  |
| causal_edge_f1_order_aligned | 0.647 | position-pair comparison; any linear chain of equal length scores 1.0 against a linear gold chain |