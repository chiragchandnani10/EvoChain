# Agent rollout: excytin-incident-55
model=`qwen3.8-27b` provider=`kimi` kernel=`ECRAG` method=`reflection` action_mode=`typed` max_turns=15 top_k=32
latency_sec=66.2

## Turns

### Turn 1: action=`query_evidence`  (latency 1.3s)
**Thought:** No evidence has been observed yet. I need to retrieve the initial set of evidence cards to begin reconstructing the attack chain. I will start with a broad query to find the earliest or most significant security alerts.
**Query:** step support evidence Find the earliest security alerts or initial compromise indicators in the incident.
**Retrieved evidence:** E0008, E0012, E0021, E0020, E0026, E0002, E0014, E0017, E0016, E0006, E0019, E0009, E0007, E0015, E0005, E0013, E0010, E0018, E0027, E0024, E0001
_Retrieval note: {'kernel': 'ECRAG', 'mode': 'step_query_evidence_centric_expand_rerank', 'selected_evidence_ids': ['E0008', 'E0012', 'E0021', 'E0020', 'E0026', 'E0002', 'E0014', 'E0017', 'E0016', 'E0006', 'E0019', 'E0009', 'E0007', 'E0015', 'E0005', 'E0013', 'E0010', 'E0018', 'E0027', 'E0024', 'E0001'], 'scores': [{'evidence_id': 'E0018', 'score': 3.1491}, {'evidence_id': 'E0006', 'score': 3.143}, {'evidence_id': 'E0009', 'score': 3.1358}, {'evidence_id': 'E0016', 'score': 3.1355}, {'evidence_id': 'E0026', 'score': 3.1344}, {'evidence_id': 'E0024', 'score': 3.1321}, {'evidence_id': 'E0010', 'score': 3.1261}, {'evidence_id': 'E0007', 'score': 3.0995}, {'evidence_id': 'E0002', 'score': 3.0967}, {'evidence_id': 'E0014', 'score': 3.0819}, {'evidence_id': 'E0001', 'score': 3.0814}, {'evidence_id': 'E0008', 'score': 3.0738}, {'evidence_id': 'E0019', 'score': 3.0619}, {'evidence_id': 'E0015', 'score': 3.0499}, {'evidence_id': 'E0005', 'score': 3.047}, {'evidence_id': 'E0017', 'score': 3.0149}, {'evidence_id': 'E0027', 'score': 3.0143}, {'evidence_id': 'E0021', 'score': 2.9172}, {'evidence_id': 'E0020', 'score': 2.9171}, {'evidence_id': 'E0012', 'score': 2.7098}, {'evidence_id': 'E0013', 'score': 2.4551}], 'action_type': 'query_evidence', 'original_query_intent': 'Find the earliest security alerts or initial compromise indicators in the incident.', 'cleaned_query_intent': 'Find the earliest security alerts or initial compromise indicators in the incident.'}_

<details><summary>Observation: 21 evidence cards</summary>

- `E0008` [log_observation] {"alert_name": "Suspicious System Hardware Discovery", "alert_node_id": "0", "alert_type": "WindowsDefenderAtp", "compromised_entity": "mb-winclient.internal.niseko.alpineskihouse.co", "description": "A known tool or tec
- `E0012` [log_observation] {"alert_name": "Suspicious service creation", "alert_node_id": "101", "alert_type": "MaliciousServiceCreationSecurityAlert", "description": "gsmith created DDLOXJDSQSNGMUKKFUXQ in order to execute potentially malicious c
- `E0021` [log_observation] {"alert_name": "Suspected AD FS DKM key read", "alert_node_id": "105", "alert_type": "AdfsDistributedKeyManagerReadSecurityAlert", "description": "MB-DC1 read the DKM key of ADFS object id 4cac49d3-29d3-407e-8c9b-b7ebb21
- `E0020` [log_observation] {"alert_name": "Suspected AD FS DKM key read", "alert_node_id": "106", "alert_type": "AdfsDistributedKeyManagerReadSecurityAlert", "description": "gsmith read the DKM key of ADFS object id 4cac49d3-29d3-407e-8c9b-b7ebb21
- `E0026` [log_observation] {"alert_name": "Unusual addition of credentials to an OAuth app", "alert_node_id": "108", "alert_type": "MCAS_ALERT_ANUBIS_DETECTION_ADD_SECRET_TO_APP", "description": "The user Luciano Herrera (pwilson@niseko.alpineskih
- `E0002` [log_observation] {"alert_name": "Ongoing hands-on-keyboard attack via Impacket toolkit", "alert_node_id": "16", "alert_type": "WindowsDefenderAtp", "compromised_entity": "mb-adfs.internal.niseko.alpineskihouse.co", "description": "Suspic
- `E0014` [log_observation] {"alert_name": "System executable renamed and launched", "alert_node_id": "27", "alert_type": "WindowsDefenderAtp", "compromised_entity": "mb-adfs.internal.niseko.alpineskihouse.co", "description": "A Windows executable 
- `E0017` [log_observation] {"alert_name": "Attempt to hide use of dual-purpose tool", "alert_node_id": "32", "alert_type": "WindowsDefenderAtp", "compromised_entity": "mb-adfs.internal.niseko.alpineskihouse.co", "description": "A known public tool
- `E0016` [log_observation] {"alert_name": "Suspicious Task Scheduler activity", "alert_node_id": "33", "alert_type": "WindowsDefenderAtp", "compromised_entity": "mb-adfs.internal.niseko.alpineskihouse.co", "description": "A process involved in ear
- `E0006` [log_observation] {"alert_name": "A process was injected with potentially malicious code", "alert_node_id": "41", "alert_type": "WindowsDefenderAtp", "compromised_entity": "mb-winclient.internal.niseko.alpineskihouse.co", "description": "
- `E0019` [log_observation] {"alert_name": "ADFS private key extraction attempt", "alert_node_id": "43", "alert_type": "WindowsDefenderAtp", "compromised_entity": "mb-adfs.internal.niseko.alpineskihouse.co", "description": "A suspicious LDAP (Light
- `E0009` [log_observation] {"alert_name": "Suspicious access to LSASS service", "alert_node_id": "45", "alert_type": "WindowsDefenderAtp", "compromised_entity": "mb-winclient.internal.niseko.alpineskihouse.co", "description": "In order to obtain c
- `E0007` [log_observation] {"alert_name": "A malicious PowerShell Cmdlet was invoked on the machine", "alert_node_id": "51", "alert_type": "WindowsDefenderAtp", "compromised_entity": "mb-winclient.internal.niseko.alpineskihouse.co", "description":
- `E0015` [log_observation] {"alert_name": "Suspicious sequence of exploration activities", "alert_node_id": "52", "alert_type": "WindowsDefenderAtp", "compromised_entity": "mb-adfs.internal.niseko.alpineskihouse.co", "description": "A process call
- `E0005` [log_observation] {"alert_name": "Suspicious sequence of exploration activities", "alert_node_id": "57", "alert_type": "WindowsDefenderAtp", "compromised_entity": "mb-winclient.internal.niseko.alpineskihouse.co", "description": "A process
- `E0013` [log_observation] {"alert_name": "Suspicious service registration", "alert_node_id": "61", "alert_type": "WindowsDefenderAtp", "compromised_entity": "mb-adfs.internal.niseko.alpineskihouse.co", "description": "A system program was registe
- `E0010` [log_observation] {"alert_name": "Suspicious LDAP query", "alert_node_id": "64", "alert_type": "WindowsDefenderAtp", "compromised_entity": "mb-winclient.internal.niseko.alpineskihouse.co", "description": "A suspect LDAP (Lightweight Direc
- `E0018` [log_observation] {"alert_name": "Sensitive credential memory read", "alert_node_id": "67", "alert_type": "WindowsDefenderAtp", "compromised_entity": "mb-winclient.internal.niseko.alpineskihouse.co", "description": "A process scanned or d
- `E0027` [log_observation] {"alert_name": "Attempt to hide use of dual-purpose tool", "alert_node_id": "68", "alert_type": "WindowsDefenderAtp", "compromised_entity": "mb-adfs.internal.niseko.alpineskihouse.co", "description": "A known public tool
- `E0024` [log_observation] {"alert_name": "Unusual addition of credentials to an OAuth app", "alert_node_id": "80", "alert_type": "MCAS_ALERT_ANUBIS_DETECTION_ADD_SECRET_TO_APP", "description": "The user Luciano Herrera (pwilson@niseko.alpineskiho
- `E0001` [log_observation] {"alert_name": "Internal phishing lexpaign", "alert_node_id": "88", "alert_type": "e0f73c5f-899b-494f-866d-952f8fb1ee74", "description": "A user was observed to have sent phishing email from this device to recipients ins

</details>

### Turn 2: action=`submit`  (latency 33.2s)
**Thought:** I have retrieved all 21 evidence cards. I need to reconstruct the attack chain by grouping these alerts into temporally ordered, fine-grained attack steps. The evidence shows a multi-stage attack: initial phishing (E0001), lateral movement to a workstation (mb-winclient) with credential theft (E0005-E0010, E0018), lateral movement to a server (mb-adfs) using Impacket (E0002), execution of malicious PowerShell/renamed executables (E0014, E0017), persistence via services/tasks (E0012, E0013, E0016), and credential/secret theft from ADFS (E0019, E0020, E0021). There are also later events involving OAuth app credential addition (E0024, E0026) and a repeated tool execution (E0027). I will now build the chain.

## Reflection events

```json
{
 "turn": 2,
 "agent_method": "reflection",
 "latency_sec": 31.668129682540894,
 "observed_evidence_ids": [
  "E0008",
  "E0012",
  "E0021",
  "E0020",
  "E0026",
  "E0002",
  "E0014",
  "E0017",
  "E0016",
  "E0006",
  "E0019",
  "E0009",
  "E0007",
  "E0015",
  "E0005",
  "E0013",
  "E0010",
  "E0018",
  "E0027",
  "E0024",
  "E0001"
 ],
 "reflection": {
  "issues": [
   "S19 and S20 represent the same security intent (adding credentials to SimulandApp) and should be consolidated to avoid redundancy, as they are distinct alert nodes but part of the same campaign behavior.",
   "S17 and S18 are distinct alert nodes (gsmith vs MB-DC1) and should remain separate to reflect the different actors/hosts involved in the DKM key read.",
   "S21 is a distinct alert node (E0027) occurring later in time (2024-07-06) and should remain separate from S15 (E0017) to reflect the temporal gap and continued malicious activity."
  ],
  "changes": [
   "Consolidated S19 and S20 into a single step S19, citing both E0024 and E0026 as supporting evidence.",
   "Renumbered subsequent steps to maintain sequential IDs.",
   "Updated causal edges to reflect the consolidated step and maintain temporal ordering."
  ],
  "confidence": "high"
 },
 "parse_error": null,
 "raw": "{\n  \"reflection\": {\n    \"issues\": [\n      \"S19 and S20 represent the same security intent (adding credentials to SimulandApp) and should be consolidated to avoid redundancy, as they are distinct alert nodes but part of the same campaign behavior.\",\n      \"S17 and S18 are distinct alert nodes (gsmith vs MB-DC1) and should remain separate to reflect the different actors/hosts involved in the DKM key read.\",\n      \"S21 is a distinct alert node (E0027) occurring later in time (2024-07-06) and should remain separate from S15 (E0017) to reflect the temporal gap and continued malicious activity.\"\n    ],\n    \"changes\": [\n      \"Consolidated S19 and S20 into a single step S19, citing both E0024 and E0026 as supporting evidence.\",\n      \"Renumbered subsequent steps to maintain sequential IDs.\",\n      \"Updated causal edges to reflect the consolidated step and maintain temporal ordering.\"\n    ],\n    \"confidence\": \"high\"\n  },\n  \"working_chain\": {\n    \"incident_summary\": \"An attacker initiated an internal phishing campaign, compromised a workstation (mb-winclient) to steal credentials via LSASS access and LDAP queries, moved laterally to an ADFS server (mb-adfs) using Impacket, executed malicious PowerShell and renamed executables, established persistence via services and tasks, and attempted to extract ADFS private keys and DKM keys. Later, the attacker added credentials to an OAuth app.\",\n    \"attack_chain\": [\n      {\n        \"step_id\": \"S1\",\n        \"order\": 1,\n        \"attack_step\": \"Internal phishing campaign\",\n        \"step_description\": \"A user sent phishing emails to internal recipients, likely to compromise accounts or spread malware.\",\n     
```
## Raw model responses

<details><summary>Model call 1 (turn 1, phase=controller)</summary>

```
{
  "thought": "No evidence has been observed yet. I need to retrieve the initial set of evidence cards to begin reconstructing the attack chain. I will start with a broad query to find the earliest or most significant security alerts.",
  "action": "query_evidence",
  "query_intent": "Find the earliest security alerts or initial compromise indicators in the incident.",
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
  "thought": "I have retrieved all 21 evidence cards. I need to reconstruct the attack chain by grouping these alerts into temporally ordered, fine-grained attack steps. The evidence shows a multi-stage attack: initial phishing (E0001), lateral movement to a workstation (mb-winclient) with credential theft (E0005-E0010, E0018), lateral movement to a server (mb-adfs) using Impacket (E0002), execution of malicious PowerShell/renamed executables (E0014, E0017), persistence via services/tasks (E0012, E0013, E0016), and credential/secret theft from ADFS (E0019, E0020, E0021). There are also later events involving OAuth app credential addition (E0024, E0026) and a repeated tool execution (E0027). I will now build the chain.",
  "action": "submit",
  "query_intent": "",
  "working_chain": {
    "incident_summary": "An attacker initiated an internal phishing campaign, compromised a workstation (mb-winclient) to steal credentials via LSASS access and LDAP queries, moved laterally to an ADFS server (mb-adfs) using Impacket, executed malicious PowerShell and renamed executables, established persistence via services and tasks, and attempted to extract ADFS private keys and DKM keys. Later, the attacker added credentials to an OAuth app.",
    "attack_chain": [
      {
        "step_id": "S1",
        "order": 1,
        "attack_step": "Internal phishing campaign",
        "step_description": "A user sent phishing emails to internal recipients, likely to compromise accounts or spread malware.",
        "tactic": "Initial Access",
        "technique_id": "T1566",
        "technique_name": "Phishing",
        "entities": {
          "files": [],
          "processes": [],
          "hosts": [],
          "urls": [
            "http://ym018491661.wittytree-b6f239d6.northeurope.azurecontainerapps.io/"
          ],
          "accounts": [
            "Nina Sullivan",
            "Lucas Grey"
          ]
        },
        "supporting_evidence": [
          "E0001"
        ],
        "confidence": "high"
      },
      {
        "step_id": "S2",
        "order": 2,
        "attack_step": "Suspicious system hardware discovery",
        "step_description": "A known tool was used to gather information on the device mb-winclient, indicating reconnaissance.",
        "tactic": "Discovery",
        "technique_id": "T1082",
        "technique_name": "System Information Discovery",
        "entities": {
          "files": [],
          "processes": [
            "svchost.exe"
          ],
          "hosts": [
            "mb-winclient"
          ],
          "urls": [],
          "accounts": [
            "bjenkins",
            "pwilson"
          ]
        },
        "supporting_evidence": [
          "E0008"
        ],
        "confidence": "medium"
      },
      {
        "step_id": "S3",
        "order": 3,
        "attack_step": "Suspicious sequence of exploration activities on mb-winclient",
        "step_description": "A process called a set of Windows commands to identify assets and coordinate lateral movement on mb-winclient.",
        "tactic": "Discovery",
        "technique_id": "T1016",
        "technique_name": "System Network Configuration Discovery",
        "entities": {
          "files": [],
          "processes": [
            "svchost.exe"
          ],
          "hosts": [
            "mb-winclient"
          ],
          "urls": [],
          "accounts": [
            "bjenkins",
            "pwilson"
          ]
        },
        "supporting_evidence": [
          "E0005"
        ],
        "confidence": "medium"
      },
      {
        "step_id": "S4",
        "order": 4,
        "attack_step": "Process injection with potentially malicious code",
        "step_description": "Code was injected into a process on mb-winclient, likely to hide malicious execution.",
        "tactic": "Defense Evasion",
        "technique_id": "T1055",
        "technique_name": "Process Injection",
        "entities": {
          "files": [],
   
```
</details>

<details><summary>Model call 3 (turn 2, phase=reflection)</summary>

```
{
  "reflection": {
    "issues": [
      "S19 and S20 represent the same security intent (adding credentials to SimulandApp) and should be consolidated to avoid redundancy, as they are distinct alert nodes but part of the same campaign behavior.",
      "S17 and S18 are distinct alert nodes (gsmith vs MB-DC1) and should remain separate to reflect the different actors/hosts involved in the DKM key read.",
      "S21 is a distinct alert node (E0027) occurring later in time (2024-07-06) and should remain separate from S15 (E0017) to reflect the temporal gap and continued malicious activity."
    ],
    "changes": [
      "Consolidated S19 and S20 into a single step S19, citing both E0024 and E0026 as supporting evidence.",
      "Renumbered subsequent steps to maintain sequential IDs.",
      "Updated causal edges to reflect the consolidated step and maintain temporal ordering."
    ],
    "confidence": "high"
  },
  "working_chain": {
    "incident_summary": "An attacker initiated an internal phishing campaign, compromised a workstation (mb-winclient) to steal credentials via LSASS access and LDAP queries, moved laterally to an ADFS server (mb-adfs) using Impacket, executed malicious PowerShell and renamed executables, established persistence via services and tasks, and attempted to extract ADFS private keys and DKM keys. Later, the attacker added credentials to an OAuth app.",
    "attack_chain": [
      {
        "step_id": "S1",
        "order": 1,
        "attack_step": "Internal phishing campaign",
        "step_description": "A user sent phishing emails to internal recipients, likely to compromise accounts or spread malware.",
        "tactic": "Initial Access",
        "technique_id": "T1566",
        "technique_name": "Phishing",
        "entities": {
          "files": [],
          "processes": [],
          "hosts": [],
          "urls": [
            "http://ym018491661.wittytree-b6f239d6.northeurope.azurecontainerapps.io/"
          ],
          "accounts": [
            "Nina Sullivan",
            "Lucas Grey"
          ]
        },
        "supporting_evidence": [
          "E0001"
        ],
        "confidence": "high"
      },
      {
        "step_id": "S2",
        "order": 2,
        "attack_step": "Suspicious system hardware discovery",
        "step_description": "A known tool was used to gather information on the device mb-winclient, indicating reconnaissance.",
        "tactic": "Discovery",
        "technique_id": "T1082",
        "technique_name": "System Information Discovery",
        "entities": {
          "files": [],
          "processes": [
            "svchost.exe"
          ],
          "hosts": [
            "mb-winclient"
          ],
          "urls": [],
          "accounts": [
            "bjenkins",
            "pwilson"
          ]
        },
        "supporting_evidence": [
          "E0008"
        ],
        "confidence": "medium"
      },
      {
        "step_id": "S3",
        "order": 3,
        "attack_step": "Suspicious sequence of exploration activities on mb-winclient",
        "step_description": "A process called a set of Windows commands to identify assets and coordinate lateral movement on mb-winclient.",
        "tactic": "Discovery",
        "technique_id": "T1016",
        "technique_name": "System Network Configuration Discovery",
        "entities": {
          "files": [],
          "processes": [
            "svchost.exe"
          ],
          "hosts": [
            "mb-winclient"
          ],
          "urls": [],
          "accounts": [
            "bjenkins",
            "pwilson"
          ]
        },
        "supporting_evidence": [
          "E0005"
        ],
        "confidence": "medium"
      },
      {
        "step_id": "S4",
        "order": 4,
        "attack_step": "Process injection with potentially malicious code",
        "step_description": "Code was injected into a process on mb-winclient, likely to hide malicious execution.",
        "tacti
```
</details>

## Final predicted chain

| # | tactic | technique | step | evidence |
|---|---|---|---|---|
| 1 | Initial Access | T1566 | Internal phishing campaign | E0001 |
| 2 | Discovery | T1082 | Suspicious system hardware discovery | E0008 |
| 3 | Discovery | T1016 | Suspicious sequence of exploration activities on mb-winclient | E0005 |
| 4 | Defense Evasion | T1055 | Process injection with potentially malicious code | E0006 |
| 5 | Execution | T1059.001 | Malicious PowerShell Cmdlet invocation | E0007 |
| 6 | Credential Access | T1003.001 | Suspicious access to LSASS service | E0009 |
| 7 | Discovery | T1087 | Suspicious LDAP query | E0010 |
| 8 | Credential Access | T1003.001 | Sensitive credential memory read | E0018 |
| 9 | Lateral Movement | T1021 | Ongoing hands-on-keyboard attack via Impacket toolkit | E0002 |
| 10 | Persistence | T1543.003 | Suspicious service creation | E0012 |
| 11 | Persistence | T1543.003 | Suspicious service registration | E0013 |
| 12 | Defense Evasion | T1027 | System executable renamed and launched | E0014 |
| 13 | Discovery | T1016 | Suspicious sequence of exploration activities on mb-adfs | E0015 |
| 14 | Persistence | T1053.005 | Suspicious Task Scheduler activity | E0016 |
| 15 | Defense Evasion | T1027 | Attempt to hide use of dual-purpose tool | E0017 |
| 16 | Credential Access | T1552.001 | ADFS private key extraction attempt | E0019 |
| 17 | Credential Access | T1552 | Suspected AD FS DKM key read by gsmith | E0020 |
| 18 | Credential Access | T1552 | Suspected AD FS DKM key read by MB-DC1 | E0021 |
| 19 | Credential Access | T1550 | Unusual addition of credentials to an OAuth app | E0024, E0026 |
| 20 | Defense Evasion | T1027 | Attempt to hide use of dual-purpose tool (repeat) | E0027 |

## Gold chain

| # | tactic | technique | step | evidence |
|---|---|---|---|---|
| 1 | Lateral Movement | T1534 | Internal phishing lexpaign | E0001 |
| 2 | Persistence | T1021.002 | Ongoing hands-on-keyboard attack via Impacket toolkit | E0002 |
| 3 | Persistence | T1543.003 | Suspicious remote activity | E0003 |
| 4 | Initial Access | UNKNOWN | Malicious URL was clicked on that device | E0004 |
| 5 | Discovery | T1087.001 | Suspicious sequence of exploration activities | E0005 |
| 6 | Privilege Escalation | T1055.001 | A process was injected with potentially malicious code | E0006 |
| 7 | Credential Access | T1059.001 | A malicious PowerShell Cmdlet was invoked on the machine | E0007 |
| 8 | Defense Evasion | T1497.001 | Suspicious System Hardware Discovery | E0008 |
| 9 | Defense Evasion | T1003.001 | Suspicious access to LSASS service | E0009 |
| 10 | Credential Access | T1087.002 | Suspicious LDAP query | E0010 |
| 11 | Credential Access | T1003.006 | Suspected DCSync attack (replication of directory services) | E0011 |
| 12 | Execution | T1569.002 | Suspicious service creation | E0012 |
| 13 | Persistence | T1036.004 | Suspicious service registration | E0013 |
| 14 | Defense Evasion | T1036.003 | System executable renamed and launched | E0014 |
| 15 | Discovery | T1087.001 | Suspicious sequence of exploration activities | E0015 |
| 16 | Persistence | T1053.005 | Suspicious Task Scheduler activity | E0016 |
| 17 | Defense Evasion | T1036.003 | Attempt to hide use of dual-purpose tool | E0017 |
| 18 | Defense Evasion | T1003.001 | Sensitive credential memory read | E0018 |
| 19 | Credential Access | T1087.002 | ADFS private key extraction attempt | E0019 |
| 20 | Credential Access | T1552.004 | Suspected AD FS DKM key read | E0020 |
| 21 | Credential Access | T1552.004 | Suspected AD FS DKM key read | E0021 |
| 22 | Initial Access | T1566.002 | A potentially malicious URL click was detected | E0022 |
| 23 | Initial Access | T1566.002 | Email messages containing malicious URL removed after delivery​ | E0023 |
| 24 | Persistence | T1098.001 | Unusual addition of credentials to an OAuth app | E0024 |
| 25 | Initial Access | T1566.002 | Email messages containing malicious URL removed after delivery​ | E0025 |
| 26 | Persistence | T1098.001 | Unusual addition of credentials to an OAuth app | E0026 |
| 27 | Defense Evasion | T1036.003 | Attempt to hide use of dual-purpose tool | E0027 |

## Metrics

### Paper headline metrics (Table 3)

| metric | value | meaning |
|---|---|---|
| retrieval_step_coverage | 0.778 | fraction of gold steps whose evidence the agent ever retrieved |
| grouping_bcubed_f1 | 0.875 | how well cited evidence is grouped into the same steps as gold |
| ordering_pairwise_accuracy | 0.916 | fraction of matched step pairs in the same relative order as gold |
| grounding_step_evidence_f1 | 0.983 | per-step evidence citation F1 against gold |
| attribution_gap_rate | 0.000 | share of observed gold evidence never cited in a step |

### Label and position accuracy (matched steps compared position by position)

| metric | value |
|---|---|
| aligned_steps | 20 |
| position_tactic_accuracy | 0.050 |
| position_technique_accuracy | 0.000 |
| attack_step_title_token_f1 | 0.094 |
| step_description_token_f1 | 0.130 |
| n_pred_steps | 20 |
| n_gold_steps | 27 |

### Matching-based coverage and evidence totals

| metric | value | caution |
|---|---|---|
| step_coverage_score | 0.741 | 1.0 only means every gold step got some evidence-overlapping partner; labels/order ignored |
| unmatched_gold_step_rate | 0.259 |  |
| extra_pred_step_rate | 0.000 |  |
| evidence_precision | 1.000 | over the union of all cited evidence IDs |
| evidence_recall | 0.778 | over the union of all gold evidence IDs |
| evidence_f1 | 0.875 |  |
| causal_edge_f1_order_aligned | 0.844 | position-pair comparison; any linear chain of equal length scores 1.0 against a linear gold chain |