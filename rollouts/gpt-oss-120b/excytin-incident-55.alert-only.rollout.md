# Agent rollout: excytin-incident-55
model=`gpt-oss-120b` provider=`openai` kernel=`ECRAG` method=`reflection` action_mode=`typed` max_turns=15 top_k=32
latency_sec=48.4

## Turns

### Turn 1: action=`query_evidence`  (latency 1.2s)
**Thought:** No evidence cards have been retrieved yet; need initial alerts and telemetry to identify entry, execution, and lateral movement steps.
**Query:** step support evidence Retrieve all available evidence cards for incident CASE, including alert nodes, process creation events, file access logs, network connection records, authentication events, and any host or account identifiers.
**Retrieved evidence:** E0008, E0012, E0022, E0021, E0020, E0004, E0026, E0002, E0014, E0017, E0016, E0003, E0006, E0019, E0009, E0007, E0015, E0005, E0013, E0010, E0018, E0027, E0025, E0024, E0001, E0023, E0011
_Retrieval note: {'kernel': 'ECRAG', 'mode': 'step_query_evidence_centric_expand_rerank', 'selected_evidence_ids': ['E0008', 'E0012', 'E0022', 'E0021', 'E0020', 'E0004', 'E0026', 'E0002', 'E0014', 'E0017', 'E0016', 'E0003', 'E0006', 'E0019', 'E0009', 'E0007', 'E0015', 'E0005', 'E0013', 'E0010', 'E0018', 'E0027', 'E0025', 'E0024', 'E0001', 'E0023', 'E0011'], 'scores': [{'evidence_id': 'E0018', 'score': 3.1673}, {'evidence_id': 'E0014', 'score': 3.1523}, {'evidence_id': 'E0006', 'score': 3.1123}, {'evidence_id': 'E0001', 'score': 3.1004}, {'evidence_id': 'E0008', 'score': 3.0996}, {'evidence_id': 'E0019', 'score': 3.0961}, {'evidence_id': 'E0007', 'score': 3.0893}, {'evidence_id': 'E0010', 'score': 3.0881}, {'evidence_id': 'E0009', 'score': 3.0866}, {'evidence_id': 'E0003', 'score': 3.0784}, {'evidence_id': 'E0026', 'score': 3.0726}, {'evidence_id': 'E0002', 'score': 3.0717}, {'evidence_id': 'E0024', 'score': 3.0713}, {'evidence_id': 'E0016', 'score': 3.07}, {'evidence_id': 'E0015', 'score': 3.049}, {'evidence_id': 'E0005', 'score': 3.0464}, {'evidence_id': 'E0017', 'score': 3.0367}, {'evidence_id': 'E0027', 'score': 3.0353}, {'evidence_id': 'E0023', 'score': 3.008}, {'evidence_id': 'E0025', 'score': 3.0073}, {'evidence_id': 'E0004', 'score': 3.0037}, {'evidence_id': 'E0022', 'score': 3.0029}, {'evidence_id': 'E0021', 'score': 2.9046}, {'evidence_id': 'E0020', 'score': 2.9036}, {'evidence_id': 'E0012', 'score': 2.7698}, {'evidence_id': 'E0013', 'score': 2.4489}, {'evidence_id': 'E0011', 'score': 2.4075}], 'action_type': 'query_evidence', 'original_query_intent': 'Retrieve all available evidence cards for incident CASE, including alert nodes, process creation events, file access logs, network connection records, authentication events, and any host or account identifiers.', 'cleaned_query_intent': 'Retrieve all available evidence cards for incident CASE, including alert nodes, process creation events, file access logs, network connection records, authentication events, and any host or account identifiers.'}_

<details><summary>Observation: 27 evidence cards</summary>

- `E0008` [log_observation] {"alert_name": "Suspicious System Hardware Discovery", "alert_node_id": "0", "alert_type": "WindowsDefenderAtp", "compromised_entity": "mb-winclient.internal.niseko.alpineskihouse.co", "description": "A known tool or tec
- `E0012` [log_observation] {"alert_name": "Suspicious service creation", "alert_node_id": "101", "alert_type": "MaliciousServiceCreationSecurityAlert", "description": "gsmith created DDLOXJDSQSNGMUKKFUXQ in order to execute potentially malicious c
- `E0022` [log_observation] {"alert_name": "A potentially malicious URL click was detected", "alert_node_id": "104", "alert_type": "a74bb32a-541b-47fb-adfd-f8c62ce3d59b", "description": "We have detected that one of your users has recently clicked 
- `E0021` [log_observation] {"alert_name": "Suspected AD FS DKM key read", "alert_node_id": "105", "alert_type": "AdfsDistributedKeyManagerReadSecurityAlert", "description": "MB-DC1 read the DKM key of ADFS object id 4cac49d3-29d3-407e-8c9b-b7ebb21
- `E0020` [log_observation] {"alert_name": "Suspected AD FS DKM key read", "alert_node_id": "106", "alert_type": "AdfsDistributedKeyManagerReadSecurityAlert", "description": "gsmith read the DKM key of ADFS object id 4cac49d3-29d3-407e-8c9b-b7ebb21
- `E0004` [log_observation] {"alert_name": "Malicious URL was clicked on that device", "alert_node_id": "107", "alert_type": "69c30f43-6c11-4db2-b50b-e6099faac819", "description": "Malicious URL was clicked on that device", "display_name": "Malicio
- `E0026` [log_observation] {"alert_name": "Unusual addition of credentials to an OAuth app", "alert_node_id": "108", "alert_type": "MCAS_ALERT_ANUBIS_DETECTION_ADD_SECRET_TO_APP", "description": "The user Luciano Herrera (pwilson@niseko.alpineskih
- `E0002` [log_observation] {"alert_name": "Ongoing hands-on-keyboard attack via Impacket toolkit", "alert_node_id": "16", "alert_type": "WindowsDefenderAtp", "compromised_entity": "mb-adfs.internal.niseko.alpineskihouse.co", "description": "Suspic
- `E0014` [log_observation] {"alert_name": "System executable renamed and launched", "alert_node_id": "27", "alert_type": "WindowsDefenderAtp", "compromised_entity": "mb-adfs.internal.niseko.alpineskihouse.co", "description": "A Windows executable 
- `E0017` [log_observation] {"alert_name": "Attempt to hide use of dual-purpose tool", "alert_node_id": "32", "alert_type": "WindowsDefenderAtp", "compromised_entity": "mb-adfs.internal.niseko.alpineskihouse.co", "description": "A known public tool
- `E0016` [log_observation] {"alert_name": "Suspicious Task Scheduler activity", "alert_node_id": "33", "alert_type": "WindowsDefenderAtp", "compromised_entity": "mb-adfs.internal.niseko.alpineskihouse.co", "description": "A process involved in ear
- `E0003` [log_observation] {"alert_name": "Suspicious remote activity", "alert_node_id": "37", "alert_type": "WindowsDefenderAtp", "compromised_entity": "mb-adfs.internal.niseko.alpineskihouse.co", "description": "Suspicious activity initiated rem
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
- `E0025` [log_observation] {"alert_name": "Email messages containing malicious URL removed after delivery​", "alert_node_id": "70", "alert_type": "8e6ba277-ef39-404e-aaf1-294f6d9a2b88", "description": "Emails with malicious URL that were delivered
- `E0024` [log_observation] {"alert_name": "Unusual addition of credentials to an OAuth app", "alert_node_id": "80", "alert_type": "MCAS_ALERT_ANUBIS_DETECTION_ADD_SECRET_TO_APP", "description": "The user Luciano Herrera (pwilson@niseko.alpineskiho
- `E0001` [log_observation] {"alert_name": "Internal phishing lexpaign", "alert_node_id": "88", "alert_type": "e0f73c5f-899b-494f-866d-952f8fb1ee74", "description": "A user was observed to have sent phishing email from this device to recipients ins
- `E0023` [log_observation] {"alert_name": "Email messages containing malicious URL removed after delivery​", "alert_node_id": "92", "alert_type": "8e6ba277-ef39-404e-aaf1-294f6d9a2b88", "description": "Emails with malicious URL that were delivered
- `E0011` [log_observation] {"alert_name": "Suspected DCSync attack (replication of directory services)", "alert_node_id": "98", "alert_type": "DirectoryServicesReplicationSecurityAlert", "description": "Luciano Herrera (CIO) on MB-WINCLIENT sent 1

</details>

### Turn 2: action=`submit`  (latency 23.6s)
**Thought:** Constructed a fine-grained attack chain covering phishing, malicious URL click, credential dumping, DCSync, lateral movement via Impacket, remote activity, service creation/registration, executable masquerading, scheduled task, tool hiding, AD FS key extraction, OAuth credential addition, and cleanup. All steps are supported by at least one evidence ID.

## Reflection events

```json
{
 "turn": 2,
 "agent_method": "reflection",
 "latency_sec": 23.556466341018677,
 "observed_evidence_ids": [
  "E0008",
  "E0012",
  "E0022",
  "E0021",
  "E0020",
  "E0004",
  "E0026",
  "E0002",
  "E0014",
  "E0017",
  "E0016",
  "E0003",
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
  "E0025",
  "E0024",
  "E0001",
  "E0023",
  "E0011"
 ],
 "reflection": {
  "issues": [
   "S1 used wrong ATT&CK tactic (Credential Access) for internal phishing; should be Initial Access.",
   "S2 duplicated evidence (E0004) not needed; keep single supporting evidence.",
   "S3 merged LSASS access and memory dump into one step; should be split into two distinct steps.",
   "S12 merged two distinct DKM key read events (gsmith and MB-DC1) into one step; should be split.",
   "Several steps have low confidence due to ambiguous tactic mapping (e.g., remote activity, service registration).",
   "Causal edges reference evidence that is no longer directly supporting the linked steps after splitting."
  ],
  "changes": [
   "Adjusted S1 tactic to Initial Access and confirmed technique T1566.001.",
   "Removed duplicate evidence citation for S2; kept E0022 as primary support.",
   "Split LSASS-related actions into S3 (access to LSASS service) and S4 (memory dump of LSASS).",
   "Split DKM key reads into S13 (gsmith read) and S14 (MB-DC1 read).",
   "Renumbered subsequent steps to maintain order and updated step IDs.",
   "Updated tactics and technique IDs where clearer mapping exists.",
   "Rebuilt causal_edges to reflect the new step ordering and use supporting evidence that directly relates to each edge."
  ],
  "confidence": "medium"
 },
 "parse_error": null,
 "raw": "We need to produce reflection JSON with issues, changes, confidence, and revised working_chain. The current working_chain likely has issues: some steps not supported by evidence (e.g., S1 internal phishing email: evidence E0001 does mention internal phishing, ok). But many steps may lack support evidence: S3 dump LSASS includes evidence E0009 and E0018 (both LSASS access and memory read). Fine. S4 DCSync evidence E0011 present. S5 Impacket evidence E0002 present. S6 remote activity evidence E0003 present. S7 service creation evidence E0012 present. S8 service registration evidence E0013 present. S9 renamed executable evidence E0014 present. S10 scheduled task evidence E0016 present. S11 hide tool evidence E0017 present. S12 DKM key read evidence includes both E0020 and E0021 (both present). S13 LDAP query attempt evidence E0019 present. S14 OAuth credential addition evidence E0024 present. S15 second occurrence E0026 present. S16 email removal evidence E0025 present. S17 hardware discovery evidence E0008 present.\n\nPotential issues: step ordering may be off; separate duplicate events like S12 includes both E0020 and E0021 which are two distinct DKM key reads (one by gsmith, one by MB-DC1). Should be split into two steps: one for gsmith readi
```
## Raw model responses

<details><summary>Model call 1 (turn 1, phase=controller)</summary>

```
The user is asking to operate in AGENTIC attack-chain reconstruction mode, but we have no evidence cards provided yet. We need to query for evidence. The system instructs we must output JSON with fields: thought, action, query_intent, working_chain. Since we have no evidence, we need to query. Probably query_evidence with a general intent like "retrieve all alert cards for incident CASE". The query should be specific. We need to follow the format.

So response: action: query_evidence, query_intent: "retrieve all evidence cards related to incident CASE, focusing on alerts, processes, network connections, file accesses, authentication events". Thought: need initial evidence. Provide empty working_chain.

Let's output JSON accordingly.{
  "thought": "No evidence cards have been retrieved yet; need initial alerts and telemetry to identify entry, execution, and lateral movement steps.",
  "action": "query_evidence",
  "query_intent": "Retrieve all available evidence cards for incident CASE, including alert nodes, process creation events, file access logs, network connection records, authentication events, and any host or account identifiers.",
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
We need to decide next action. We have many evidence cards, need to start building chain. First step: identify high-level attack flow.

Observations:

- E0001: internal phishing campaign from user (maybe compromised) on July 1.

- E0002: Impacket toolkit execution on mb-adfs (hands-on-keyboard). That implies lateral movement and remote execution.

- E0003: Suspicious remote activity on mb-adfs.

- E0004, E0005, E0006, E0007, E0008 etc: many alerts on mb-winclient about malicious PowerShell, LSASS access, process injection, hardware discovery.

- E0010: suspicious LDAP query on mb-winclient.

- E0011: DCSync replication request from Luciano Herrera (CIO) on MB-WINCLIENT to MB-DC1.

- E0012: Suspicious service creation by gsmith on MB-ADFS.

- E0013: service registration on MB-ADFS.

- E0014: renamed system executable launched on mb-adfs.

- E0015: suspicious sequence of exploration activities on mb-adfs (powershell commands etc.)

- E0016: Task Scheduler activity on mb-adfs (persistence).

- E0017: attempt to hide dual-purpose tool on mb-adfs.

- E0018: LSASS memory read on mb-winclient.

- E0019: ADFS private key extraction attempt (LDAP query) on mb-adfs.

- E0020/E0021: AD FS DKM key read by gsmith and MB-DC1.

- E0022: malicious URL click detected (user Lucas Grey etc.) linking to ym... URL.

- E0023: email messages containing malicious URL removed after delivery (same URL), involving Lucas Grey and account bjenkins.

- E0024: unusual addition of credentials to OAuth app (Luciano Herrera) on 12:07 July 2.

- E0025: email messages containing malicious URL removed after delivery (different URL kn...), account Nina Sullivan.

- E0026: unusual addition of credentials to OAuth app (Luciano Herrera) on July 3.

- E0027: duplicate of dual-purpose tool hidden on mb-adfs (July 6).

Thus many steps: phishing, malicious URL click, credential theft, LSASS dumping, DCSync, AD FS key extraction, service creation, renamed executable, task scheduler, OAuth app credential addition.

We need to output steps with evidence IDs.

We are at turn 2, need to propose querying more detail maybe inspect some evidence to get more fields like process command lines for technique mapping. But we have enough to construct chain? However need to ensure each step is distinct and supported. Might need to inspect some to get technique IDs. But we can use UNKNOWN if uncertain.

We could start building chain now, but we may need more details for ATT&CK mapping. Could proceed to add steps based on observed alerts, using low confidence for unknown technique. Probably okay.

We need to output a JSON action with query_intent or submit? Since we can start building chain gradually. Prefer to expand entity: perhaps pivot on "mb-winclient" to see more related evidence? But we already have many.

Maybe better to inspect a specific evidence to get more detail for technique mapping (e.g., E0014 renamed executable). However we have description.

Probably we can start constructing tentative chain now, citing evidence IDs.

We need to include incident_summary.

Let's draft steps:

S1: Phishing email sent internally (E0001) - T1566.001 (Phishing: Spearphishing Attachment? Actually internal phishing). tactic: Initial Access.

S2: User clicks malicious URL (E0022/E0023) - T1566.002 (Spearphishing Link) - Credential Phishing leads to credential theft. This is on user "Lucas Grey". Might be credential harvesting.

S3: LSASS memory read on mb-winclient (E0009/E0018) - T1003 Credential Dumping.

S4: DCSync replication request (E0011) - T1003.006 (DCSync).

S5: Impacket execution on mb-adfs (E0002) - T1021.002 (Remote Services) lateral movement.

S6: Suspicious remote activity (E0003) - maybe command execution remote.

S7: Service creation/registration on mb-adfs (E0012/E0013) - T1543.003 (Create or Modify System Process: Windows Service) Persistence.

S8: Renamed system executable launched (E0014) - T1036 Obfuscated/Stored Files/Info? Actually "Masquerading" T1036.005.

S9: Task Sch
```
</details>

<details><summary>Model call 3 (turn 2, phase=reflection)</summary>

```
We need to produce reflection JSON with issues, changes, confidence, and revised working_chain. The current working_chain likely has issues: some steps not supported by evidence (e.g., S1 internal phishing email: evidence E0001 does mention internal phishing, ok). But many steps may lack support evidence: S3 dump LSASS includes evidence E0009 and E0018 (both LSASS access and memory read). Fine. S4 DCSync evidence E0011 present. S5 Impacket evidence E0002 present. S6 remote activity evidence E0003 present. S7 service creation evidence E0012 present. S8 service registration evidence E0013 present. S9 renamed executable evidence E0014 present. S10 scheduled task evidence E0016 present. S11 hide tool evidence E0017 present. S12 DKM key read evidence includes both E0020 and E0021 (both present). S13 LDAP query attempt evidence E0019 present. S14 OAuth credential addition evidence E0024 present. S15 second occurrence E0026 present. S16 email removal evidence E0025 present. S17 hardware discovery evidence E0008 present.

Potential issues: step ordering may be off; separate duplicate events like S12 includes both E0020 and E0021 which are two distinct DKM key reads (one by gsmith, one by MB-DC1). Should be split into two steps: one for gsmith reading DKM key (E0020), another for MB-DC1 reading DKM key (E0021). Also S14 and S15 are duplicated same action, could be merged or kept separate if timestamps differ but maybe need separate steps? Could be separate but fine.

Also S1 internal phishing email: evidence E0001 shows internal phishing. Good. S2 is malicious URL click: evidence E0022 is URL click; also E0004 is malicious URL clicked on that device (maybe duplicate). Should consider merging or separate? Both indicate URL click. Could keep S2 using E0022 and maybe also cite E0004 as duplicate but not needed.

S6 "Initiate suspicious remote activity" maybe same as E0003 remote activity, fine.

S8 "Register system program as a service": evidence E0013 registration of services.exe; but also E0012 is creation of service with name; both are separate actions: service creation and service registration. Might be fine.

Potential lower confidence steps: Some steps like S1 tactic is Credential Access but internal phishing is initial access, ATT&CK T1566.001 is Phishing; tactic should be Initial Access, not Credential Access. So confidence lower.

S2 tactic should be Initial Access correct.

Also S3 LSASS dumping is Credential Access correct.

S5 Impacket lateral movement is T1068? They used T1021.002 correct.

Check S6 remote activity may be Execution (Remote Services) but remote activity is maybe Command and Control? Might lower confidence.

Now reflection must list issues and changes.

We need to output revised working_chain after adjustments: adjust tactics, split DKM read into two steps, maybe adjust edges accordingly.

Also potentially drop step S15 duplicate (if same as S14, maybe keep but distinct). Could keep both separate as separate OAuth additions timestamps differ (E0024 and E0026). That is fine.

Also ensure each step only cites appropriate evidence, not multiple distinct commands. S12 currently cites two evidence IDs with same intent (DKM key read) but two distinct actors (gsmith vs MB-DC1). Should split: S12a for gsmith read (E0020), S12b for MB-DC1 read (E0021). Actually E0021 mentions MB-DC1 read DKM key (no account). So separate steps.

Also S3 currently cites E0009 and E0018: both LSASS related but one is "Suspicious access to LSASS service" and other "Sensitive credential memory read". Could be separate steps: one is LSASS access, second is memory read dump. Might split into two steps: first LSASS access (E0009), second memory dump (E0018). However both describe same overall credential dumping; but to follow fine granularity, separate.

Similarly S5 Impacket execution maybe also includes E0015 or E0005 "Suspicious sequence of exploration activities" on mb-adfs in addition to E0002. Might need separate step for exploration com
```
</details>

## Final predicted chain

| # | tactic | technique | step | evidence |
|---|---|---|---|---|
| 1 | Initial Access | T1566.001 | Send internal phishing email | E0001 |
| 2 | Initial Access | T1566.002 | Click malicious URL | E0022 |
| 3 | Credential Access | T1003 | Access LSASS service | E0009 |
| 4 | Credential Access | T1003 | Dump LSASS memory | E0018 |
| 5 | Credential Access | T1003.006 | Perform DCSync replication | E0011 |
| 6 | Lateral Movement | T1021.002 | Execute Impacket toolkit | E0002 |
| 7 | Execution | T1021 | Initiate suspicious remote activity | E0003 |
| 8 | Persistence | T1543.003 | Create malicious Windows service | E0012 |
| 9 | Persistence | T1543.003 | Register system program as service | E0013 |
| 10 | Defense Evasion | T1036.005 | Launch renamed system executable | E0014 |
| 11 | Persistence | T1053.005 | Create scheduled task | E0016 |
| 12 | Defense Evasion | T1036.005 | Hide dual‑purpose tool | E0017 |
| 13 | Credential Access | T1555.005 | Read AD FS DKM key (gsmith) | E0020 |
| 14 | Credential Access | T1555.005 | Read AD FS DKM key (MB-DC1) | E0021 |
| 15 | Credential Access | T1555.004 | Attempt ADFS private key extraction via LDAP | E0019 |
| 16 | Credential Access | T1550.004 | Add password credential to OAuth app | E0024 |
| 17 | Credential Access | T1550.004 | Add second password credential to OAuth app | E0026 |
| 18 | Defense Evasion | T1070.008 | Remove malicious emails | E0025 |
| 19 | Discovery | T1082 | Discover system hardware information | E0008 |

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
| retrieval_step_coverage | 1.000 | fraction of gold steps whose evidence the agent ever retrieved |
| grouping_bcubed_f1 | 0.851 | how well cited evidence is grouped into the same steps as gold |
| ordering_pairwise_accuracy | 0.749 | fraction of matched step pairs in the same relative order as gold |
| grounding_step_evidence_f1 | 1.000 | per-step evidence citation F1 against gold |
| attribution_gap_rate | 0.296 | share of observed gold evidence never cited in a step |

### Label and position accuracy (matched steps compared position by position)

| metric | value |
|---|---|
| aligned_steps | 19 |
| position_tactic_accuracy | 0.053 |
| position_technique_accuracy | 0.000 |
| attack_step_title_token_f1 | 0.048 |
| step_description_token_f1 | 0.108 |
| n_pred_steps | 19 |
| n_gold_steps | 27 |

### Matching-based coverage and evidence totals

| metric | value | caution |
|---|---|---|
| step_coverage_score | 0.704 | 1.0 only means every gold step got some evidence-overlapping partner; labels/order ignored |
| unmatched_gold_step_rate | 0.296 |  |
| extra_pred_step_rate | 0.000 |  |
| evidence_precision | 1.000 | over the union of all cited evidence IDs |
| evidence_recall | 0.704 | over the union of all gold evidence IDs |
| evidence_f1 | 0.826 |  |
| causal_edge_f1_order_aligned | 0.818 | position-pair comparison; any linear chain of equal length scores 1.0 against a linear gold chain |