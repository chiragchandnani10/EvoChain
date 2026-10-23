# Agent rollout: excytin-incident-322
model=`gpt-oss-120b` provider=`openai` kernel=`ECRAG` method=`reflection` action_mode=`typed` max_turns=15 top_k=32
latency_sec=62.9

## Turns

### Turn 1: action=`query_evidence`  (latency 1.0s)
**Thought:** No evidence cards have been retrieved yet; need to obtain the alert/evidence cards to begin constructing the attack chain.
**Query:** step support evidence Retrieve all available evidence cards (alerts and telemetry) for incident CASE from the ExCyTIn dataset.
**Retrieved evidence:** E0003, E0008, E0006, E0009, E0001, E0007, E0004, E0002
_Retrieval note: {'kernel': 'ECRAG', 'mode': 'step_query_evidence_centric_expand_rerank', 'selected_evidence_ids': ['E0003', 'E0008', 'E0006', 'E0009', 'E0001', 'E0007', 'E0004', 'E0002'], 'scores': [{'evidence_id': 'E0009', 'score': 3.0602}, {'evidence_id': 'E0008', 'score': 3.0595}, {'evidence_id': 'E0003', 'score': 3.0234}, {'evidence_id': 'E0001', 'score': 3.0139}, {'evidence_id': 'E0002', 'score': 3.0}, {'evidence_id': 'E0004', 'score': 2.4334}, {'evidence_id': 'E0007', 'score': 2.4256}, {'evidence_id': 'E0006', 'score': 2.4194}], 'action_type': 'query_evidence', 'original_query_intent': 'Retrieve all available evidence cards (alerts and telemetry) for incident CASE from the ExCyTIn dataset.', 'cleaned_query_intent': 'Retrieve all available evidence cards (alerts and telemetry) for incident CASE from the ExCyTIn dataset.'}_

<details><summary>Observation: 8 evidence cards</summary>

- `E0003` [log_observation] {"alert_name": "Malicious Url detected in Proxy logs", "alert_node_id": "11", "alert_type": "e34d562e-ef12-4c4e-9bc0-7c6ae357c015_c04d2067-b8be-4d0e-9c09-f7a4638edccc", "description": "Connection from 231.60.52.209 - vne
- `E0008` [log_observation] {"alert_name": "Suspicious credential dump from NTDS.dit", "alert_node_id": "16", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-dc.vnevado.alpineskihouse.co", "description": "Attackers dump NTDS.dit 
- `E0006` [log_observation] {"alert_name": "Email messages containing malicious URL removed after delivery​", "alert_node_id": "2", "alert_type": "8e6ba277-ef39-404e-aaf1-294f6d9a2b88", "description": "Emails with malicious URL that were delivered 
- `E0009` [log_observation] {"alert_name": "Ntdsutil collecting Active Directory information", "alert_node_id": "22", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-dc.vnevado.alpineskihouse.co", "description": "Attackers might 
- `E0001` [log_observation] {"alert_name": "User accessed a link in an email subsequently quarantined by ZAP", "alert_node_id": "23", "alert_type": "99f965e8-30a8-4217-b772-fe1bfbbfc305", "description": "A user clicked on a link in an email that wa
- `E0007` [log_observation] {"alert_name": "Azure Resource Manager operation from suspicious proxy IP address", "alert_node_id": "25", "alert_type": "ARM_OperationFromSuspiciousProxyIP", "description": "Microsoft Defender for Resource Manager detec
- `E0004` [log_observation] {"alert_name": "Suspicious Azure Resource Management activities by a risky user", "alert_node_id": "32", "alert_type": "09cfff97-a8d2-49d7-80e2-59aea5d97978", "description": "Suspicious cloud Azure Resource Management (A
- `E0002` [log_observation] {"alert_name": "Malicious URL was clicked on that device", "alert_node_id": "33", "alert_type": "babd2e31-96a2-448e-9dfb-252040115645", "description": "Malicious URL was clicked on that device", "display_name": "Maliciou

</details>

### Turn 2: action=`query`  (latency 14.1s)
**Query:** additional attack-chain evidence causal ordering entities
**Retrieved evidence:** E0005, E0003, E0008, E0006, E0009, E0001, E0007, E0004, E0002
_Retrieval note: {'kernel': 'ECRAG', 'mode': 'step_query_evidence_centric_expand_rerank', 'selected_evidence_ids': ['E0005', 'E0003', 'E0008', 'E0006', 'E0009', 'E0001', 'E0007', 'E0004', 'E0002'], 'scores': [{'evidence_id': 'E0001', 'score': 3.0788}, {'evidence_id': 'E0008', 'score': 3.0773}, {'evidence_id': 'E0002', 'score': 3.0745}, {'evidence_id': 'E0009', 'score': 3.0676}, {'evidence_id': 'E0003', 'score': 2.9801}, {'evidence_id': 'E0005', 'score': 2.4891}, {'evidence_id': 'E0006', 'score': 2.4823}, {'evidence_id': 'E0004', 'score': 2.4779}, {'evidence_id': 'E0007', 'score': 2.4607}]}_

<details><summary>Observation: 9 evidence cards</summary>

- `E0005` [log_observation] {"alert_name": "A potentially malicious URL click was detected", "alert_node_id": "0", "alert_type": "a74bb32a-541b-47fb-adfd-f8c62ce3d59b", "description": "We have detected that one of your users has recently clicked on
- `E0003` [log_observation] {"alert_name": "Malicious Url detected in Proxy logs", "alert_node_id": "11", "alert_type": "e34d562e-ef12-4c4e-9bc0-7c6ae357c015_c04d2067-b8be-4d0e-9c09-f7a4638edccc", "description": "Connection from 231.60.52.209 - vne
- `E0008` [log_observation] {"alert_name": "Suspicious credential dump from NTDS.dit", "alert_node_id": "16", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-dc.vnevado.alpineskihouse.co", "description": "Attackers dump NTDS.dit 
- `E0006` [log_observation] {"alert_name": "Email messages containing malicious URL removed after delivery​", "alert_node_id": "2", "alert_type": "8e6ba277-ef39-404e-aaf1-294f6d9a2b88", "description": "Emails with malicious URL that were delivered 
- `E0009` [log_observation] {"alert_name": "Ntdsutil collecting Active Directory information", "alert_node_id": "22", "alert_type": "WindowsDefenderAtp", "compromised_entity": "vnevado-dc.vnevado.alpineskihouse.co", "description": "Attackers might 
- `E0001` [log_observation] {"alert_name": "User accessed a link in an email subsequently quarantined by ZAP", "alert_node_id": "23", "alert_type": "99f965e8-30a8-4217-b772-fe1bfbbfc305", "description": "A user clicked on a link in an email that wa
- `E0007` [log_observation] {"alert_name": "Azure Resource Manager operation from suspicious proxy IP address", "alert_node_id": "25", "alert_type": "ARM_OperationFromSuspiciousProxyIP", "description": "Microsoft Defender for Resource Manager detec
- `E0004` [log_observation] {"alert_name": "Suspicious Azure Resource Management activities by a risky user", "alert_node_id": "32", "alert_type": "09cfff97-a8d2-49d7-80e2-59aea5d97978", "description": "Suspicious cloud Azure Resource Management (A
- `E0002` [log_observation] {"alert_name": "Malicious URL was clicked on that device", "alert_node_id": "33", "alert_type": "babd2e31-96a2-448e-9dfb-252040115645", "description": "Malicious URL was clicked on that device", "display_name": "Maliciou

</details>

### Turn 3: action=`submit`  (latency 24.0s)
**Thought:** All relevant alerts observed; constructed fine-grained chain with supporting evidence.

## Reflection events

```json
{
 "turn": 3,
 "agent_method": "reflection",
 "latency_sec": 23.743289709091187,
 "observed_evidence_ids": [
  "E0003",
  "E0008",
  "E0006",
  "E0009",
  "E0001",
  "E0007",
  "E0004",
  "E0002",
  "E0005"
 ],
 "reflection": {
  "issues": [
   "Step ordering did not follow timestamps (e.g., Alyssa click alert placed before earlier proxy connection).",
   "Step S2 originally had high confidence despite only an alert indicating a click; the evidence does not confirm the user action.",
   "Alyssa's malicious URL click was missing as a separate step; evidence E0005 references a different user.",
   "Evidence E0006 (email removal) was not used and is background, but it was not noted as such.",
   "Technique mapping for Azure Resource Manager steps was overly specific; the alerts describe suspicious activity without a clear ATT&CK technique."
  ],
  "changes": [
   "Reordered all steps to match chronological timestamps.",
   "Split the Alyssa click alert into its own low\u2011confidence step (S5).",
   "Adjusted confidence for the click\u2011alert step (now medium) and added a low\u2011confidence step for the alert without direct click evidence.",
   "Removed unused evidence E0006 from the chain (treated as background).",
   "Clarified step descriptions to match what each alert actually evidences.",
   "Updated causal edges to reflect the new sequential ordering.",
   "Added explicit entity fields for each step based on the evidence content."
  ],
  "confidence": "medium"
 },
 "parse_error": null,
 "raw": "We need to produce reflection JSON object and revised working_chain based on observed evidence, adjusting issues. The current working chain likely has problems: step S2 uses separate user but evidence only E0005 is about malicious URL click detection, but no evidence of click action itself; maybe we need to split or adjust confidence.\n\nAlso steps S4 and S5 may be duplicated (both ARM activity). Might need to combine or keep separate if they represent distinct alerts: S4 is \"Suspicious Azure Resource Management activities by a risky user\" (E0004) with IP risky session; S5 is \"Azure Resource Manager operation from suspicious proxy IP address\" (E0007) - similar but distinct alerts. Could keep separate steps but ensure not merging too much.\n\nStep S3 is outbound connection captured in proxy logs (E0003). Good.\n\nStep S6 and S7: both about NTDS dump and ntdsutil info. Evidence E0008 includes both powershell encoded command and ntdsutil command for dump. E0009 is about ntdsutil collecting AD info. Might split: one step for credential dumping (dump action) and another for AD discovery (info collection). Already S6 is dump, S7 is discovery. That's fine.\n\nBut need to verify supporting evidence IDs: S6 uses E0008 which includes both powershell encoded command and ntdsutil dump; that is good for dump. S7 uses E0009 which also mentions ntdsutil collecting info; okay.\n\nNow issues: Possibly step S1 includes both E0001 and E0002 but evidence E0002 is \
```
## Raw model responses

<details><summary>Model call 1 (turn 1, phase=controller)</summary>

```
We need to decide next action. No evidence retrieved yet. We need to query evidence. Since step_unit is alert-node, likely each evidence card is an alert. We need to get them. The action "query_evidence" expects a query_intent natural-language retrieval query. So we should request the list of evidence cards. Likely need to ask for all cards. Use query_evidence with intent like "Retrieve all alert evidence cards for incident CASE". We'll produce JSON accordingly.

{
  "thought": "No evidence cards have been retrieved yet; need to obtain the alert/evidence cards to begin constructing the attack chain.",
  "action": "query_evidence",
  "query_intent": "Retrieve all available evidence cards (alerts and telemetry) for incident CASE from the ExCyTIn dataset.",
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
We need to decide next action. We have all evidence cards loaded (9). We must construct attack chain. Let's parse each evidence:

E0001: User accessed a malicious link in email, later quarantined. Account Hailey Johnson; URL https://dj01161621.bravesand-e1ccd718.eastus.azurecontainerapps.io/. This suggests initial phishing (Initial Access via Spearphishing Link). Tactic: Initial Access, technique Phishing: Spearphishing Link (T1566.002). Evidence.

E0002: Malicious URL was clicked on that device. Same account, host vnevado-win11h, ip 172.33.118.200, process msedge.exe, same URL. It confirms the click. This is continuation of same action; may be same step or separate but same primary action (click link). Could be duplicate; maybe we consider as same step but separate evidence supporting. Since we need at least one supporting per step, we can keep step S1 with both E0001 and E0002 as supporting evidence (duplicate). That's allowed (same primary action). No need separate step.

E0003: Malicious URL detected in Proxy logs. Connection from 231.60.52.209 - vnevado-win11h to login.micro.demo.antoinetest.ovh (different URL). This seems a later connection to another malicious URL observed after click maybe. Could be "C2 Communication" or "Command and Control: Use of Web protocols" (T1071.001). The host same vnevado-win11h. The URL seems login page. Might be credential harvesting. Could be "Exfiltration Over Web Service" or "Credential Access via Phishing". But we have previous step already for click; this could be subsequent step: "Establish outbound connection to malicious server". We'll treat as separate step S2: "Communicate with malicious URL from compromised host". Tactic: Command and Control; technique: Application Layer Protocol (Web) (T1071.001) or Exfiltration. We'll choose C2.

E0004: Suspicious Azure Resource Management activities by risky user. Account Hailey Johnson, IP 253.1.244.215. This indicates cloud admin activity, maybe "Modify cloud resources". Could be lateral movement or persistence: "Exploitation of cloud resources". Tactic: Impact? Actually "Exploitation for Privilege Escalation"? Might be "Valid Accounts" in cloud. Could be "Modify Cloud Compute resources". ATT&CK for Azure: T1088? Actually Txxxx: "Exploitation of Azure AD" - Not sure. We'll tag as "Privilege Escalation" / "Defense Evasion". Could be "Cloud Resource Discovery". However we have evidence of suspicious ARM operation from suspicious proxy IP (E0007). So E0004 is suspicious ARM activities by risky user (maybe same user). This may be step "Perform Azure Resource Manager operation from compromised account". Tactic: Initial Access? Could be "Exploitation of privileged accounts". We'll map to "Credential Access: Account Discovery"? Not perfect. We'll label technique as "Account Use: Valid Accounts" (T1078) (cloud accounts). Might be "Abuse Elevation Control Mechanism". We'll set technique T1078.

E0006: Email messages containing malicious URL removed after delivery. Shows that malicious URL (dj01161621...) was delivered via email and later removed. This is detection, not attacker action. Might be background; could support initial phishing. Already captured. Could be used as supporting evidence for the phishing step. So no new step.

E0007: Azure Resource Manager operation from suspicious proxy IP. Entities: account Hailey Johnson, azure resources (VM vnevado-dc, etc.). Likely the same as E0004 but from proxy IP. Indicates attacker using compromised account to manipulate Azure resources. This could be step "Create/modify Azure VM resources". Tactic: Persistence (Create new VM) or Impact (Modify). In ATT&CK for Azure: T1578 "Create VM" (I think). We'll map to "Defense Evasion / Persistence". Maybe technique "Create or modify cloud compute resources" (T1578.001). We'll assign.

E0008: Suspicious credential dump from NTDS.dit. Compromised entity: vnevado-dc. Description: Attackers dump NTDS.dit to obtain credentials. This is Credential Dumping (T1003). Tac
```
</details>

<details><summary>Model call 3 (turn 3, phase=controller)</summary>

```
We need to decide next action. We have all evidence cards visible (9). Need to build chain. Let's parse each:

E0001: User clicked malicious link in email (URL https://dj0116... azurecontainerapps.io) - likely initial phishing/email click. Tactic: Initial Access, Credential Access? Actually "User accessed a link in an email subsequently quarantined by ZAP". This is a "Phishing: Spearphishing Link" (T1566.002) or "User Execution" (T1204). So step: User clicks malicious URL.

E0002: Malicious URL was clicked on that device (same URL) associated with account Hailey Johnson, host vnevado-win11h, IP 172.33.118.200, process msedge.exe. So confirmation of same click -> maybe "Execution" of malicious content (Browser). Could be same step as E0001 but separate evidence; we might combine but per rule: duplicate repeated same primary action (click) on same link. Since both represent same click event; treat as duplicate, support existing step.

E0005: "A potentially malicious URL click was detected" - user "alyssat@vnevado.alpineskihouse.co" clicked malicious link. So another user (or same?) It's a different account (mail message). This indicates another click of malicious URL (maybe same URL?). Not shown, but likely same malicious URL. It is a separate observation of malicious URL click. Could be duplicate as well (different user). Could be separate step if distinct account. Might treat as separate step: another user clicking malicious URL, maybe same phishing campaign. However we need to avoid duplication. Since step unit is alert-node, each alert is distinct node. But guidelines: separate when distinct account/target. Here account differs (alyssat vs Hailey Johnson). So we may add second step: Another user clicks malicious URL.

E0003: Malicious URL detected in Proxy logs: connection from IPs 231.60.52.209 and 228.3.31.94 from host vnevado-win11h to login.micro.demo.antoinetest.ovh. This seems to be outbound request after click - indicative of C2 callback or credential capture. Step: Connect to malicious URL (login.micro.demo...), maybe "Command and Control / Exfiltration". Could be "Exploitation of external remote services"? Actually connecting to malicious URL indicates "Ingress Tool Transfer"? Not sure. Could be "Execution" of malicious payload via remote command. Could map to "Exfiltration Over Web Services" (T1041) or "Command and Control" (T1071.001). We'll assign "Command and Control" perhaps. Indicated connection from host. So step 3.

E0004: Suspicious Azure Resource Management activities by risky user (IP 253.1.244.215) - user Hailey Johnson performed ARM actions. This is lateral movement or privilege escalation via cloud. Tactic: "Privilege Escalation" or "Defense Evasion". Azure Resource Management suspicious actions likely "Exploitation for Privilege Escalation" (T1068) or "Valid Accounts" (T1078). Could be "Impact" but better "Privilege Escalation: Cloud Account". Use ATT&CK Cloud T1562? Actually T1078 (Valid Accounts) for cloud. We'll pick "Privilege Escalation" and technique "Valid Accounts" (T1078). Or "Exploitation of Cloud Resources". We'll set unknown if uncertain.

E0006: Email messages containing malicious URL removed after delivery (informational). This is defensive action, not attacker step. Might be background info; skip.

E0007: Azure Resource Manager operation from suspicious proxy IP address (TOR). This indicates attacker using proxy to manage Azure resources. Could be same as previous ARM suspicious but from proxy IP. Could be step: Attacker performs ARM operation via proxy. Could be "Impact" (Resource Hijacking) or "Command and Control". We'll treat as "Resource Hijacking" (T1496) or "Exploitation for Privilege Escalation". Might be continuation of malicious activity after initial click, possibly lateral movement to cloud. Could link to E0004. Might be separate step: Use compromised credentials to perform Azure resource operations (cloud service abuse). Use same user Hailey Johnson.

E0008: Suspicious cred
```
</details>

<details><summary>Model call 4 (turn 3, phase=reflection)</summary>

```
We need to produce reflection JSON object and revised working_chain based on observed evidence, adjusting issues. The current working chain likely has problems: step S2 uses separate user but evidence only E0005 is about malicious URL click detection, but no evidence of click action itself; maybe we need to split or adjust confidence.

Also steps S4 and S5 may be duplicated (both ARM activity). Might need to combine or keep separate if they represent distinct alerts: S4 is "Suspicious Azure Resource Management activities by a risky user" (E0004) with IP risky session; S5 is "Azure Resource Manager operation from suspicious proxy IP address" (E0007) - similar but distinct alerts. Could keep separate steps but ensure not merging too much.

Step S3 is outbound connection captured in proxy logs (E0003). Good.

Step S6 and S7: both about NTDS dump and ntdsutil info. Evidence E0008 includes both powershell encoded command and ntdsutil command for dump. E0009 is about ntdsutil collecting AD info. Might split: one step for credential dumping (dump action) and another for AD discovery (info collection). Already S6 is dump, S7 is discovery. That's fine.

But need to verify supporting evidence IDs: S6 uses E0008 which includes both powershell encoded command and ntdsutil dump; that is good for dump. S7 uses E0009 which also mentions ntdsutil collecting info; okay.

Now issues: Possibly step S1 includes both E0001 and E0002 but evidence E0002 is "Malicious URL was clicked on that device" includes host, process msedge.exe etc. That is a separate click event. So S1 should perhaps split: S1: Hailey clicked malicious URL (E0001). S2: Hailey also clicked (or same) but captured by device logs (E0002). However current S2 is for Alyssa click, but E0005 is generic alert "potentially malicious URL click was detected" with entity mailmessage: alyssat... So maybe we need step for Alyssa click (E0005) but we don't have explicit click evidence, just alert. The alert suggests a click but may not be separate. Could keep but adjust confidence to medium or low.

Also need to ensure we cite each evidence only once maybe. Step ordering: chronology based on timestamps: E0001 (12:26:22) -> E0002 (12:26:33) -> E0003 (12:28:19) -> E0004 (12:32:45) -> E0005 (12:33:16) -> E0006 (12:34:30) -> E0007 (12:36:22) -> E0008 (12:37:30) & E0009 (12:37:30). Note E0005 timestamp earlier than E0006, but currently S2 (Alyssa click) placed after S1. That's fine, but need ordering consistent: S1 (Hailey click) 12:26:22. Additional click detection (E0005) at 12:33:16 maybe after ARM activity? Actually E0005 is "potentially malicious URL click was detected" referencing Alyssa email. So S2 should be after S1 and before S3? Chronologically yes 12:33 after S1 but before S3 (12:28?). Wait S3 timestamp is 12:28. So actually S3 is earlier than E0005. So ordering should be: S1 (E0001), S2 (E0002) (device click maybe same user), S3 (E0003) (outbound connection), S4 (E0004), S5 (E0005) (Alyssa click alert) maybe before S4? Yet timeline shows E0005 after S4? Actually E0004 is 12:32:45, E0005 is 12:33:16. So S5 after S4.

We might reorder accordingly: include steps in order by timestamps.

Also consider E0006: Emails with malicious URL removed after delivery (informational). This indicates detection of malicious URL removal but may not be a distinct attacker action; may be background.

We could treat E0006 as background, not a step.

Thus current steps include E0006? Not used. So we should either add a step or mark as background; better to omit to avoid unnecessary steps.

Now reflect issues:

- Step S2 uses E0005 but labeled "Another user clicked malicious URL". Evidence is alert about malicious URL click detection, no direct click evidence. Confidence should be lowered to medium or low. Also the step should maybe include that it's an alert detection rather than click action.

- Step ordering: S3 occurs before S2 (if we keep S2 as Alyssa click detection later). But currently S2 placed befor
```
</details>

## Final predicted chain

| # | tactic | technique | step | evidence |
|---|---|---|---|---|
| 1 | Initial Access | T1566.002 | User clicked malicious URL in email | E0001 |
| 2 | Initial Access | T1566.002 | Browser accessed malicious URL | E0002 |
| 3 | Command and Control | T1071.001 | Host made outbound connection to malicious domain via proxy | E0003 |
| 4 | Impact | T1496 | Suspicious Azure Resource Management activity by risky user | E0004 |
| 5 | Initial Access | UNKNOWN | Potential malicious URL click detected for another user | E0005 |
| 6 | Persistence | T1578.006 | Azure Resource Manager operation from suspicious proxy IP | E0007 |
| 7 | Credential Access | T1003.003 | Credential dumping from NTDS.dit on domain controller | E0008 |
| 8 | Discovery | T1087.002 | Active Directory information collection using ntdsutil | E0009 |

## Gold chain

| # | tactic | technique | step | evidence |
|---|---|---|---|---|
| 1 | Initial Access | T1566.002 | User accessed a link in an email subsequently quarantined by ZAP | E0001 |
| 2 | Initial Access | UNKNOWN | Malicious URL was clicked on that device | E0002 |
| 3 | UNKNOWN | UNKNOWN | Malicious Url detected in Proxy logs | E0003 |
| 4 | Suspicious Activity | T1496 | Suspicious Azure Resource Management activities by a risky user | E0004 |
| 5 | Initial Access | T1566.002 | A potentially malicious URL click was detected | E0005 |
| 6 | Initial Access | T1566.002 | Email messages containing malicious URL removed after delivery​ | E0006 |
| 7 | Defense Evasion | UNKNOWN | Azure Resource Manager operation from suspicious proxy IP address | E0007 |
| 8 | Credential Access | T1003.003 | Suspicious credential dump from NTDS.dit | E0008 |
| 9 | Credential Access | T1003.003 | Ntdsutil collecting Active Directory information | E0009 |

## Metrics

### Paper headline metrics (Table 3)

| metric | value | meaning |
|---|---|---|
| retrieval_step_coverage | 1.000 | fraction of gold steps whose evidence the agent ever retrieved |
| grouping_bcubed_f1 | 1.000 | how well cited evidence is grouped into the same steps as gold |
| ordering_pairwise_accuracy | 1.000 | fraction of matched step pairs in the same relative order as gold |
| grounding_step_evidence_f1 | 1.000 | per-step evidence citation F1 against gold |
| attribution_gap_rate | 0.111 | share of observed gold evidence never cited in a step |

### Label and position accuracy (matched steps compared position by position)

| metric | value |
|---|---|
| aligned_steps | 8 |
| position_tactic_accuracy | 0.375 |
| position_technique_accuracy | 0.250 |
| attack_step_title_token_f1 | 0.308 |
| step_description_token_f1 | 0.195 |
| n_pred_steps | 8 |
| n_gold_steps | 9 |

### Matching-based coverage and evidence totals

| metric | value | caution |
|---|---|---|
| step_coverage_score | 0.889 | 1.0 only means every gold step got some evidence-overlapping partner; labels/order ignored |
| unmatched_gold_step_rate | 0.111 |  |
| extra_pred_step_rate | 0.000 |  |
| evidence_precision | 1.000 | over the union of all cited evidence IDs |
| evidence_recall | 0.889 | over the union of all gold evidence IDs |
| evidence_f1 | 0.941 |  |
| causal_edge_f1_order_aligned | 0.933 | position-pair comparison; any linear chain of equal length scores 1.0 against a linear gold chain |