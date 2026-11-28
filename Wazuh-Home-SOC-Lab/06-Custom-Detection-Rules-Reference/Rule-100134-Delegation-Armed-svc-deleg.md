# Rule 100134 — Critical: Constrained Delegation Armed on Service Account

*Part of [Custom Detection Rules — Master Reference](README.md). Status: **TESTED & VERIFIED** (Lab 17).*

| Field | Value |
|---|---|
| **Rule ID** | `100134` |
| **Level** | `12` (Critical High-Severity Alert) |
| **Event Source** | Windows Security Event ID `4738` / `5136` |
| **MITRE ATT&CK** | **T1098** — Account Manipulation |
| **Live Verification** | **Verified Live** in [Lab 17 — Constrained Delegation](../01-Core-Detection-Labs/02-Kerberos-Attacks-and-Defense-Labs/17-Constrained-Delegation-S4U2Self-and-S4U2Proxy/) |

## Rule Definition (XML)

```xml
<rule id="100134" level="12">
  <if_group>windows</if_group>
  <field name="win.system.eventID" type="pcre2">^(4738|5136)$</field>
  <match type="pcre2">svc-deleg</match>
  <description>Directory/Account modified: Constrained Delegation armed on svc-deleg (Lab 17)</description>
  <mitre><id>T1098</id></mitre>
  <group>kerberos_delegation,privilege_escalation,</group>
</rule>
```

## Test Evidence (Verified Live in Lab 17)

![Rule 100134 Live Firing](images/100134-delegation-armed-firing.png)

## Find It in Wazuh (DQL)

```text
rule.id: 100134
```
