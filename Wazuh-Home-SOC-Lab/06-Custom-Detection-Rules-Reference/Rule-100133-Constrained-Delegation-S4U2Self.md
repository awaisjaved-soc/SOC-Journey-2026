# Rule 100133 — Critical: Kerberos S4U2Self Delegation Request (`svc-deleg`)

*Part of [Custom Detection Rules — Master Reference](README.md). Status: **TESTED & VERIFIED** (Lab 17).*

| Field | Value |
|---|---|
| **Rule ID** | `100133` |
| **Level** | `13` (Maximum Critical High-Severity Alert) |
| **Event Source** | Windows Security Event ID `4769` (`Kerberos service ticket requested`) |
| **MITRE ATT&CK** | **T1134.001** — Access Token Manipulation: Token Impersonation |
| **Parent Rule** | `100102, 60103` |
| **Live Verification** | **Verified Live** in [Lab 17 — Constrained Delegation](../01-Core-Detection-Labs/02-Kerberos-Attacks-and-Defense-Labs/17-Constrained-Delegation-S4U2Self-and-S4U2Proxy/) |

## Rule Definition (XML)

```xml
<rule id="100133" level="13">
  <if_sid>100102,60103</if_sid>
  <field name="win.system.eventID">^4769$</field>
  <field name="win.eventdata.serviceName">^svc-deleg$</field>
  <description>Kerberos S4U2Self: svc-deleg requesting TGS for delegation (Lab 17)</description>
  <mitre><id>T1134.001</id></mitre>
  <group>kerberos_delegation,credential_access,</group>
</rule>
```

## Test Evidence (Verified Live in Lab 17)

![Rule 100133 Live Firing](images/100133-s4u2self-delegation-firing.png)

## Find It in Wazuh (DQL)

```text
rule.id: 100133
```
