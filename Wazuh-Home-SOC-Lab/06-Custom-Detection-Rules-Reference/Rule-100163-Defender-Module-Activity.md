# Rule 100163 — Defender-related Module Activity

*Part of the [custom rules reference](README.md). See the [Event 4103 lab](../08-Process-and-System-Events/Event-4103-powershell-module-logging/).*

| Field | Value |
|---|---|
| Rule ID | 100163 |
| Windows event | 4103 |
| Level | 9 |
| Status | Synthetic replay tested; no live alert verified. |

The documented detection is a child of 100162, looking for a module payload referencing `Set-MpPreference` and `DisableRealtimeMonitoring`. A match is context for investigation; it does not establish that a protection setting changed. The exact deployed XML was not available for verification during this documentation update and is intentionally not reconstructed here.
