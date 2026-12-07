# Threat Model

## Scope

This threat model covers the AMSI bypass detection research scope. It describes the adversary behaviour under study and the defensive boundaries within which the research operates.

## Target Behaviour: AmsiScanBuffer Memory Patching

### Attack Flow (Conceptual — for detection research purposes)

```
1. Adversary gains code execution in a PowerShell process
2. Locates amsi.dll in the process address space
3. Resolves the address of AmsiScanBuffer via API calls
4. Changes memory protection on the function's code page (VirtualProtect)
5. Writes replacement instructions that force an early return
6. AMSI scanning is effectively disabled for that process
7. Subsequent malicious scripts are not scanned
```

### Observable Indicators at Each Step

| Step | Observable | Telemetry Source | Event ID / Provider |
|------|-----------|------------------|---------------------|
| 1 | PowerShell process creation | Sysmon | Event 1 |
| 2 | Module load of amsi.dll | Sysmon | Event 7 |
| 3 | API name references in script text | PowerShell Script Block Logging | Event 4104 |
| 3 | GetProcAddress / LoadLibrary calls | ETW / Sysmon | Various |
| 4 | VirtualProtect on amsi.dll code page | Sysmon | Event 10 (process access) |
| 4 | NtProtectVirtualMemory call | ETW Kernel Audit | Provider-specific |
| 5 | Memory write to amsi.dll region | Limited visibility | N/A without kernel driver |
| 6 | AMSI scan returns clean for known-bad content | ETW AMSI provider | Event 1101 |
| 7 | Subsequent script execution without AMSI flag | PowerShell logging | Event 4104 (no warning) |

### Technique Variants (from Literature)

| Variant | Difference from Baseline | Detection Impact |
|---------|-------------------------|------------------|
| Provider patching (Korkos) | Targets provider DLL, not amsi.dll | Sysmon rules on amsi.dll miss it |
| Patchless / VEH (Onofri) | Uses hardware breakpoints, no code write | No VirtualProtect event; debug register change |
| Runtime name resolution | Builds API names dynamically | String-based script block rules miss it |
| amsiInitFailed reflection | Sets internal PowerShell flag | No memory permission change |

## Defensive Layers Under Study

| Layer | Sensor | Detection Capability |
|-------|--------|---------------------|
| Script content analysis | PowerShell Event 4104 | String patterns in script blocks |
| Module logging | PowerShell Event 4103 | Add-Type invocations, module imports |
| Process monitoring | Sysmon Events 1, 7, 10 | Process creation, DLL loads, memory access |
| AMSI telemetry | ETW AMSI provider | Scan requests, results, content hashes |
| Antimalware detection | Defender Events 1116, 1117 | Behaviour-based and signature-based alerts |
| Multi-source correlation | Analysis engine | Cross-source event patterns |

## Out of Scope

- Real AMSI bypass execution
- Kernel-level attacks
- Supply chain compromise
- Network-based attacks
- Attacks against the research platform itself
- Third-party or production systems
- Credential theft or persistence mechanisms

## MITRE ATT&CK Mapping

| Technique | ID | Relevance |
|-----------|-----|-----------|
| Disable or Modify Tools | T1562.001 | Primary: AMSI bypass disables a security tool |
| PowerShell | T1059.001 | Execution context for AMSI bypass |
| Process Injection | T1055 | Related: memory manipulation in same process |
| Impair Defenses: Disable or Modify Tools | T1562.001 | Same as primary |
