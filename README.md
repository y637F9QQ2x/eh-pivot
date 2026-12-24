# eh-pivot

Cross-process EH Continuation Target registration for shellcode
execution preparation in CET-compatible processes.

## Mechanism

Registers a shellcode address as a valid exception-handler continuation
target in a remote process using the undocumented info class
`ProcessDynamicEHContinuationTargets` (class 101) of
`NtSetInformationProcess`.

Shellcode delivery uses the shared-section dual-map pattern: a local
RW view for writing, then an RX view mapped into the target.  No
remote memory write occurs.

The registered address becomes a kernel-approved EH continuation
target, bypassing CET indirect-branch tracking validation for the
target address.

## Undocumented behavior exploited

1. Kernel does not validate target address is mapped or executable
   at EHCT registration time.
2. Non-CET attacker process can register targets in CET-compatible
   target processes.
3. `PROCESS_SET_INFORMATION` alone suffices (access mask not documented).
4. Self-process registration blocked (`STATUS_ACCESS_DENIED`) while
   cross-process succeeds (undocumented asymmetry).
5. Standard user can register in same-user CET-compatible processes.

## Target requirements

The target process must have `IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT`
(bit 0 of `ExDllChars` in PE debug directory type 20).  This includes:
Chrome, Edge, .NET 6+, modern MSVC-compiled applications.

Processes without CET_COMPAT return `STATUS_NOT_SUPPORTED` (0xC00000BB).

## ETW-TI event profile

| Event               | Status                | Priority |
|---------------------|-----------------------|----------|
| MapViewRemote       | Fires                 | Lower    |
| SetInformationProcess | Fires (class 101)   | Unusual  |
| ALLOCVM_REMOTE      | Does not fire         | --       |
| WRITEVM_REMOTE      | Does not fire         | --       |
| PROTECTEXECVM       | Does not fire         | --       |
| SetContextThread    | Does not fire         | --       |
| QueueApcThread      | Does not fire         | --       |

Comparison: traditional injection (NtWriteVirtualMemory + NtQueueApcThread)
fires 2 high-priority events.  This technique fires 1 lower-priority
event plus 1 unusual-class info event.

## Telemetry documentation

| Category | Detail |
|---|---|
| ETW-TI kernel events | MapViewRemote, SetInformationProcess (class 101) |
| Minifilter IRPs | None (no file I/O) |
| Kernel callbacks | ObRegisterCallbacks fires on NtOpenProcess with mask 0x0208 (SET_INFORMATION \| VM_OPERATION) |
| Handle access mask | 0x0208 (no VM_WRITE, no VM_READ, no suspicious masks) |
| User-mode hook evasion | Indirect syscalls (Hell's Hall) + return-address spoofing on all calls |
| Sigma rules | MapViewRemote correlation rules may flag; class 101 SetInformationProcess is not covered by known rule sets |

## Build

```
make            # produces eh_pivot.x64.o
make verify     # checks for DFR symbols, CRT helpers, sensitive strings
make test       # standalone .exe for debugger testing
```

Requires `x86_64-w64-mingw32-gcc` (MinGW-w64 cross toolchain).

## Usage

```
bof_exec eh_pivot.x64.o <pid:int> <shellcode:binary>
```

### Arguments

1. `int` - target PID (must be a CET-compatible process)
2. `binary` - shellcode payload

### Output

`<remote_address_hex> <size>` on success.

The remote address is the RX-mapped shellcode in the target process,
registered as an EH continuation target.  Execution must be triggered
by a separate primitive (TP_WORK tampering, Instrumentation Callback,
or other mechanism).

## Status codes

| Code       | Meaning                                        |
|------------|------------------------------------------------|
| 0x00000000 | Success, EHCT registered                       |
| 0xC00000BB | Target not CET_COMPAT (STATUS_NOT_SUPPORTED)   |
| 0xC0000022 | Access denied (wrong mask or self-process)      |

## OPSEC notes

- Section created with PAGE_EXECUTE_READWRITE (required for dual-map
  pattern).  Section RWX is a telemetry signal, but avoids
  WRITEVM_REMOTE which is higher priority.
- Handle opened with minimal mask 0x0208.  No VM_WRITE, no QUERY.
- All APIs resolved via PEB walk and DJB2 hash. No strings remain in the
  binary.
- All syscalls dispatched via Hell's Hall SSN resolution + indirect
  syscall gadget in ntdll.
- Return-address spoofing on all SCALL-compatible calls.

## Disclaimer

This tool is provided for authorized red-team engagements and security research only. Unauthorized use against systems you do not own or have explicit written permission to test is prohibited. The author assumes no responsibility for misuse or damage caused by this software.

## License

MIT, see [LICENSE](LICENSE).
