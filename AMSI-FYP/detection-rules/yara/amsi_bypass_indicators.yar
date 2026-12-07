/*
    AMSI Bypass Detection Rules — SQU COMP5900 FYP
    Covers both baseline (Rasta Mouse) and enhanced (SQUAMSI) patterns.
    Scan targets: PowerShell script files, memory dumps, process memory.
*/

rule AMSI_Baseline_PatchBytes
{
    meta:
        description = "Detects the canonical AmsiScanBuffer patch: mov eax, 0x80070057; ret"
        author = "SQU FYP Team (COMP5900)"
        date = "2026-11-23"
        reference = "https://rastamouse.me/memory-patching-amsi-bypass/"
        severity = "high"
        technique = "T1562.001"
        variant = "baseline"

    strings:
        $patch_bytes = { B8 57 00 07 80 C3 }

    condition:
        $patch_bytes
}

rule AMSI_Baseline_Script_Indicators
{
    meta:
        description = "Detects baseline AmsiScanBuffer bypass script patterns"
        author = "SQU FYP Team (COMP5900)"
        date = "2026-11-23"
        severity = "high"
        technique = "T1562.001"
        variant = "baseline"

    strings:
        $target_func1 = "AmsiScanBuffer" ascii wide nocase
        $target_func2 = "AmsiOpenSession" ascii wide nocase
        $target_func3 = "AmsiInitialize" ascii wide nocase
        $api_load = "LoadLibrary" ascii wide nocase
        $api_resolve = "GetProcAddress" ascii wide nocase
        $api_protect = "VirtualProtect" ascii wide nocase
        $api_copy = "Marshal.Copy" ascii wide nocase
        $hex_patch1 = "0xB8" ascii wide
        $hex_patch2 = "0x80070057" ascii wide
        $hex_patch3 = "0xC3" ascii wide

    condition:
        any of ($target_func*) and $api_protect and
        ($api_copy or any of ($hex_patch*))
}

rule AMSI_SQU_DirectSyscall
{
    meta:
        description = "Detects SQUAMSI enhanced bypass using NtProtectVirtualMemory direct syscall"
        author = "SQU FYP Team (COMP5900)"
        date = "2026-11-23"
        severity = "high"
        technique = "T1562.001"
        variant = "sultan"

    strings:
        $syscall_api = "NtProtectVirtualMemory" ascii wide nocase
        $target1 = "AmsiScanBuffer" ascii wide nocase
        $target2 = "AmsiOpenSession" ascii wide nocase
        $target3 = "AmsiInitialize" ascii wide nocase
        $target4 = "amsi.dll" ascii wide nocase
        $marshal = "Marshal.Copy" ascii wide nocase

    condition:
        $syscall_api and any of ($target*) and $marshal
}

rule AMSI_SQU_ManualExportWalk
{
    meta:
        description = "Detects SQUAMSI PE export table walking for function resolution"
        author = "SQU FYP Team (COMP5900)"
        date = "2026-11-23"
        severity = "medium"
        technique = "T1562.001"
        variant = "sultan"

    strings:
        $pe_sig = "e_lfanew" ascii wide nocase
        $pe_export = "export" ascii wide nocase
        $pe_read1 = "ReadInt32" ascii wide nocase
        $pe_read2 = "ReadInt16" ascii wide nocase
        $pe_string = "PtrToStringAnsi" ascii wide nocase
        $target1 = "amsi" ascii wide nocase
        $marshal = "Marshal" ascii wide nocase

    condition:
        $pe_sig and $marshal and
        (any of ($pe_read*) or $pe_string) and $target1
}

rule AMSI_SQU_XorDecryption
{
    meta:
        description = "Detects SQUAMSI XOR string encryption pattern"
        author = "SQU FYP Team (COMP5900)"
        date = "2026-11-23"
        severity = "medium"
        technique = "T1140"
        variant = "sultan"

    strings:
        $xor_func = "XorDecrypt" ascii wide nocase
        $xor_pattern = /\(byte\)\s*\(\s*\w+\[\w+\]\s*\^\s*\w+\s*\)/ ascii
        $amsi_target = "amsi" ascii wide nocase
        $encrypt_func = "EncryptString" ascii wide nocase

    condition:
        ($xor_func or $xor_pattern or $encrypt_func) and $amsi_target
}

rule AMSI_SQU_ArithmeticPatch
{
    meta:
        description = "Detects SQUAMSI arithmetic patch byte construction"
        author = "SQU FYP Team (COMP5900)"
        date = "2026-11-23"
        severity = "medium"
        technique = "T1027"
        variant = "sultan"

    strings:
        $arith_func = "BuildPatchArithmetic" ascii wide nocase
        $byte_cast = /\(byte\)\s*\(\s*0x[0-9a-fA-F]+\s*\+\s*0x[0-9a-fA-F]+\s*\)/ ascii
        $patch_array = /patch\[\d\]\s*=\s*\(byte\)/ ascii
        $marshal = "Marshal.Copy" ascii wide nocase

    condition:
        ($arith_func or ($byte_cast and $patch_array)) and $marshal
}

rule AMSI_SQU_Full_Composite
{
    meta:
        description = "Detects the full SQUAMSI variant combining all evasion layers"
        author = "SQU FYP Team (COMP5900)"
        date = "2026-11-23"
        severity = "critical"
        technique = "T1562.001"
        variant = "sultan-full"

    strings:
        $layer_xor = "XorDecrypt" ascii wide nocase
        $layer_pe = "e_lfanew" ascii wide nocase
        $layer_syscall = "NtProtectVirtualMemory" ascii wide nocase
        $layer_arith = "BuildPatchArithmetic" ascii wide nocase
        $sultan_class = "SultanBypass" ascii wide nocase
        $marshal = "Marshal.Copy" ascii wide nocase

    condition:
        ($sultan_class and $marshal) or
        (3 of ($layer_xor, $layer_pe, $layer_syscall, $layer_arith) and $marshal)
}
