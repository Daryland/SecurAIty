/*
 * SecurAIty YARA Rules — Rootkit & Kernel Malware Detection
 * Covers userland and kernel-level rootkit techniques
 */

import "pe"

// ─────────────────────────────────────────────────────────────────────────────
// RULE 1: LD_PRELOAD rootkit signatures
// ─────────────────────────────────────────────────────────────────────────────
rule LdPreload_Rootkit {
    meta:
        description = "Detects LD_PRELOAD-based rootkit patterns"
        author      = "SecurAIty"
        severity    = "CRITICAL"
        category    = "rootkit"

    strings:
        // Hook targets in LD_PRELOAD rootkits
        $hook1 = "fopen" ascii
        $hook2 = "readdir" ascii
        $hook3 = "getdents" ascii  // Process hiding via getdents hook
        $hook4 = "getdents64" ascii
        $hook5 = "unlink" ascii
        $hook6 = "lstat" ascii
        $hook7 = "stat" ascii

        // LD_PRELOAD mechanism indicators
        $preload1 = "LD_PRELOAD" ascii wide
        $preload2 = "/etc/ld.so.preload" ascii

        // Hide prefix used by many LD_PRELOAD rootkits
        $magic1 = "HIDE_PREFIX" ascii wide
        $magic2 = ".rootkit" ascii wide

    condition:
        // At least 3 hook functions + LD_PRELOAD indicator
        (3 of ($hook*) and any of ($preload*)) or
        any of ($magic*)
}

// ─────────────────────────────────────────────────────────────────────────────
// RULE 2: Windows SSDT/IAT hook indicators
// ─────────────────────────────────────────────────────────────────────────────
rule Windows_Rootkit_Hooks {
    meta:
        description = "Windows kernel rootkit hook indicators"
        author      = "SecurAIty"
        severity    = "CRITICAL"
        category    = "rootkit"

    strings:
        // DKOM (Direct Kernel Object Manipulation) — process unlinking
        $dkom1 = "PsGetCurrentProcess" ascii wide
        $dkom2 = "ActiveProcessLinks" ascii wide
        $dkom3 = "EPROCESS" ascii wide

        // SSDT hook indicators
        $ssdt1 = "KeServiceDescriptorTable" ascii wide
        $ssdt2 = "NtQuerySystemInformation" ascii wide

        // MBR/VBR modification strings
        $mbr1 = "Invalid partition table" ascii
        $mbr2 = "Operating System not found" ascii

        // Driver signing bypass
        $sign1 = "DisablePatchGuard" ascii wide nocase
        $sign2 = "DSEFix" ascii wide nocase

    condition:
        (any of ($dkom*) and any of ($ssdt*)) or
        any of ($sign*)
}

// ─────────────────────────────────────────────────────────────────────────────
// RULE 3: Linux kernel module rootkit
// ─────────────────────────────────────────────────────────────────────────────
rule Linux_Kernel_Rootkit {
    meta:
        description = "Linux kernel module rootkit indicators"
        author      = "SecurAIty"
        severity    = "CRITICAL"
        category    = "rootkit"

    strings:
        // Kernel module hiding
        $hide1 = "list_del_init" ascii
        $hide2 = "THIS_MODULE" ascii
        $hide3 = "sys_call_table" ascii  // SYSCALL table hooking
        $hide4 = "kallsyms_lookup_name" ascii  // Required for syscall hooking

        // /proc hiding (process concealment)
        $proc1 = "proc_root_inode_operations" ascii
        $proc2 = "proc_filldir" ascii

        // Network hiding
        $net1 = "tcp4_seq_show" ascii
        $net2 = "udp4_seq_show" ascii

        // File hiding
        $file1 = "filldir" ascii
        $file2 = "vfs_readdir" ascii

    condition:
        $hide3 or  // sys_call_table is almost never legitimate in modules
        ($hide4 and 2 of ($proc*, $net*, $file*))
}

// ─────────────────────────────────────────────────────────────────────────────
// RULE 4: Bootkit indicators
// ─────────────────────────────────────────────────────────────────────────────
rule Bootkit_Indicators {
    meta:
        description = "MBR/UEFI bootkit indicators"
        author      = "SecurAIty"
        severity    = "CRITICAL"
        category    = "rootkit"

    strings:
        // MBR signature
        $mbr_sig = { 55 AA }

        // UEFI shellcode patterns
        $uefi1 = "EFI_SIMPLE_FILE_SYSTEM_PROTOCOL" ascii wide
        $uefi2 = "grub.efi" ascii wide nocase
        $uefi3 = "shimx64.efi" ascii wide nocase

        // Bootkit ransom/persistence strings
        $boot1 = "WinloadB" ascii wide
        $boot2 = "DisablePagingExecutive" ascii wide

    condition:
        ($mbr_sig at (filesize - 2)) or
        (any of ($uefi*) and any of ($boot*))
}
