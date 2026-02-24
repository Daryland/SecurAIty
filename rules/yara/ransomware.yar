/*
 * SecurAIty YARA Rules — Ransomware Detection
 * Covers behavioral artifacts, file markers, and known family signatures
 * from public threat intelligence and sandbox analysis
 */

import "pe"
import "math"

// ─────────────────────────────────────────────────────────────────────────────
// RULE 1: Generic ransomware behavioral indicators
// ─────────────────────────────────────────────────────────────────────────────
rule Ransomware_Generic_Behavior {
    meta:
        description = "Generic ransomware behavioral indicators: VSS deletion + ransom note"
        author      = "SecurAIty"
        severity    = "CRITICAL"
        category    = "ransomware"

    strings:
        // Shadow copy deletion (universal ransomware technique)
        $vss1 = "vssadmin delete shadows" ascii wide nocase
        $vss2 = "wmic shadowcopy delete" ascii wide nocase
        $vss3 = "bcdedit /set {default} recoveryenabled No" ascii wide nocase
        $vss4 = "wbadmin delete catalog -quiet" ascii wide nocase
        $vss5 = "vssadmin resize shadowstorage" ascii wide nocase

        // Ransom note filenames (generic patterns)
        $note1 = "README_FILES.txt" ascii wide nocase
        $note2 = "HOW_TO_DECRYPT" ascii wide nocase
        $note3 = "DECRYPT_FILES" ascii wide nocase
        $note4 = "YOUR_FILES_ARE_ENCRYPTED" ascii wide nocase
        $note5 = "RESTORE_FILES" ascii wide nocase
        $note6 = "READ_ME_FOR_DECRYPT" ascii wide nocase

        // Ransom note content patterns
        $content1 = "your files have been encrypted" ascii wide nocase
        $content2 = "bitcoin" ascii wide nocase
        $content3 = "tor browser" ascii wide nocase
        $content4 = "your unique id" ascii wide nocase
        $content5 = "decryption tool" ascii wide nocase

    condition:
        any of ($vss*) or
        (2 of ($note*)) or
        (2 of ($content*))
}

// ─────────────────────────────────────────────────────────────────────────────
// RULE 2: WannaCry artifacts (published IOCs)
// ─────────────────────────────────────────────────────────────────────────────
rule WannaCry_Ransomware {
    meta:
        description = "WannaCry ransomware (May 2017) detection"
        author      = "SecurAIty"
        reference   = "https://www.cisa.gov/uscert/ncas/alerts/TA17-132A"
        severity    = "CRITICAL"
        category    = "ransomware"

    strings:
        // WannaCry killswitch domain (iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea.com)
        // This was the famous Malwaretech killswitch — already sinkholed
        $killswitch = "iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea.com" ascii wide

        // WannaCry mutex
        $mutex = "MsWinZonesCacheCounterMutexA" ascii wide

        // WannaCry file extension
        $ext = ".WNCRY" ascii wide
        $ext2 = ".WNCRYT" ascii wide

        // WannaCry ransom note filename
        $note = "@Please_Read_Me@.txt" ascii wide

        // WannaCry service name
        $service = "mssecsvc2.0" ascii wide

        // Tor onion address (WannaCry payment) — published IOC, decommissioned
        $tor1 = "gx7ekbenv2riucmf.onion" ascii wide
        $tor2 = "57g7spgrzlojinas.onion" ascii wide

    condition:
        any of them
}

// ─────────────────────────────────────────────────────────────────────────────
// RULE 3: REvil/Sodinokibi patterns (from public research)
// ─────────────────────────────────────────────────────────────────────────────
rule REvil_Ransomware {
    meta:
        description = "REvil/Sodinokibi ransomware indicators"
        author      = "SecurAIty"
        reference   = "https://www.cisa.gov/uscert/ncas/alerts/aa21-131a"
        severity    = "CRITICAL"
        category    = "ransomware"

    strings:
        // REvil configuration key (published in research)
        $config_key = "pk_key" ascii wide

        // REvil ransom extension pattern (randomized but follows format)
        $ext_pattern = "-readme.txt" ascii wide nocase

        // REvil mutex pattern
        $mutex = "Global\\206D87E0-0E60-DF25-DD8F-8E4E7D1E3BF0" ascii wide

        // Safe mode reboot technique (REvil unique behavior)
        $safemode = "bcdedit /set safeboot network" ascii wide nocase

        // REvil process termination list (published in multiple analyses)
        $proc_kill = "taskkill /IM" ascii wide nocase

    condition:
        (2 of ($config_key, $ext_pattern, $mutex)) or $safemode
}

// ─────────────────────────────────────────────────────────────────────────────
// RULE 4: LockBit patterns
// ─────────────────────────────────────────────────────────────────────────────
rule LockBit_Ransomware {
    meta:
        description = "LockBit ransomware family indicators"
        author      = "SecurAIty"
        reference   = "https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-075a"
        severity    = "CRITICAL"
        category    = "ransomware"

    strings:
        $ext1 = ".lockbit" ascii wide nocase
        $ext2 = ".abcd" ascii wide  // LockBit 1.0
        $note = "Restore-My-Files.txt" ascii wide
        $mutex = "Global\\{BEF590BE-11A6-442A-A85B-656C1081E700}" ascii wide
        $icon_change = "LockBit" ascii wide

    condition:
        any of ($ext*) or $note or $mutex
}

// ─────────────────────────────────────────────────────────────────────────────
// RULE 5: High-entropy file + mass rename (behavioral ransomware detection)
// ─────────────────────────────────────────────────────────────────────────────
rule Ransomware_Encrypted_File {
    meta:
        description = "Detects files with ransomware-level encryption entropy (>7.5 bits/byte)"
        author      = "SecurAIty"
        severity    = "HIGH"
        category    = "ransomware"

    condition:
        // File entropy > 7.5 (near-random = encrypted)
        // Combined with non-standard extension = ransomware output
        math.entropy(0, filesize) >= 7.5 and
        filesize < 100MB and
        not (
            // Known high-entropy legit formats
            uint16(0) == 0x4B50 or  // ZIP
            uint16(0) == 0x1F8B or  // GZIP
            uint32(0) == 0x184D2204 or  // LZ4
            uint32(0) == 0xFD2FB528    // ZSTD
        )
}
