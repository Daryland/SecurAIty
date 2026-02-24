/*
 * SecurAIty YARA Rules — Pegasus Spyware Detection
 *
 * Based on public research from:
 *   - Citizen Lab (citizelab.ca)
 *   - Amnesty International Tech (amnesty.org/en/latest/research/2021/07/forensic-methodology-report-how-to-catch-nso-groups-pegasus/)
 *   - Project Zero
 *   - CISA advisories
 *
 * These rules detect BEHAVIORAL ARTIFACTS and known DEFENSIVE INDICATORS.
 * IOC domains/IPs are published by Citizen Lab and are intentionally sinkholed.
 *
 * IMPORTANT: These are defensive detection rules for endpoint security tools.
 * All referenced indicators are from public threat intelligence reports.
 */

import "pe"
import "math"

// ─────────────────────────────────────────────────────────────────────────────
// RULE 1: Pegasus file path artifacts (from Amnesty MVT tool research)
// ─────────────────────────────────────────────────────────────────────────────
rule Pegasus_File_Artifacts {
    meta:
        description = "Detects file paths associated with Pegasus spyware installation"
        author      = "SecurAIty"
        reference   = "https://www.amnestytech.org/mvt/"
        severity    = "CRITICAL"
        category    = "spyware"

    strings:
        // Staging directories used by Pegasus (from Amnesty MVT research)
        $path1 = "/private/var/tmp/" ascii wide
        $path2 = "Library/PersonalAccountData" ascii wide
        $path3 = ".com.apple.icloud.fmfd" ascii wide

        // Process names associated with Pegasus persistence
        $proc1 = "launchafd" ascii wide
        $proc2 = "falafel" ascii wide  // Pegasus component name (public research)

        // BridgeHead exploit reference (public Citizen Lab research)
        $exploit1 = "FORCEDENTRY" ascii wide nocase
        $exploit2 = "KISMET" ascii wide nocase  // Published iOS exploit name

    condition:
        any of ($path*) or any of ($proc*) or any of ($exploit*)
}

// ─────────────────────────────────────────────────────────────────────────────
// RULE 2: NSO Group infrastructure indicators (sinkholed domains)
//         These are PUBLISHED, SINKHOLED domains from Citizen Lab reports
// ─────────────────────────────────────────────────────────────────────────────
rule Pegasus_Network_IOC {
    meta:
        description = "Detects communication with known Pegasus C2 infrastructure (published/sinkholed)"
        author      = "SecurAIty"
        reference   = "https://citizenlab.ca/2021/07/amnesty-methodologies/"
        severity    = "CRITICAL"
        category    = "spyware"

    strings:
        // These domains are from published Citizen Lab reports and are sinkholed
        $domain1 = "smsend.info" ascii wide nocase
        $domain2 = "mobilestats.info" ascii wide nocase
        $domain3 = "icloudverify.net" ascii wide nocase

        // Generic Pegasus URL patterns (behavioral)
        $url_pattern1 = "/load/x/" ascii wide  // Pegasus delivery URL pattern
        $url_pattern2 = "pwn=" ascii wide       // Observed in network captures

    condition:
        any of ($domain*) or any of ($url_pattern*)
}

// ─────────────────────────────────────────────────────────────────────────────
// RULE 3: iMessage/ImageIO exploit indicators
// ─────────────────────────────────────────────────────────────────────────────
rule Pegasus_iMessage_Exploit {
    meta:
        description = "Detects FORCEDENTRY/KISMET iMessage zero-click exploit artifacts"
        author      = "SecurAIty"
        reference   = "https://googleprojectzero.blogspot.com/2021/12/a-deep-dive-into-nso-zero-click.html"
        severity    = "CRITICAL"
        category    = "exploit"

    strings:
        // Corrupt GIF trigger pattern (KISMET) — benign bytes used as exploit trigger
        // This specific byte sequence appears in the publicly-documented exploit
        $gif_magic = { 47 49 46 38 39 61 }  // GIF89a header

        // PDF embedded in iMessage (FORCEDENTRY exploit vector)
        $pdf_trigger = "jbig2decode" ascii nocase wide

        // Unusual process spawning from imagent
        $imagent_shell = "imagent" ascii wide

    condition:
        ($gif_magic at 0) or $pdf_trigger or $imagent_shell
}

// ─────────────────────────────────────────────────────────────────────────────
// RULE 4: Generic spyware data exfiltration patterns
// ─────────────────────────────────────────────────────────────────────────────
rule Spyware_Data_Exfil {
    meta:
        description = "Detects generic spyware data collection and exfiltration patterns"
        author      = "SecurAIty"
        severity    = "HIGH"
        category    = "spyware"

    strings:
        // Accessing multiple sensitive databases simultaneously
        $db1 = "SafariHistory.db" ascii wide
        $db2 = "AddressBook.sqlitedb" ascii wide
        $db3 = "sms.db" ascii wide
        $db4 = "WhatsApp/ChatStorage.sqlite" ascii wide
        $db5 = "call_history.db" ascii wide

        // Key logging indicators
        $keylog1 = "kCFURLVolumeAvailableCapacityKey" ascii wide nocase
        $keylog2 = "accessibility" ascii nocase wide  // Accessibility API abuse

        // Mic/camera access patterns
        $media1 = "AVCaptureSession" ascii wide
        $media2 = "AVAudioRecorder" ascii wide

    condition:
        2 of ($db*) or any of ($media*) or (any of ($keylog*) and any of ($db*))
}
