/*
 * SecurAIty YARA Rules — Backdoor & RAT Detection
 * Common RAT frameworks and backdoor techniques
 */

// ─────────────────────────────────────────────────────────────────────────────
// RULE 1: Metasploit Meterpreter shellcode patterns (published, well-known)
// ─────────────────────────────────────────────────────────────────────────────
rule Metasploit_Meterpreter {
    meta:
        description = "Metasploit Meterpreter payload indicators"
        author      = "SecurAIty"
        reference   = "Public security research"
        severity    = "HIGH"
        category    = "backdoor"

    strings:
        // Meterpreter API hashing constants (published)
        $hash1 = { 8B 45 08 8B 40 3C 03 C2 }  // PE parsing in Meterpreter stager

        // Meterpreter string indicators
        $str1 = "meterpreter" ascii wide nocase
        $str2 = "Metsrv" ascii wide
        $str3 = "ext_server_" ascii wide
        $str4 = "incognito" ascii wide  // Meterpreter incognito extension

        // Reverse shell staging
        $stage1 = "EXITFUNC=thread" ascii nocase
        $stage2 = "ReflectiveLoader" ascii wide  // Reflective DLL loading

    condition:
        2 of ($str*) or $str2 or $stage2
}

// ─────────────────────────────────────────────────────────────────────────────
// RULE 2: Cobalt Strike beacon artifacts (published research)
// ─────────────────────────────────────────────────────────────────────────────
rule CobaltStrike_Beacon {
    meta:
        description = "Cobalt Strike beacon indicators (published IOCs)"
        author      = "SecurAIty"
        reference   = "https://www.mandiant.com/resources/defining-cobalt-strike-components"
        severity    = "CRITICAL"
        category    = "backdoor"

    strings:
        // Cobalt Strike watermark/magic bytes (published in Mandiant research)
        $magic1 = { FC 48 83 E4 F0 E8 }  // Common CS beacon prolog

        // CS staging URIs (published patterns)
        $uri1 = "/ca" ascii
        $uri2 = "/updates.rss" ascii
        $uri3 = "/load" ascii

        // CS default HTTP headers (published in Proofpoint/Mandiant research)
        $header1 = "If-Modified-Since" ascii
        $header2 = "__cfduid" ascii  // CS default Malleable C2 cookie

        // Pipe names used by CS (published)
        $pipe1 = "\\\\.\\pipe\\msagent_" ascii
        $pipe2 = "\\\\.\\pipe\\MSSE-" ascii

        // CS metadata patterns
        $meta1 = "bstok" ascii
        $meta2 = "beacon.x64" ascii

    condition:
        $meta2 or
        (any of ($pipe*)) or
        ($magic1 and (any of ($uri*) or any of ($header*)))
}

// ─────────────────────────────────────────────────────────────────────────────
// RULE 3: Generic web shell detection
// ─────────────────────────────────────────────────────────────────────────────
rule WebShell_Generic {
    meta:
        description = "Generic web shell indicators"
        author      = "SecurAIty"
        severity    = "HIGH"
        category    = "backdoor"

    strings:
        // PHP web shell patterns
        $php1 = "eval(base64_decode(" ascii nocase
        $php2 = "eval(gzinflate(base64_decode(" ascii nocase
        $php3 = "eval(str_rot13(" ascii nocase
        $php4 = "preg_replace(.*/e" ascii nocase
        $php5 = "eval($_POST[" ascii nocase
        $php6 = "eval($_GET[" ascii nocase
        $php7 = "assert($_POST[" ascii nocase
        $php8 = "system($_" ascii nocase
        $php9 = "passthru($_" ascii nocase
        $php10 = "shell_exec($_" ascii nocase

        // JSP/ASPX web shells
        $jsp1 = "Runtime.getRuntime().exec(" ascii
        $aspx1 = "Process.Start(" ascii wide

        // China Chopper patterns (published)
        $chopper1 = "eval(Request.Item[" ascii nocase
        $chopper2 = "execute(request(" ascii nocase

    condition:
        3 of ($php*) or
        ($jsp1) or
        any of ($chopper*)
}

// ─────────────────────────────────────────────────────────────────────────────
// RULE 4: Reverse shell one-liners
// ─────────────────────────────────────────────────────────────────────────────
rule Reverse_Shell_Oneliner {
    meta:
        description = "Common reverse shell techniques in scripts"
        author      = "SecurAIty"
        severity    = "HIGH"
        category    = "backdoor"

    strings:
        // Bash reverse shell
        $bash1 = "bash -i >& /dev/tcp/" ascii nocase
        $bash2 = "0>&1" ascii

        // Python reverse shell
        $py1 = "socket.connect((" ascii
        $py2 = "os.dup2(s.fileno(),0)" ascii

        // Netcat reverse shell
        $nc1 = "nc -e /bin/sh" ascii nocase
        $nc2 = "nc -e /bin/bash" ascii nocase
        $nc3 = "ncat -e" ascii nocase

        // PowerShell reverse shell
        $ps1 = "New-Object System.Net.Sockets.TCPClient(" ascii wide nocase
        $ps2 = "$stream.Write($sendbyte" ascii wide nocase

    condition:
        ($bash1 and $bash2) or
        ($py1 and $py2) or
        any of ($nc*) or
        ($ps1 and $ps2)
}
