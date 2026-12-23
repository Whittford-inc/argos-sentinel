// Sample rule pack for the Argos analyzer: harmless, for learning how packs work.
// Paste your own YARA-style rules in the analyzer's "Rule pack" box. See the notes in analyze_yara.js for the supported syntax.

rule Argos_Test_Marker
{
    meta:
        description = "Matches the harmless test string used in Argos's own tests"
        severity = "low"
        attack = "T1027"
    strings:
        $a = "ARGOS-TEST-MARKER-001"
    condition:
        $a
}

rule Script_Downloads_And_Runs
{
    meta:
        description = "A script that both downloads from a URL and runs the result (example of combining several strings)"
        severity = "medium"
        attack = "T1105"
    strings:
        $dl1 = "DownloadString" nocase
        $dl2 = "Invoke-WebRequest" nocase
        $run1 = "Invoke-Expression" nocase
        $run2 = "IEX" fullword
    condition:
        any of ($dl*) and any of ($run*)
}

rule Windows_Program_With_Overlay_Marker
{
    meta:
        description = "Windows program (MZ header) that carries a run of 'PK' archive bytes later in the file: an example of a hex string plus a header test"
        severity = "low"
        attack = "T1027.009"
    strings:
        $zip = { 50 4B 03 04 ?? 00 }
    condition:
        uint16(0) == 0x5A4D and $zip and #zip >= 1 and filesize < 20MB
}
