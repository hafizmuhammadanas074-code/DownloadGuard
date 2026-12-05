
rule DownloadGuard_Test_Detection
{
    meta:
        description = "Harmless test rule for DownloadGuard"
        author = "DownloadGuard Project"
        purpose = "Testing YARA integration"

    strings:
        $marker = "DOWNLOADGUARD_YARA_TEST_MARKER"

    condition:
        $marker
}
