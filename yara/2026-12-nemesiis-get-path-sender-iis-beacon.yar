import "pe"
import "dotnet"

rule Win_NemesIIS_GetPathSender_IisHelper
{
    meta:
        description = "NemesIIS-tagged native IIS recon/beacon tool (get_path_sender / IisHelper, RL: Win32.Trojan.Ravartar) behind minimal .NET metadata (a single empty managed class); a raw-socket SChannel TLS 'health-check' request to a Cloudflare quick-tunnel. Run via rundll32 ordinal #1."
        author = "Marc Rivero Lopez | @seifreed"
        date = "2026-12-12"
        reference = "https://medium.com/@seifreed/nemesiis-diaries-inside-the-iishelper-beacon-d46221911aef"
        hash1 = "af594248116738e5f9ec3f01190d616cf6934cd6ac75acc0ad52e4fffa09294b"
        imphash = "517d6c1a0ceae96085f8a24f25430490"
    strings:
        $n1 = "get_path_sender" ascii
        $n2 = "SendHealthHttp" ascii
        $n3 = "IIS Helper Module" wide
        $ua = "local-health-check/1.0" ascii
        $h1 = "GET /?status=ok HTTP/1.1" ascii
        $id1 = "recv saat" ascii
        $id2 = "gagal le=%d" ascii
        $lg1 = "Worker sudah jalan, skip duplikat" ascii
        $lg2 = "Entry dipanggil" ascii
        $lg3 = "health endpoint response kosong" ascii
        $p1 = "physicalPath" ascii
        $p2 = "\\inetpub\\wwwroot" ascii
    condition:
        uint16(0) == 0x5A4D
        and filesize < 2MB
        and (
            pe.imphash() == "517d6c1a0ceae96085f8a24f25430490"
            or any of ($lg1, $lg2, $lg3)
            or 3 of ($n1, $n2, $n3, $ua, $h1, $id1, $id2, $p1, $p2)
        )
}

rule MSIL_Decoy_Over_Native_SChannel_Beacon
{
    meta:
        description = "Heuristic: a PE marked as .NET whose real payload is native code (an empty managed class body) that natively imports raw WS2_32 sockets + Secur32/SChannel for a raw-socket TLS client. Generalizes the NemesIIS get_path_sender / IisHelper evasion pattern; may also catch unrelated tools using the same minimal-.NET-metadata-over-native shape. Validate against goodware before deploying (mixed-mode C++/CLI can resemble this)."
        author = "Marc Rivero Lopez | @seifreed"
        date = "2026-12-12"
        reference = "https://medium.com/@seifreed/nemesiis-diaries-inside-the-iishelper-beacon-d46221911aef"
        hash1 = "af594248116738e5f9ec3f01190d616cf6934cd6ac75acc0ad52e4fffa09294b"
    condition:
        uint16(0) == 0x5A4D
        and filesize < 5MB
        and dotnet.is_dotnet
        and dotnet.number_of_user_strings <= 2
        and pe.imports("WS2_32.dll", "socket")
        and pe.imports("WS2_32.dll", "send")
        and pe.imports("Secur32.dll", "InitializeSecurityContextA")
}
