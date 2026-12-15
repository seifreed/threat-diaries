import "pe"
import "elf"

rule StormBamboo_Rust_mpclient_backdoor
{
    meta:
        author = "Marc Rivero Lopez | @seifreed"
        description = "StormBamboo bespoke Rust backdoor masquerading as Defender mpclient.dll (own /api/v1/beacon C2, RC4-staged VSHELL)"
        reference = "https://medium.com/@seifreed/reversing-a-vshell-loader-and-its-dormant-https-backdoor-71023fbbf35b"
        prior_art = "https://www.volexity.com/blog/2026/12/10/stormbamboo-exploits-a-disaster-in-nepal-for-targeted-spear-phishing/"
        hash = "c649f6d7b901fe3dde81501eff6b88c23d33019a469069bf4649d4f376e7fa7e"
        date = "2026-12-13"
        tlp = "clear"
    strings:
        $rc4key   = "Rust_WhiteBlack_2026_K8s_BD!" ascii        // hardcoded RC4 key (strong)
        $beacon   = "/api/v1/beacon" ascii
        $btype    = ",\"type\":\"beacon\"}" ascii
        $proxy    = "mpclient_real.dll" ascii                    // DLL-proxy of genuine exports
        $cfg      = "\\Microsoft\\UserData\\.mp_cfg" ascii
        $flag     = "\\Microsoft\\UserData\\.wuv.flag" ascii
        $run      = "WindowsVersionUpdater" ascii                // Run-key value name
        $c2rs     = "src\\c2.rs" ascii
        $persrs   = "src\\persistence.rs" ascii
    condition:
        uint16(0) == 0x5A4D and
        (
            $rc4key or                                           // key alone is conclusive
            3 of ($beacon, $btype, $proxy, $cfg, $flag, $run, $c2rs, $persrs)
        )
}

rule StormBamboo_RC4_key_WhiteBlack
{
    meta:
        author = "Marc Rivero Lopez | @seifreed"
        description = "StormBamboo hardcoded RC4 key string (file/memory); catches related builds regardless of format"
        reference = "https://medium.com/@seifreed/reversing-a-vshell-loader-and-its-dormant-https-backdoor-71023fbbf35b"
        hash = "c649f6d7b901fe3dde81501eff6b88c23d33019a469069bf4649d4f376e7fa7e"
        date = "2026-12-13"
        tlp = "clear"
    strings:
        $k = "Rust_WhiteBlack_2026_K8s_BD!" ascii wide
    condition:
        $k
}

rule VSHELL_linux_builder_family
{
    meta:
        author = "Marc Rivero Lopez | @seifreed"
        description = "VSHELL Linux implant FAMILY detector (UPX-unpacked Go image or process memory): shared builder fingerprint - /home/vbccsb build path + log_de guard files + busybox-drop/anti-forensics. FAMILY-level, NOT actor attribution: a VT main retrohunt returned a cluster of these sharing this fingerprint but NONE communicate with the StormBamboo C2 92.38.178.53 (zero overlap with that C2's files; observed traffic was only Canonical/Ubuntu sandbox noise). Treat a hit as 'VSHELL Linux family/builder', not StormBamboo. StormBamboo attribution needs a separate pivot on C2 92.38.178.53."
        reference = "https://medium.com/@seifreed/reversing-a-vshell-loader-and-its-dormant-https-backdoor-71023fbbf35b"
        prior_art = "https://www.volexity.com/blog/2026/12/10/stormbamboo-exploits-a-disaster-in-nepal-for-targeted-spear-phishing/"
        hash_packed   = "d6d2f1a6985e2e612d2e85bb0f8d63939ff4c787b10f896bd17f010431f45272"
        hash_unpacked = "1f15f1c4dcdd279eef6fad06c69512785aaf24954cb590666699ac82c8593b03"
        routine = "path-builder @0x7f0520 joins TMPDIR(or /tmp) + {log_de.log, log_de-0.log, /home/vbccsb}"
        scan_context = "memory"                                   // unpacked image / live process; packed file won't match
        confidence = "family-level; not StormBamboo attribution"
        date = "2026-12-15"
        tlp = "clear"
    strings:
        $dev  = "/home/vbccsb" ascii            // hardcoded developer build path - strongest unique anchor
        $log1 = "log_de.log" ascii              // guard/log file (same family lineage as Windows log_de.log)
        $log2 = "log_de-0.log" ascii            // rotated guard/log file
        $hist = "HISTFILE=/tmp/.del" ascii      // shell-history anti-forensics
        $bbox = "/tmp/busybox" ascii            // dropped busybox
        $oss  = "oss-cloudbox" ascii            // Alibaba-OSS exfil naming in this variant
    condition:
        uint32(0) == 0x464c457f and                              // ELF
        $dev and 2 of ($log1, $log2, $hist, $bbox, $oss)         // unique dev path + >=2 corroborating literals
}
