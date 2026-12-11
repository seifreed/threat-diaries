rule MacOS_WSAgent_Payload_Dylib
{
    meta:
        description = "macOS arm64 'agent.dylib' WebSocket backdoor (payload decrypted from obfuscated loader reported by @L0Psec, Dec 2026)"
        author = "Marc Rivero Lopez | @seifreed"
        date = "2026-12-11"
        reference = "https://medium.com/@seifreed/an-obfuscated-macos-backdoor-linked-to-a-malicious-pypi-package-bb9b4116e700"
        hash1 = "ef92e794624c3ce909ce34ebd7f2277081fc58a7e28c9be092fcab39873df97e"
        hash2 = "a48ec8ded384f554838e91e8daca26217383653b984ed1872a3acb3c74132b8b"
    strings:
        $path  = "/Server/Client/Agent/out/" ascii
        $ws1   = "/ws?a=" ascii
        $ws2   = "url: scheme must be ws:// or wss://" ascii
        $tls1  = "server public key does not match pin" ascii
        $tls2  = "N3wss12tls_stream_tE" ascii
        $tls3  = "N3wss12tcp_stream_tE" ascii
        $dlg1  = "DLGFieldSpec" ascii
        $dlg2  = "DLGCall" ascii
        $od    = "verifyPassword:error:" ascii
        $exp   = "transport already running" ascii
        $rtti  = "11transport_t17enqueue_operation" ascii
        $tls4  = "unencrypted record after key exchange" ascii
        $ws3   = "ws: ping payload too large" ascii
    condition:
        (uint32(0) == 0xfeedfacf or uint32(0) == 0xbebafeca) and
        ($path or 7 of them)
}

rule MacOS_WSAgent_Obfuscated_Loader
{
    meta:
        description = "Obfuscated arm64 Mach-O loader: dlsym as sole import, ChaCha20-encrypted zstd dylib, reflective in-memory loading"
        author = "Marc Rivero Lopez | @seifreed"
        date = "2026-12-11"
        reference = "https://medium.com/@seifreed/an-obfuscated-macos-backdoor-linked-to-a-malicious-pypi-package-bb9b4116e700"
        hash1 = "2646172219515a647256f2d9a508614984e8d8ada242a503e88fd2ff531ff0cd"
        hash2 = "f43de835fd204f7a2c9d62a5f14f4de4d162556cd1a22b561056f43bff01a6e1"
        hash3 = "91db6179dc008b3a2b1a1c665845fbd63800b958d3e705938139479e551b3927"
    strings:
        // "ZCH1" container magic (u32 ver=2 follows). Bespoke to this loader;
        // this is the anchor that keeps Rust/mimalloc napi-rs dylibs out.
        $zch1   = "ZCH1" ascii
        $chacha = "expand 32-byte k" ascii
        $dlsym  = "_dlsym" ascii
        $libsys = "/usr/lib/libSystem.B.dylib" ascii
        $other1 = "_malloc" ascii
        $other2 = "_printf" ascii
        $other3 = "_objc_msgSend" ascii
        $other4 = "_dlopen" ascii
    condition:
        uint32(0) == 0xfeedfacf and filesize < 3MB and
        uint32(4) == 0x0100000c and
        $zch1 and $chacha and $dlsym and $libsys and
        none of ($other*)
}

rule MacOS_WSAgent_Comms_Stack
{
    meta:
        description = "Hand-written wss:: WebSocket + TLS 1.3 stack of the macOS WS Agent, keyed on the author's bespoke diagnostic strings. Survives build-path, command-layer and ws:// -> wss:// changes; also catches any reuse of this custom stack."
        author = "Marc Rivero Lopez | @seifreed"
        date = "2026-12-11"
        reference = "https://medium.com/@seifreed/an-obfuscated-macos-backdoor-linked-to-a-malicious-pypi-package-bb9b4116e700"
        hash1 = "ef92e794624c3ce909ce34ebd7f2277081fc58a7e28c9be092fcab39873df97e"
        hash2 = "a48ec8ded384f554838e91e8daca26217383653b984ed1872a3acb3c74132b8b"
    strings:
        // Author-written error strings unique to this hand-rolled stack.
        $t1 = "no trust anchor configured (set pin_spki_sha256, verify_chain or insecure)" ascii
        $t2 = "unencrypted record after key exchange" ascii
        $t3 = "url: scheme must be ws:// or wss://" ascii
        $w1 = "ws: ping payload too large" ascii
        $w2 = "websocket is not connected" ascii
        $w3 = "transport already running" ascii
        $w4 = "http: bad Sec-WebSocket-Accept" ascii
        // RTTI of the transport/stream classes in the wss:: namespace.
        $r1 = "N3wss12tls_stream_tE" ascii
        $r2 = "N3wss12tcp_stream_tE" ascii
        $r3 = "11transport_t17enqueue_operation" ascii
    condition:
        (uint32(0) == 0xfeedfacf or uint32(0) == 0xbebafeca) and
        filesize < 5MB and
        3 of them
}
