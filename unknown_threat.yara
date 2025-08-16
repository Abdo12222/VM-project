rule detect_northudan_threats {
    meta:
        description = "Detects North Udan backdoor and miner"
        author = "South-Udan Cyber-Defense"
    strings:
        $c2_domain = "darkl0rd.com" nocase
        $miner_pool = "ppxxmr.com" nocase
    condition:
        any of them
}
