# Changelog

## [0.6.0](https://github.com/eaterofpies/trimrouter/compare/v0.5.4...v0.6.0) (2026-12-31)


### Features

* **build:** add boot-partition upgrade .tar.xz package ([#60](https://github.com/eaterofpies/trimrouter/issues/60)) ([33c4d5e](https://github.com/eaterofpies/trimrouter/commit/33c4d5e60baa62fa015e62becebfa600dcbdc0bb))
* **observability:** add real-time aggregate and per-core CPU usage to status API and dashboard ([e0385db](https://github.com/eaterofpies/trimrouter/commit/e0385db9912d40342f0fb6efb955df03a1b8b9bb))
* **observability:** isolate HTTP dashboard into sandboxed worker process ([9a9782e](https://github.com/eaterofpies/trimrouter/commit/9a9782ea6390c71b4ebc2584a6842c7aff10fe0f))


### Bug Fixes

* **build:** compute x86_64 UKI section VMAs dynamically ([a1bb70b](https://github.com/eaterofpies/trimrouter/commit/a1bb70bcacfb3577e04cdf2c964f539f0933743d))
* **ci:** add fmt/clippy/test/arm64 checks and harden workflow permissions ([0e6b9ad](https://github.com/eaterofpies/trimrouter/commit/0e6b9ad35c318c39a63d6850fefb1c8238572e02))
* **core:** harden config validation, structured log level parsing, IPC MSG_TRUNC, and watch locks ([a56e04d](https://github.com/eaterofpies/trimrouter/commit/a56e04d51d0ce2b46a814edd6611c51f149fd926))
* **deps:** lock file maintenance ([#71](https://github.com/eaterofpies/trimrouter/issues/71)) ([d43423d](https://github.com/eaterofpies/trimrouter/commit/d43423df95fd35dbb014316cfc8da310fe01bee6))
* **deps:** lock file maintenance ([#76](https://github.com/eaterofpies/trimrouter/issues/76)) ([792bc85](https://github.com/eaterofpies/trimrouter/commit/792bc85c6a11a2f7137c4c9a6c2e968c6b56b2cd))
* **deps:** lock file maintenance ([#80](https://github.com/eaterofpies/trimrouter/issues/80)) ([091b88f](https://github.com/eaterofpies/trimrouter/commit/091b88f4b8bec0501b0e36a30e0b4335e34d9d04))
* **deps:** update all dependencies ([#61](https://github.com/eaterofpies/trimrouter/issues/61)) ([960dd96](https://github.com/eaterofpies/trimrouter/commit/960dd9664bf3fc939f2a928efc75506aa4180732))
* **deps:** update all dependencies ([#63](https://github.com/eaterofpies/trimrouter/issues/63)) ([01a4703](https://github.com/eaterofpies/trimrouter/commit/01a4703a16749f358f61e2c228dfd97d2b8e1dfb))
* **deps:** update all dependencies ([#64](https://github.com/eaterofpies/trimrouter/issues/64)) ([9acb34f](https://github.com/eaterofpies/trimrouter/commit/9acb34ff3d6d4a71d8a56499df736afcf5a239d2))
* **deps:** update all dependencies ([#66](https://github.com/eaterofpies/trimrouter/issues/66)) ([b4a3f85](https://github.com/eaterofpies/trimrouter/commit/b4a3f852c1556a341741f2635154907f52cfe543))
* **deps:** update all dependencies ([#67](https://github.com/eaterofpies/trimrouter/issues/67)) ([802f551](https://github.com/eaterofpies/trimrouter/commit/802f5510eb9e1f0c472150012767ef1bb28c9a1d))
* **deps:** update all dependencies ([#73](https://github.com/eaterofpies/trimrouter/issues/73)) ([edc39ca](https://github.com/eaterofpies/trimrouter/commit/edc39caab11e528a6c55b2c9817629b2291d2734))
* **deps:** update all dependencies ([#74](https://github.com/eaterofpies/trimrouter/issues/74)) ([79e9852](https://github.com/eaterofpies/trimrouter/commit/79e9852f17e6e9e14f1cabd0a18b7e7f62047f24))
* **deps:** update all dependencies ([#75](https://github.com/eaterofpies/trimrouter/issues/75)) ([d830a49](https://github.com/eaterofpies/trimrouter/commit/d830a4933ca165d6d6b4dd2d78dbc77677acb086))
* **deps:** update all dependencies ([#77](https://github.com/eaterofpies/trimrouter/issues/77)) ([d901022](https://github.com/eaterofpies/trimrouter/commit/d9010228138fda470b0e3f1a062675d5842fc28f))
* **deps:** update all dependencies ([#78](https://github.com/eaterofpies/trimrouter/issues/78)) ([9a38e3a](https://github.com/eaterofpies/trimrouter/commit/9a38e3aee00dd11e9417132c146ef5b021881abf))
* **deps:** update all dependencies ([#79](https://github.com/eaterofpies/trimrouter/issues/79)) ([7d052d7](https://github.com/eaterofpies/trimrouter/commit/7d052d76b6914a42569bacaeeff968ff2101f967))
* **deps:** update all dependencies ([#81](https://github.com/eaterofpies/trimrouter/issues/81)) ([52b89a0](https://github.com/eaterofpies/trimrouter/commit/52b89a0ff404a44006fe6d5baa0d4c55f7011a00))
* **deps:** update all dependencies ([#82](https://github.com/eaterofpies/trimrouter/issues/82)) ([c890e27](https://github.com/eaterofpies/trimrouter/commit/c890e272a3015ef78b50359fa1b960ff52f141fc))
* **dhcp-client:** emit periodic watchdog heartbeats during packet waits ([fbc3f33](https://github.com/eaterofpies/trimrouter/commit/fbc3f332fe047f3a59894827681e6eeab7942767))
* **dhcp-client:** use unicast UDP for RENEWING, include Option 55, honor T1/T2, and bound request retries ([025bde0](https://github.com/eaterofpies/trimrouter/commit/025bde04493a76a7b784788eee69ed14377c7e6d))
* **dhcp-client:** validate ApplyWanLease IPC boundary in parent supervisor ([345c4ef](https://github.com/eaterofpies/trimrouter/commit/345c4eff7a798823f0fa8fed689d2f739c28fe40))
* **dhcp-server:** block router/static hostname hijack and validate parent IPC ([6e409b3](https://github.com/eaterofpies/trimrouter/commit/6e409b32b7ef8c7e86a78e8291d6e7d2102bd920))
* **dhcp-server:** fix conflict detection, allocated_ips consistency, and probe-before-commit ([41eb19f](https://github.com/eaterofpies/trimrouter/commit/41eb19fedb375952d0752a9d526750e44f353da4))
* **dhcp-server:** prevent DISCOVER pool exhaustion, harden giaddr/MAC checks, and hold DECLINE conflicts ([45e7399](https://github.com/eaterofpies/trimrouter/commit/45e7399c5108659bba6fe2a076669a3216703af7))
* **dhcp-server:** trigger kernel ARP resolution for conflict probes and sync initial neighbors ([3c9d50c](https://github.com/eaterofpies/trimrouter/commit/3c9d50c7c8f3c2eb64e7962215384b669f2fe13b))
* **dhcp:** validate IPv4 version, IHL, fragmentation, and UDP length in parse_dhcp_payload ([f945d56](https://github.com/eaterofpies/trimrouter/commit/f945d56b75ff0eba5d1e829f9cd26d88d0f5853b))
* **dns:** add startup config handshake, single-pass query parsing, and O(1) pending index ([7a81088](https://github.com/eaterofpies/trimrouter/commit/7a8108860e6162a3e2223cdf3ad2fef558de29fd))
* **dns:** bound rate limiter, apply before cache/local, and harden TCP DoS handling ([9426ddb](https://github.com/eaterofpies/trimrouter/commit/9426ddb1061b54ff39b972f786ede943888f062a))
* **dns:** fix cache TTL decrement, CD/DO/QR keying, RFC 2308 TTL=0, and .lan/PTR isolation ([93b8e01](https://github.com/eaterofpies/trimrouter/commit/93b8e01d8c56175ebfc68ef50db376789692021a))
* **dns:** proxy upstream TCP fallback over IPC via parent supervisor ([3e1c98b](https://github.com/eaterofpies/trimrouter/commit/3e1c98b3977fd160dea1b32a092318a57b4efa05))
* **dns:** relay upstream UDP over IPC for RFC 5452 port randomization ([f93c72b](https://github.com/eaterofpies/trimrouter/commit/f93c72b2691a065dad1b19c8f7b61dd402aa00f9))
* **dns:** validate upstream reply flags, xid, and question against pending query ([f372b91](https://github.com/eaterofpies/trimrouter/commit/f372b91517dccdb482f59c80a8fd51c5b8920ff5))
* **docker:** install zstd, restore build timestamp, and add checks stage ([f237fb9](https://github.com/eaterofpies/trimrouter/commit/f237fb9fd36277282be6664ecb610c1555b4e1be))
* **firewall:** add default-drop forward chain to block unsolicited WAN-to-LAN traffic ([c94c909](https://github.com/eaterofpies/trimrouter/commit/c94c909f5ddcfd5466f112552c066ff0b5d9834c))
* **firewall:** reload nftables table atomically in a single batch ([11fd7aa](https://github.com/eaterofpies/trimrouter/commit/11fd7aacbe3b408b099d3e91057aeb355d53ae62))
* **init:** remove PID 1 hotplug panics and avoid panic-hook logger deadlock ([6fb8488](https://github.com/eaterofpies/trimrouter/commit/6fb84885e00c86244442e45ca628837c2455649b))
* **ipc:** reuse recv buffer, reject trailing postcard bytes, and document safety ([f442218](https://github.com/eaterofpies/trimrouter/commit/f4422189ce304c8190e7bc7719c2f78f01dc31c9))
* **kmod:** reject modules.dep path traversal and retry fallback aliases on ENODEV ([69791dc](https://github.com/eaterofpies/trimrouter/commit/69791dca7ce3b054438114f7d926c1b64bf8170d))
* **kmsg:** recover from EPIPE kernel ring-buffer overrun ([2aef2c5](https://github.com/eaterofpies/trimrouter/commit/2aef2c5237fd252a8e88ee7089ed0b70fc89e7d1))
* **lan-manager:** reject offset-0 remap, deregister unmappable static DNS, handle IP errors, and detect /31-/32 WAN conflicts ([97399e8](https://github.com/eaterofpies/trimrouter/commit/97399e8633f110946f8ad6b095900b367992ceb6))
* **logging:** avoid replaying ring buffer into rotated log files ([37a09d5](https://github.com/eaterofpies/trimrouter/commit/37a09d51b513163575f0d1373016d9fd0a4127ca))
* **logging:** avoid UTF-8 byte-index panic in raw log formatting ([6b9e73a](https://github.com/eaterofpies/trimrouter/commit/6b9e73a6a0dd4112cc73ad2ff78af6b59dd521ab))
* **network:** reuse shared rtnetlink handle and add backoff on persistent raw-socket recv errors ([1b5734e](https://github.com/eaterofpies/trimrouter/commit/1b5734e955ab7cd28079f3e60e7b651bb048266d))
* **observability:** add Slowloris TCP timeouts, connection cap, and graceful SSE shutdown ([9cffbe7](https://github.com/eaterofpies/trimrouter/commit/9cffbe76908e6af39e3793c0941ede06d5f20195))
* **observability:** eliminate DOM XSS sinks and drop unsafe-inline script CSP ([0aa72c3](https://github.com/eaterofpies/trimrouter/commit/0aa72c3ae564b2d54c149cf82bd77e7c89d2fe3e))
* **observability:** enforce strict LAN IP bind without wildcard fallback ([3a09b0f](https://github.com/eaterofpies/trimrouter/commit/3a09b0f14901e7b6eb5cbd183a0bb817ce765780))
* **observability:** fix &lt;1 B/s formatting, dynamic watchdog pill, and SSE reconnect duplication ([dd7041d](https://github.com/eaterofpies/trimrouter/commit/dd7041dabc1dd14e9b0c99a596f1f2ded0275d23))
* **observability:** parse Host header strictly with http::uri::Authority ([1050782](https://github.com/eaterofpies/trimrouter/commit/1050782709906692df339e13ea802184fc4c0bc2))
* **raw-socket:** retry EINTR inside try_io and back off on ENOBUFS ([9fe785f](https://github.com/eaterofpies/trimrouter/commit/9fe785fb462931a621f18aa89ac33d03040159f5))
* **scripts:** enable strict bash mode, match exact kernel version, and quote module paths ([b65c945](https://github.com/eaterofpies/trimrouter/commit/b65c9457ebb37046c3b3763756949194afc33c08))
* **scripts:** harden shell scripts and make image packaging reproducible ([c13404e](https://github.com/eaterofpies/trimrouter/commit/c13404ebe76cdd60548cc9da5d7114bbb2c1fd92))
* **security:** disable kernel IPv6 stack via boot cmdline ([412ba8b](https://github.com/eaterofpies/trimrouter/commit/412ba8b4449a956f05b52a4bdccd7bd4b7cc419a))
* **security:** drop clone/clone3/ioctl from worker seccomp and remove test transmute ([99621dc](https://github.com/eaterofpies/trimrouter/commit/99621dcba1cdb0df032a4060c5e7870bca81ae47))
* **security:** drop worker privileges and apply seccomp before Tokio runtime ([9d90636](https://github.com/eaterofpies/trimrouter/commit/9d906368c1e15c53c3d635c4e95181545694255f))
* **security:** enforce KillProcess seccomp and filter prctl/mmap/mprotect args ([06be44c](https://github.com/eaterofpies/trimrouter/commit/06be44c4b5726b9d4e3c85c664de79ab9a806835))
* **security:** harden CLI FD parsing, worker FD hygiene, and unsafe blocks ([084ffe4](https://github.com/eaterofpies/trimrouter/commit/084ffe4053588047295b4e5483de90918b60b3f4))
* **security:** prevent sandboxed workers from opening /var/log/system.log ([abad56c](https://github.com/eaterofpies/trimrouter/commit/abad56c492821419d5425e4f7dbb74d901d52732))
* **sntp:** validate NTP metadata, pass real stratum, guard post-sync steps, and respawn crashed worker ([0fba0d2](https://github.com/eaterofpies/trimrouter/commit/0fba0d2cc8116dcfc82a5d2e6b337773ba9ee159))
* **storage:** add MBR safety guards before creating log partition ([353742e](https://github.com/eaterofpies/trimrouter/commit/353742ed7a42459c941a9db4170fd352dce5603b))
* **storage:** only format log partition on EINVAL with no valid FAT header ([b18e124](https://github.com/eaterofpies/trimrouter/commit/b18e124d2100bc55e65e0f2b4fa292020b1508b1))
* **supervisor:** guard terminate_worker PIDs, clear exited PID, and bound log pipe reader ([a503948](https://github.com/eaterofpies/trimrouter/commit/a5039488d0a05928ca2f9ba090a180291212b6ec))
* **tests:** fail suite on host verification errors, fix conntrack checksum, and support ARCH env ([79dc678](https://github.com/eaterofpies/trimrouter/commit/79dc67824b511c954d116e676c9bdba6816aa26f))
* **watchdog:** coordinate clean shutdown disarm and dynamic NIC supervision ([1f2adb5](https://github.com/eaterofpies/trimrouter/commit/1f2adb57471bd4bf3e1ea74da66f791b1a10bfb3))

## [0.5.4](https://github.com/eaterofpies/trimrouter/compare/v0.5.3...v0.5.4) (2026-12-07)


### Bug Fixes

* **deps:** lock file maintenance ([#56](https://github.com/eaterofpies/trimrouter/issues/56)) ([6ee14ad](https://github.com/eaterofpies/trimrouter/commit/6ee14ad2a2ccb0f341420fe2f0fce48e0ddcf1fb))
* **deps:** lock file maintenance ([#59](https://github.com/eaterofpies/trimrouter/issues/59)) ([d2ae5e7](https://github.com/eaterofpies/trimrouter/commit/d2ae5e789ceeb65a2f768fe710c28f992ce82c6a))
* **deps:** update all dependencies ([#52](https://github.com/eaterofpies/trimrouter/issues/52)) ([165767a](https://github.com/eaterofpies/trimrouter/commit/165767a526d8cc917b0a02da472451cc2b2bc31a))
* **deps:** update all dependencies ([#54](https://github.com/eaterofpies/trimrouter/issues/54)) ([a53d6f9](https://github.com/eaterofpies/trimrouter/commit/a53d6f9036bdf1d7b79a6d544bf78b6dd7800229))
* **deps:** update all dependencies ([#55](https://github.com/eaterofpies/trimrouter/issues/55)) ([e7690ea](https://github.com/eaterofpies/trimrouter/commit/e7690eaab56e66c07390696b8c86fb26cd7217b8))
* **deps:** update all dependencies ([#57](https://github.com/eaterofpies/trimrouter/issues/57)) ([64182b1](https://github.com/eaterofpies/trimrouter/commit/64182b1b452009c95651256c2928a0f0e5b9fe71))
* **deps:** update all dependencies ([#58](https://github.com/eaterofpies/trimrouter/issues/58)) ([7883d4f](https://github.com/eaterofpies/trimrouter/commit/7883d4ffcb598289dc165ab694b3af6cf94ac712))

## [0.5.3](https://github.com/eaterofpies/trimrouter/compare/v0.5.2...v0.5.3) (2026-11-23)


### Bug Fixes

* **deps:** lock file maintenance ([#50](https://github.com/eaterofpies/trimrouter/issues/50)) ([35b8176](https://github.com/eaterofpies/trimrouter/commit/35b8176a64d77f192f1d22d6eb499eadd6d0b64f))
* **deps:** lock file maintenance ([#51](https://github.com/eaterofpies/trimrouter/issues/51)) ([d00e201](https://github.com/eaterofpies/trimrouter/commit/d00e201b2888ee9d58e7cc38e5057357391d9b16))
* **deps:** update all dependencies ([#47](https://github.com/eaterofpies/trimrouter/issues/47)) ([1e1659b](https://github.com/eaterofpies/trimrouter/commit/1e1659b23b2a7f0d7a746d321e76c6d289a554da))
* **deps:** update all dependencies ([#49](https://github.com/eaterofpies/trimrouter/issues/49)) ([7a93a44](https://github.com/eaterofpies/trimrouter/commit/7a93a44c4e5f18a4e316f543b2a4f7247affccb2))

## [0.5.2](https://github.com/eaterofpies/trimrouter/compare/v0.5.1...v0.5.2) (2026-11-10)


### Bug Fixes

* **deps:** lock file maintenance ([#42](https://github.com/eaterofpies/trimrouter/issues/42)) ([386acd8](https://github.com/eaterofpies/trimrouter/commit/386acd8c8b5957d62ca57aafa23aa69263be11b2))
* **deps:** lock file maintenance ([#45](https://github.com/eaterofpies/trimrouter/issues/45)) ([66dc879](https://github.com/eaterofpies/trimrouter/commit/66dc879fbe1375d9c6bb06ac8edcb2a0d357fa74))
* **deps:** update all dependencies ([#44](https://github.com/eaterofpies/trimrouter/issues/44)) ([0007363](https://github.com/eaterofpies/trimrouter/commit/000736335520ad1edc0cab22273861f8e8c269c7))
* **deps:** update kernel package to 6.12.116-1 ([#46](https://github.com/eaterofpies/trimrouter/issues/46)) ([8f7722e](https://github.com/eaterofpies/trimrouter/commit/8f7722ec6c193fee73c93f6e5d1c9772c222708b))

## [0.5.1](https://github.com/eaterofpies/trimrouter/compare/v0.5.0...v0.5.1) (2026-10-31)


### Bug Fixes

* **deps:** update all dependencies ([#33](https://github.com/eaterofpies/trimrouter/issues/33)) ([f260fee](https://github.com/eaterofpies/trimrouter/commit/f260fee6b3bcfc1c2b3d4429e45edd994b0ae2c4))
* **deps:** update all dependencies ([#41](https://github.com/eaterofpies/trimrouter/issues/41)) ([38c1489](https://github.com/eaterofpies/trimrouter/commit/38c1489a57051f3966e9d21c7aa6797dbc59432d))
* **deps:** update kernel package to 6.12.113-1 and migrate to AsyncFd::register ([#39](https://github.com/eaterofpies/trimrouter/issues/39)) ([1b49468](https://github.com/eaterofpies/trimrouter/commit/1b4946851eb3a049a9982c52018f1011d1d878b8))

## [0.5.0](https://github.com/eaterofpies/trimrouter/compare/v0.4.0...v0.5.0) (2026-10-09)


### Features

* add hostname support to static DHCP lease reservations ([506d5ff](https://github.com/eaterofpies/trimrouter/commit/506d5ffff99c48f84aaf9270093b57b13c435ce6))


### Bug Fixes

* **deps:** update all dependencies ([#31](https://github.com/eaterofpies/trimrouter/issues/31)) ([3fbd0c3](https://github.com/eaterofpies/trimrouter/commit/3fbd0c35b9140d9aa3f64af69cf835e8be71fc55))
* **dhcp:** support ciaddr in lease renewal and broadcast DHCPNAK ([51671d0](https://github.com/eaterofpies/trimrouter/commit/51671d020c68ea4d49d04bc140cdbeca2c9d6780))

## [0.4.0](https://github.com/eaterofpies/trimrouter/compare/v0.3.0...v0.4.0) (2026-09-28)


### Features

* **network:** enable strict reverse path filtering and add anti-spoofing tests ([#20](https://github.com/eaterofpies/trimrouter/issues/20)) ([954cac5](https://github.com/eaterofpies/trimrouter/commit/954cac5c8942406d8ae11d0cfd65f0a300880f29))
* observability ([#19](https://github.com/eaterofpies/trimrouter/issues/19)) ([1ae57d0](https://github.com/eaterofpies/trimrouter/commit/1ae57d02447e5c8313605960bc89f4583b9c9851))


### Bug Fixes

* **deps:** update all dependencies ([#13](https://github.com/eaterofpies/trimrouter/issues/13)) ([3709c94](https://github.com/eaterofpies/trimrouter/commit/3709c949c4f2b9b78b36345e0868ce2833be0b4f))

## [0.3.0](https://github.com/eaterofpies/trimrouter/compare/v0.2.0...v0.3.0) (2026-09-19)


### Features

* **config:** add [lan] section and runtime host-offset subnet translation ([772b8de](https://github.com/eaterofpies/trimrouter/commit/772b8deb42586040088418ad33e13eebfb544a98))
* **dns_forwarder:** implement in-flight query deduplication and request joining ([a860a50](https://github.com/eaterofpies/trimrouter/commit/a860a50f2c8b7c4e39a8c4395ba656b4778e6b30))
* **dns_forwarder:** implement inbound TCP listener on port 53 (RFC 7766) ([379b0b9](https://github.com/eaterofpies/trimrouter/commit/379b0b9a89b37b8035fdb7972f95ea00b8bbab7f))
* **dns_forwarder:** implement upstream TCP fallback and secondary resolver failover ([cee6c8c](https://github.com/eaterofpies/trimrouter/commit/cee6c8c6e67448f93fe9fe583f3d3a42d1c0ce5f))
* **firewall:** implement inbound port forwarding and DNAT rules ([2bc26dd](https://github.com/eaterofpies/trimrouter/commit/2bc26ddd387b2e966a1bc62badc2b2bd7a9ae689))
* implement 2-phase child process teardown with auto-reboot on panic ([4f1fdd6](https://github.com/eaterofpies/trimrouter/commit/4f1fdd6b0aa262ecdd9a61ceef2ca4a99c20e4e6))
* implement per-client token-bucket rate limiting for upstream DNS queries ([a964e46](https://github.com/eaterofpies/trimrouter/commit/a964e46d893dcbbf3a2d409fa875968a9d0601f8))
* support EDNS0 buffer sizing and TC=1 truncation in DNS forwarder ([dedef62](https://github.com/eaterofpies/trimrouter/commit/dedef6280a6eba4e1f843237ba552c5c536eac9a))


### Bug Fixes

* **docker:** update Debian Trixie kernel package version to 6.12.107-1 ([2a85c4e](https://github.com/eaterofpies/trimrouter/commit/2a85c4e380bd75a50b5d912e0fb7c3c83bee0355))
* **supervisor:** prevent worker respawn race during service teardown ([d1ad286](https://github.com/eaterofpies/trimrouter/commit/d1ad286ee21d5adbcc53377c47e52fe4fc0f9b55))

## [0.2.0](https://github.com/eaterofpies/trimrouter/compare/v0.1.0...v0.2.0) (2026-09-03)


### Features

* **dns:** implement RFC 2308 negative DNS caching with security guards ([5ba1f0d](https://github.com/eaterofpies/trimrouter/commit/5ba1f0d0dc0fd8708a5969f33a59c74f2bf604e1))
* implement local lan dns and dhcp option 12 hostname resolution ([e31e200](https://github.com/eaterofpies/trimrouter/commit/e31e200a154e71134878a554beeab18c2b6d766b))
* implement static DHCP lease reservations with startup synchronization ([861f7a0](https://github.com/eaterofpies/trimrouter/commit/861f7a0b8616137dca2b3d69a028d8ad81fc8c64))
* **init:** configure bounded tmpfs quotas and security flags for /run and /tmp ([39aad07](https://github.com/eaterofpies/trimrouter/commit/39aad07b3b5405d04bcb65939123554a61c2c86c))
* **init:** graceful filesystem sync on poweroff and panic teardown ([d81d2ed](https://github.com/eaterofpies/trimrouter/commit/d81d2ed64e5d32d8cd6ad8c2de2a88f4b712758e))
* **interface:** add periodic carrier polling and synchronize interface spec ([7cece2d](https://github.com/eaterofpies/trimrouter/commit/7cece2dbdf905d7c4100c4b5c3945751f5155e84))
* support custom upstream dns resolvers via trimrouter.toml ([e1fb713](https://github.com/eaterofpies/trimrouter/commit/e1fb713c948d8758c5edeebf12d18c4ab128ce5c))
* **watchdog:** implement hardware watchdog supervision and service heartbeats ([c8ebe19](https://github.com/eaterofpies/trimrouter/commit/c8ebe19e1c3dcbdfa7813c483d784d9fc0aa3dd3))

## 0.1.0 (2026-08-29)


### Features

* add commit-helper and rust-guidelines agent skills ([3a5cb1e](https://github.com/eaterofpies/trimrouter/commit/3a5cb1e5704fcf51313f9f9cea76c1d786250f13))
* add LAN manager service for reactive LAN/WAN subnet conflict resolution ([d4dd315](https://github.com/eaterofpies/trimrouter/commit/d4dd315b90280a60e7e174bee665e79ee431ac04))
* add TRIMROUTER_CONFIG override variable and test isolation ([c018609](https://github.com/eaterofpies/trimrouter/commit/c0186098dc2a4eb3251d2f845ccb79ede5b24e4b))
* boot QEMU from VM disk images for all architectures and unify Makefile targets ([bbdd460](https://github.com/eaterofpies/trimrouter/commit/bbdd46044593d1d6114329e46e63143ea60c898e))
* configure display console for hardware and serial console for test harness ([9a6548c](https://github.com/eaterofpies/trimrouter/commit/9a6548c224b932a245a10ab0d9dcbd554ef54ce6))
* **dhcp-server:** add background periodic lease eviction timer ([ff846f6](https://github.com/eaterofpies/trimrouter/commit/ff846f66c77232b3bbd0757e16ea499f5336c28f))
* **dns-forwarder:** add bounded cache eviction and sequential multi-upstream fallback ([e6cb05c](https://github.com/eaterofpies/trimrouter/commit/e6cb05c4ccddf0ba7df2dd1ba601a3b3e82243d1))
* implement caching DNS forwarder service using dns-parser library and background TTL cleanup ([717670c](https://github.com/eaterofpies/trimrouter/commit/717670c1a37f1e34087ca4079ae14fede228f537))
* implement dynamic interface lifecycle controller and dependency injection ([57bff64](https://github.com/eaterofpies/trimrouter/commit/57bff64f016c2deef1ded7d7225e81bd55842569))
* implement generic LAN DHCP server lease management, anti-spoofing checks, and decline/release handling ([4bd1dc6](https://github.com/eaterofpies/trimrouter/commit/4bd1dc6f11f1363a881a870050bfd26adec3230d))
* implement kernel-initiated lazy module loading and extract kmod module ([cd417f0](https://github.com/eaterofpies/trimrouter/commit/cd417f0bcd02a27695d14c856b564b10f6ecba5e))
* implement loopback, lan, and wan network configuration ([a78ebba](https://github.com/eaterofpies/trimrouter/commit/a78ebbae7425103a3f96f3e34111c3649ec1e962))
* implement netfilter module loading and masquerade rules with secure failover reboot ([6976859](https://github.com/eaterofpies/trimrouter/commit/6976859b0c584339ab87e2d715ed105d0a8c4b2a))
* implement parameterized architecture builds, dynamic test emulation sandboxing, and deprecation fixes ([0b97f1a](https://github.com/eaterofpies/trimrouter/commit/0b97f1a474a5ced9bcc4178c15bb0c3ed4a42100))
* implement partition layout spec with fatfs formatting and label scanning ([fc9c425](https://github.com/eaterofpies/trimrouter/commit/fc9c425f4020054481ac4845d1f7826c85ad4517))
* implement privilege separation for DNS Forwarder ([ef593b0](https://github.com/eaterofpies/trimrouter/commit/ef593b077435919813ed3de8b8e759c7c154d73f))
* implement privilege separation for LAN DHCP Server and deduplicate code ([a49347f](https://github.com/eaterofpies/trimrouter/commit/a49347fea89a517c9eee1979e239d48ba3be9066))
* implement privilege separation for SNTP Client and split parent-to-worker IPC messages ([b5a078f](https://github.com/eaterofpies/trimrouter/commit/b5a078f17dceb67b7d9bea8da93c1694f7b61500))
* implement privilege separation proof-of-concept for DHCP Client ([6bf2e72](https://github.com/eaterofpies/trimrouter/commit/6bf2e726af50efed2d1d9a92bb878e2f78fe362d))
* implement raw packet builder using pnet size constants with borrow checker comments ([6a5ee0e](https://github.com/eaterofpies/trimrouter/commit/6a5ee0e772920255f1274e44b22696fee8864594))
* implement safe uevent hardware discovery and hotplug watchdogs for WAN and LAN ([789e611](https://github.com/eaterofpies/trimrouter/commit/789e611e27aa10712c19778655ab0b01959c8cfa))
* implement UEFI boot and delayed coldplug module discovery with alias caching ([98babf0](https://github.com/eaterofpies/trimrouter/commit/98babf0d6018fc5e070cd1044b644a79732482a7))
* implement unique isolated user IDs for each sandboxed service worker ([879e797](https://github.com/eaterofpies/trimrouter/commit/879e797bf70138e847044aeba4ffb5d591e68fc0))
* implement WAN DHCP client using standard port constants ([983a1a6](https://github.com/eaterofpies/trimrouter/commit/983a1a655d5f02573cf6ff8c5cd20923d4523915))
* **init:** log git commit sha and build timestamp on startup ([78785e9](https://github.com/eaterofpies/trimrouter/commit/78785e9112c45730802723dbefa7f5f40b069147))
* **kmod:** Add usb NIC drivers kmod dependency resolution, ([4e95a5e](https://github.com/eaterofpies/trimrouter/commit/4e95a5e89f9afdd05ec0028f54e9e3e711e38df1))
* log link speed and state changes in interface monitor ([cd5e25d](https://github.com/eaterofpies/trimrouter/commit/cd5e25da19603218b880114b0a1e415053f2c2be))
* **logging:** add ISO 8601 timestamps to all logs and factor out get_timestamp_prefix ([3575fb1](https://github.com/eaterofpies/trimrouter/commit/3575fb126f2c348a256f1ab61f54b2f5fe8ff18e))
* **logging:** implement logging subsystem with rotation, VM writeback tuning, and QEMU test verification ([2dd55ff](https://github.com/eaterofpies/trimrouter/commit/2dd55ff42482c40ef3b6825b17bcec1bae6e68cc))
* **logging:** integrate log crate with contextual severity levels and level filtering ([482da19](https://github.com/eaterofpies/trimrouter/commit/482da1958bf3ca270e7b1fc327be9dce287ed821))
* migrate configuration to toml format read from boot partition ([10bee9b](https://github.com/eaterofpies/trimrouter/commit/10bee9b9a4fba1e1ff4d871d465482cdeace1c56))
* mount boot partition read-only on startup ([e28482d](https://github.com/eaterofpies/trimrouter/commit/e28482d6de4f4116621fcca0fbbab2471bc92038))
* **sntp:** implement SNTP client with 60s initial retry, loopback routing, and rsntp integration ([97b9b14](https://github.com/eaterofpies/trimrouter/commit/97b9b146a882813572a79cddec6a257af5ee41fd))
* support unified 32/64-bit rpi image and dynamic module resolution ([c71c772](https://github.com/eaterofpies/trimrouter/commit/c71c7722517ba6b50dcc9cd60261aa588d36aa05))
* switch to generic kernel and implement dynamic hardware module discovery ([c687c77](https://github.com/eaterofpies/trimrouter/commit/c687c77febf04bb713661a455dd2956346a87c70))
* **system:** support compressed kernel modules (.xz, .gz, .zst) loaded via memory buffer ([2edbc53](https://github.com/eaterofpies/trimrouter/commit/2edbc536d5a5c480754b59e46226b30883ee9350))
* upgrade to Debian 13 Trixie kernel and support dynamic module discovery ([febc605](https://github.com/eaterofpies/trimrouter/commit/febc6054c2808707969d75a6fa1a8cd70a0021f2))


### Bug Fixes

* **build:** set boot flag instead of esp flag on x86_64 boot partition ([0f52fce](https://github.com/eaterofpies/trimrouter/commit/0f52fcee14bf9a101ba51aa1faa9dad7a50d0313))
* **config:** add MAC & CIDR validation, early logging registration, and panic sync ([0035217](https://github.com/eaterofpies/trimrouter/commit/0035217065c796b586e2170a21a0b24c08f32a50))
* **dhcp-client:** add CVE test suite, off-subnet gateway validation, and RFC 2131 renewal intervals ([ad7e4b0](https://github.com/eaterofpies/trimrouter/commit/ad7e4b0606928cf0b6e72785c6f9a7a15937c7c8))
* **dhcp-server:** add CVE test suite, independent conflict holds, and Option 54 filtering ([9aece68](https://github.com/eaterofpies/trimrouter/commit/9aece68a0875fd40c08354cc4be6e36293276d83))
* **dhcp-server:** log socket read error before recreating socket ([371401f](https://github.com/eaterofpies/trimrouter/commit/371401f80097693c25da1c9fe596b5dee36ecc19))
* **dhcp-server:** safely parse netlink MAC address bytes and propagate IPC errors ([1943055](https://github.com/eaterofpies/trimrouter/commit/1943055cff391059fc71a5a2bb7f201d9d2bede6))
* **dhcp-server:** true LeaseTable privacy, typed ServerError, expired lease eviction, deduplicate test helper ([f5d6d85](https://github.com/eaterofpies/trimrouter/commit/f5d6d85378bf40de0dc6d2f10cb6cc487d136096))
* **dhcp-server:** use host iterator to safely log dynamic lease pool without overflow risk ([d30dbe8](https://github.com/eaterofpies/trimrouter/commit/d30dbe84d1b4638ca988a976d840a2b52b9079be))
* **dhcp-server:** use safe mac_from_slice instead of unwrap in neighbor parsing ([3c48948](https://github.com/eaterofpies/trimrouter/commit/3c4894819637c0b824892426ef420d724eeb7b9d))
* **dns-forwarder:** add CVE test suite, port verification, and RFC 2181 TTL semantics ([45ce8ca](https://github.com/eaterofpies/trimrouter/commit/45ce8ca80b5c0a98736e88aedfdb591bbdddee71))
* **dns-forwarder:** reuse single upstream socket for queries and cap maximum pending requests to avoid infinite loops ([b5aa3ca](https://github.com/eaterofpies/trimrouter/commit/b5aa3ca4e4d2a0b57bf7fe1183acf197cc56d1b4))
* **error-handling:** add logging to unhandled I/O operations and avoid silent error discard ([75beb9a](https://github.com/eaterofpies/trimrouter/commit/75beb9aea25cccd4662f43591a45f44cd930ee32))
* **firewall:** add invalid conntrack drop rule and interface name validation ([4d1749b](https://github.com/eaterofpies/trimrouter/commit/4d1749bb11e5b7b99a63ab45cc57635a23bb2406))
* force 0.0.0.0 source IP for WAN DHCP client using raw packet socket ([da62beb](https://github.com/eaterofpies/trimrouter/commit/da62bebed810bc37593b7afe0b29c9be8dcbac8c))
* format log Option values cleanly and update TODO / rust-guidelines ([a53c61c](https://github.com/eaterofpies/trimrouter/commit/a53c61c7572e59ed479f5e4cad6cea9ca881766c))
* **init:** dynamically discover input event devices for ACPI power button ([c8a9889](https://github.com/eaterofpies/trimrouter/commit/c8a9889df87c080d5f52973b99b45cb1728e7f11))
* **init:** handle signal binding and chroot jail errors gracefully without expect ([1f700a9](https://github.com/eaterofpies/trimrouter/commit/1f700a938e7449ed8960334e8c1a2d7e7f628c62))
* **ipc:** add message length limits and overflow-safe supervisor restart backoff ([4d4a456](https://github.com/eaterofpies/trimrouter/commit/4d4a456b5bb8ef13e3afec70bba0644f12fb4e94))
* **kmod:** add non-recursive wildcard matching, recursion depth bounds, and path sanitization ([95c57ae](https://github.com/eaterofpies/trimrouter/commit/95c57ae0f7d0d8c7505cfce6b8957807b42b473a))
* **kmod:** replace CString new unwrap with safe default ([5c28b15](https://github.com/eaterofpies/trimrouter/commit/5c28b155f2ee2b58371aa28232b7556dedf78cfe))
* **lan-manager:** add prefix length bounds and backup collision safety checks ([9da12f7](https://github.com/eaterofpies/trimrouter/commit/9da12f7644fafd3d64d010135698c12cfad26743))
* **lint:** suppress unused_imports warnings in unit test modules under integration test context ([225efb3](https://github.com/eaterofpies/trimrouter/commit/225efb3c2465758426a2f53fb4c029eadd411c6e))
* **logging:** add symlink unlinking on open, rotation, and space reclamation ([9f5bbc1](https://github.com/eaterofpies/trimrouter/commit/9f5bbc1bc1f672fb05add1115fbb58fceb667857))
* **netfilter:** correct conntrack endianness and rewrite integration test using UNIX stream sockets ([e7cd959](https://github.com/eaterofpies/trimrouter/commit/e7cd9595f1a2f5a43e3a5734309223783500402c))
* **packet:** add MAX_RAW_PACKET_PAYLOAD bound and return Result on build error ([a5c1018](https://github.com/eaterofpies/trimrouter/commit/a5c1018e9c047be416d3ac03561255c3e6d63af4))
* **power:** consolidate ACPI power monitor, ensure log sync on shutdown, and add power key event tests ([6d50828](https://github.com/eaterofpies/trimrouter/commit/6d5082811fa01b0daffcfc3ae6c99447014b54f5))
* **sntp:** add CVE test suite, epoch bounds validation, and server IP filtering ([6dcaf0f](https://github.com/eaterofpies/trimrouter/commit/6dcaf0f0bcaa7de717ceafe8fa0e800495fc21df))
* **storage:** add MBR sector overflow protection and consolidate partition 2 device name derivation ([9bdd698](https://github.com/eaterofpies/trimrouter/commit/9bdd69810a5cf85b2450697b4c57c2bbe1656086))
* **supervisor:** add cooperative sleep and suppress benign ESRCH in terminate_worker ([ceca877](https://github.com/eaterofpies/trimrouter/commit/ceca877151508fad2ea85d2fa36f141abaf44434))
* **supervisor:** reset restart backoff attempt counter after sustained uptime ([de90f05](https://github.com/eaterofpies/trimrouter/commit/de90f05df5680b7688ec7c6d5135cc991376cca0))


### Performance Improvements

* **build:** add test-fast profile with parallel codegen and skip lto for fast test builds ([266a75c](https://github.com/eaterofpies/trimrouter/commit/266a75c2d8694830fd31c266c50137d6c4786255))
