# Legacy Java connection captures

Run `go test -run TestCapturedLegacyTraffic -v .` from `relay/router` to replay [the captured bytes](legacy.json). Each pair uses the same test name (`Tester`), address (127.0.0.1) and port (25565). Only the requested hostname changed between `amber.mc.example.test` and `cedar.mc.example.test`. Identical results from different releases are grouped. Each hex string contains all bytes received before the server sent a reply.

| Java client | First join packet | Server-list request |
| --- | --- | --- |
| Alpha 1.2.6, Beta 1.7.3 | Username only | Not sampled |
| Beta 1.8.1, 1.0, 1.1 | Username only | FE |
| 1.2.1 through 1.2.5 | Username, semicolon, hostname and port in one UTF-16BE string | FE |
| 1.3 prerelease, 1.3.1 | Protocol 39, username, hostname, port | FE |
| 1.6.4 | Protocol 78, username, hostname, port | FE 01 FA with MC\|PingHost |

The test used Java 21 and unmodified client JARs from the [Mojang version manifest](https://piston-meta.mojang.com/mc/game/version_manifest_v2.json), checked against their manifest digests. The harness ran the join thread and server-list ping method headlessly with a dummy player and a JVM-local hosts file. No players logged in. The input names were resolved to a loopback test listener. There were 26 join samples and 22 status samples from 13 client builds. A second run entered the two bare names through the multiplayer menu methods in 1.1, 1.2.5 and 1.3, with graphics and world cleanup stubbed. All 12 repeated samples matched.

An independent test supplied a synthetic JNDI DNS answer for `_minecraft._tcp.amber.mc.example.test`. The 1.3 prerelease, 1.3.1 and 1.6.4 all selected the advertised port 30006. The manifest lists the prerelease as `1.3`. There was no separate `1.3.0` client JAR in the manifest.

The shared router can choose a backend from a 1.2.x join. It cannot choose one from FE alone. Pre-SRV clients also need the assigned port for direct connections. Keep the port in the single address shown for these older servers.
