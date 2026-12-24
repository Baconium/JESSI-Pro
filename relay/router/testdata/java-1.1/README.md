# Java 1.1 routing test

**Result** — The 1.1 server received no destination hostname in the tested sessions. A shared TCP listener cannot use these messages to distinguish the requested JESSI server. Keep an explicit per-server port for this version.

## Method

The [Mojang client manifest](https://piston-meta.mojang.com/mc/game/version_manifest_v2.json) lists a client for 1.1 and omits the server. The server came from the [BetaCraft release archive](https://files.betacraft.uk/server-archive/release/1.1/). Both JARs matched the [historical checksum list](https://apocalyptech.com/games/minecraft/).

| Component | SHA-1 |
|---|---|
| Minecraft Java 1.1 client | `f690d4136b0026d452163538495b9b0e8513d718` |
| Minecraft Java 1.1 server | `3dbadea4e8a0923ac5fde9f4b9e98a244ea2589a` |

The test ran on Java 21. A headless harness invoked the 1.1 client's multiplayer menu and network code, with a synthetic player named `Tester`. It supplied a minimal world/display adapter and drove player ticks without rendering the game. The vanilla 1.1 server ran in offline mode on loopback in a disposable world. No Minecraft accounts, external authentication, player traffic, or public game servers were involved.

The listener accepted each connection at `127.0.0.1:25565` and forwarded the application stream unchanged to the same local server at `127.0.0.1:25566`. Three hostnames were mapped to loopback in the test JVM's private hosts file. The fourth comparison used the literal IP. All five logins were confirmed in the server log, including echoed chat and a clean quit. Each comparison run drove 200 player ticks, including movement, turning, chat, and an arm swing. The shorter warmup ran 120 ticks without scripted movement.

## Packet accounting

| Run | Entered address | Serverbound packets | Bytes |
|---|---|---:|---:|
| Warmup | amber.mc.example.test | 132 | 704 |
| Amber | amber.mc.example.test | 216 | 2,716 |
| Cedar | cedar.mc.example.test | 216 | 2,756 |
| Willow | willow.example.invalid | 216 | 2,756 |
| Literal | 127.0.0.1 | 216 | 2,756 |
| Four independent status connections | One per comparison address | 4 | 4 |
| **Total** | | **1,000** | **11,692** |

The [packet log](serverbound.csv) has one row per Minecraft application packet. The `destination_entered_in_test` column is a label supplied by the harness. Only `packet_hex` and `decoded_fields` represent client data. Offsets are zero-based within a connection. Times are measured in milliseconds at the forwarding listener when the end of a packet arrived. Multiple packets can arrive together. TCP headers, acknowledgments, DNS queries and server-to-client replies are outside this log.

The original 1.1 server packet reader decoded the complete serverbound streams offline. Each packet boundary and ID was checked. Concatenating the packet bytes in order reproduced every stream with zero bytes left over.

- Each login began with the same 15-byte handshake and 37-byte login request. The first carried the username. The second carried protocol 23, username, an empty level type, and zero-valued world fields.
- The remaining packets were 661 ground-state updates, 204 position updates, 60 position-and-look updates, 46 keep-alive replies, five chat messages, five animations and five disconnects. Positions, entity IDs and keep-alive values varied normally between sessions.
- Every server-list ping contained only `FE`.

This establishes the behavior of these vanilla 1.1 offline sessions. Online authentication, mods and optional actions outside the test were not exercised. A game router must know the destination before forwarding the login to a world.
