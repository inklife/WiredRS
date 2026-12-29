# WiredRS

WiredRS is a small Windows helper for wired IPv6 networks that use SLAAC over an IPv6 bridge.

Some Windows installations send the initial three Router Solicitations while a router is still rebooting, then stop requesting Router Advertisements. WiredRS waits for the wired interface to become usable and a fresh DHCPv4 lease to be observed, then sends a standard ICMPv6 Router Solicitation without restarting the adapter or changing IPv4, DNS, WLAN, or router settings.

## Build

This project targets Windows 10/11 x64, MSVC, and an existing Npcap installation with ordinary-user packet access.

1. Edit the configuration constants near the top of `WiredRS.cpp`.
2. Set the target interface GUID, MAC address, Npcap device path, and event-name suffix for the adapter you want to monitor.
3. Open an x64 Native Tools Command Prompt for Visual Studio.
4. Build with

```bat
cl /nologo /O2 /MT /W4 /std:c++17 /utf-8 /EHsc /DUNICODE /D_UNICODE WiredRS.cpp ^
  /link /SUBSYSTEM:WINDOWS /DYNAMICBASE /NXCOMPAT
```

Npcap provides `wpcap.dll` in `%SystemRoot%\System32\Npcap`. The program loads it only when it needs to send a solicitation.

## Run

Run `WiredRS.exe` without arguments. It stays in the background and writes `WiredRS.log` next to the executable.

```powershell
WiredRS.exe --self-test
WiredRS.exe --check
WiredRS.exe --status
WiredRS.exe --stop
```

Use a per-user Startup shortcut or another local process manager if it should run after sign-in. The program does not require administrator rights when Npcap is installed with ordinary-user packet access.

## Recovery policy

- Listen for IP interface, address, and route changes through Windows IP Helper notifications.
- Confirm the physical Ethernet interface and its link-local IPv6 address.
- Read the current DHCP lease timestamp for the selected adapter.
- Ignore a cached lease from before the current link episode.
- After a fresh lease is observed, wait five seconds and check for a global IPv6 address and default route.
- Send one Router Solicitation when the IPv6 route is still missing.
- Retry after 10, 20, and 40 seconds, with a 90-second link fallback.
- Stop immediately after a usable IPv6 address and default route appear.
- Never restart the adapter or alter system networking configuration.

The source contains an offline state-machine self-test. It does not transmit packets.

## Configuration

The checked-in source intentionally contains placeholder values. Do not publish a real hardware address or interface GUID in a repository. The Npcap device path must use the same interface GUID as the selected adapter.

## License

MIT. See [LICENSE](LICENSE).
