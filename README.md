# MANTIS Tracer

[![License: MIT](https://img.shields.io/badge/license-MIT-2ea44f)](LICENSE)
[![Platform: Windows x64](https://img.shields.io/badge/platform-Windows_x64-0078d4)](#requirements)
[![Part of: MANTIS](https://img.shields.io/badge/part_of-MANTIS-8250df)](https://github.com/netgroup/mantis-framework)

The MANTIS Tracer is a Windows kernel driver that follows a malware execution and logs the network sockets it opens and closes, even when the malware injects code into legitimate processes.

It is part of [MANTIS](https://github.com/netgroup/mantis-framework), a set of tools for generating network traffic datasets from malware samples, reliably and automatically.

![Good and malicious processes share one network port. MANTIS separates the packets sent by the malware.](assets/tracer.svg)

> [!TIP]
> **Want to analyze many samples?** The [MANTIS Scaler](https://github.com/netgroup/mantis-scaler) runs the Tracer on a pool of virtual machines and extracts the malware's packets for you.

[How it works](#how-it-works) · [Build](#build) · [Install](#install) · [Use](#use) · [Log format](#log-format) · [Limitations](#limitations)

## How it works

1. The **Launcher** starts a program suspended, asks the driver to track it, and then lets it run.
2. The **driver** also tracks the processes it creates, and the processes and threads it could inject code into. It detects the latter when a tracked process obtains a handle with the access rights that injection needs.
3. When a tracked process opens or closes a socket, the driver writes a line to a log file.

The Tracer does not save packets. Capture the traffic separately, for example with `tcpdump` on the gateway, then use the ports and times in the log to find the malware's packets. The Scaler automates both steps.

| Folder | Content |
| --- | --- |
| `Win-MalTraces` | The kernel driver |
| `Launcher` | Starts a program and tracks it from its first instruction |
| `TestingClient` | Sends commands to the driver, such as `stop` |

## Requirements

- **To build:** Visual Studio 2022 with the C++ desktop tools and the Windows Driver Kit (WDK). Follow [Microsoft's instructions](https://learn.microsoft.com/en-us/windows-hardware/drivers/develop/building-a-windows-driver).
- **To run:** a dedicated 64-bit Windows virtual machine, with a snapshot to restore after each run, and administrator rights.

## Build

Open `WIN-MalwareTraces-2.sln` in Visual Studio, select **Debug** and **x64**, and build the solution. You need these files:

| File | Folder |
| --- | --- |
| `Win-MalTraces.sys` | `x64\Debug` |
| `Launcher.exe` | `x64\Release` |
| `TestingClient.exe` | `x64\Release` |

The solution builds the two programs in Release mode even when Debug is selected.

## Install

Run these commands in the virtual machine, in a Command Prompt opened as administrator.

1. Allow Windows to load test-signed drivers, then restart. Secure Boot must be off. See [Microsoft's instructions](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/the-testsigning-boot-configuration-option).

   ```bat
   bcdedit /set testsigning on
   shutdown /r /t 0
   ```

2. Create the folder for the log. The driver does not start without it.

   ```bat
   mkdir C:\MalwareTraces
   ```

3. Copy the three files to the virtual machine, for example to `C:\Tracer`, and register the driver.

   ```bat
   sc.exe create Mantis binPath= C:\Tracer\Win-MalTraces.sys type= kernel
   ```

**Using the Scaler?** Keep the service name `Mantis`, which its agent expects. The agent also reads the log from `C:\Mantis\Workspace`, so change `FILEPATH` and `DIRPATH` in [`NetworkFiltering.h`](Win-MalTraces/NetworkFiltering.h) before building, and create that folder instead.

## Use

1. Start the driver:

   ```bat
   sc.exe start Mantis
   ```

2. Launch the program to track, with its full path:

   ```bat
   C:\Tracer\Launcher.exe -1 C:\Windows\System32\curl.exe -4 http://example.com
   ```

   Check that the output contains `Start success!`. If it says `Start failed`, the program still runs but is not tracked.

3. When you have finished, stop the tracking and the driver:

   ```bat
   C:\Tracer\TestingClient.exe stop
   sc.exe stop Mantis
   ```

4. Read the log in `C:\MalwareTraces\logs.txt`. Copy it before the next run, because the driver overwrites it every time it starts.

The Launcher takes these arguments:

```text
Launcher.exe <parent_pid> <path> [arguments]
```

`parent_pid` is the process that will appear as the program's parent. Use `-1` for the Launcher itself. If you choose another process, the Tracer tracks that one too.

## Log format

The log is a CSV file without a header. Each line is a socket event:

```text
134129448000000000,OPEN,4312,5120,6,49732
134129448021500000,CLOSE,4312,5120,6,49732
```

| Column | Meaning |
| --- | --- |
| 1 | Time, in units of 100 nanoseconds since January 1, 1601 (UTC) |
| 2 | Event: `OPEN` or `CLOSE` |
| 3 | ID of the process that opened the socket |
| 4 | ID of the thread that opened the socket |
| 5 | Protocol: `6` for TCP, `17` for UDP |
| 6 | Local port |

To convert the time to a Unix timestamp in seconds, subtract `116444736000000000` and divide by `10000000`.

## Limitations

- Only IPv4 sockets are logged.
- Sockets that a legitimate process opened before the malware reached it are not logged. Those it opens afterwards are all logged, including its own.
- Windows normally sends DNS queries from a system service, so they are not attributed to the malware. Disable the DNS Client service in the virtual machine to make each program send its own.
- Tracking does not continue after a restart.

## Paper and citation

MANTIS is described in a manuscript that is not public yet. The [main repository](https://github.com/netgroup/mantis-framework#paper-and-citation) has the citation and will have the link.

## Contributors

MANTIS is developed at the CNIT NAM Lab and the University of Rome Tor Vergata.

- Lorenzo Bracciale ([@lorenzobracciale](https://github.com/lorenzobracciale))
- Giulio Sidoretti ([@giulio-sido](https://github.com/giulio-sido))
- Marco Calavaro ([@IlConteCvma](https://github.com/IlConteCvma))
- Eugenio Di Gaetano ([@EugenioDiGaetano](https://github.com/EugenioDiGaetano))
- Andrea Mayer ([@skorpion17](https://github.com/skorpion17))
- Stefano Salsano ([@StefanoSalsano](https://github.com/StefanoSalsano))
- Giuseppe Bianchi
- Pierpaolo Loreti ([@pierpaolo-loreti](https://github.com/pierpaolo-loreti))

## License

The Tracer is released under the [MIT License](LICENSE). It includes code from [WFPStarterKit](https://github.com/JaredWright/WFPStarterKit) and [WinSockRaw](https://github.com/Angelomirabella/WinSockRaw), also under the MIT License. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
