# Malware-driver
Repository for Windows Kernel driver of Mantis Framework and tools to iteract with it

## Repository description
- The folder `Launcher` contains code for the Laucher application 
- The folder `TestingClient` contains code for directly interact with driver
- The folder `Win-MalTraces` contains the effective code of the driver

## How to build
In order to build the Kernel Driver, Visual Studio must be properly configured in accordance with the instructions provided in the following [Link](https://learn.microsoft.com/en-us/windows-hardware/drivers/develop/building-a-windows-driver).


## How to install and execute driver
(Automatically done via malware-tracer-agent)

Manually:

<sup><sub>The driver is not signed, the testing machine need to be set in test mode following [Link](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/installing-an-unsigned-driver-during-development-and-test).</sub></sup>

Run as Administartor a shell in the directory with the driver `.sys` file and run:
- For install
  ```sh
  sc create [service name] binPath= [path to your .sys file] type= kernel
  ```
- For start
  ```sh
  sc start [service name]
  ```
- For stop
  ```sh
  sc stop [service name]
  ```

  
