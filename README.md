# sharedmem drv
I developed this driver with the goal of achieving a communication channel that is completely invisible to EDRs. It includes several functions to read and write process memory without relying on MmCopyMemory or similar APIs this avoids using functions like KeStackAttachProcess that can be hooked.
The communication works by leveraging the .data section of a target process: a magic key is written into it, allowing the driver to identify the PID and the usermode allocation all while routing through a legitimate process. The example uses Notepad, but any process can be used.
The communication is slow by design I'd recommend switching to an MDL-based approach for significantly better performance and synchronization.
The project is unfinished and will likely not work on Windows 11, as the decryption routine used to retrieve the CR3 differs on that version.
This was a fun few-hours project that I really enjoyed building.
