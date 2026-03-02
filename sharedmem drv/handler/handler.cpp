#include "handler.h"

struct Connexion
{
    uintptr_t key;
    uintptr_t allocaddr;
    int pid;
};

bool handler::SetupHooks()
{
    log("Setting up hooks...\n");
    
    HANDLE hproc = NULL;
    instance_module.name2pid(_(L"notepad.exe"), &hproc);

    if (hproc == NULL)
    {
        log("Failed to find process ID\n");
        return false;
    }

    log("Found PID: %d\n", (DWORD)(uintptr_t)(hproc));

    DriverOperation operation = { 0 };
    operation.pid = (DWORD)(uintptr_t)(hproc);

    uintptr_t target_cr3 = instance_dirbase.get_process_cr3(operation);

    if (!target_cr3)
    {
        log("Failed to get CR3\n");
        return false;
    }

    log("Target process CR3: %llx\n", target_cr3);

    PEPROCESS target_process;
    if (!NT_SUCCESS(PsLookupProcessByProcessId(hproc, &target_process)))
    {
        log("Failed to get EPROCESS\n");
        return false;
    }

    log("Obtained EPROCESS: %p\n", target_process);

    PVOID baseaddr = instance_module.GetProcessBaseAddress(target_process);
    log("Process base address: %p\n", baseaddr);

    uintptr_t test_buffer = 0;
	instance_cpy.read_memory(target_cr3, (uint64_t)baseaddr, &test_buffer, sizeof(test_buffer));
	log("Read test buffer: %llx\n", test_buffer);

    PVOID scanner_addr = instance_scanner.UMFindPattern(target_cr3, baseaddr, _("68 69 64 65 6d 65 70"));
    
    Connexion connect = { 0 };
    if (scanner_addr)
    {
        log("Pattern found at address: %p\n", scanner_addr);

        if (!NT_SUCCESS(instance_cpy.read_memory(target_cr3, (uint64_t)scanner_addr, &connect, sizeof(Connexion))))
        {
            log("Failed to read connection structure from target process memory.\n");
            ObDereferenceObject(target_process);
            return false;
        }

        log("Read connection structure: key=%llx, allocaddr=%llx, pid=%d\n",
            connect.key, connect.allocaddr, connect.pid);
    }
    else
    {
        log("Pattern not found in target process.\n");
    }

    ObDereferenceObject(target_process);

    if (!connect.pid)return false;
	//Making communication back to usermode process
	HANDLE user_hproc = (HANDLE)connect.pid;
    PEPROCESS user_process;
    if (!NT_SUCCESS(PsLookupProcessByProcessId(hproc, &user_process)))
    {
        log("Failed to get EPROCESS\n");
        return false;
    }

    uintptr_t user_cr3 = instance_dirbase.get_process_cr3ByPid(connect.pid);

    if (!user_cr3)
    {
        log("Failed to get CR3\n");
        return false;
    }

    log("User process CR3: %llx\n", user_cr3);

	DriverOperation user_operation = { 0 };
    if(!NT_SUCCESS(instance_cpy.read_memory(user_cr3, connect.allocaddr, &user_operation,sizeof(DriverOperation))))
    {
        log("Failed to read DriverOperation from user process memory.\n");
        ObDereferenceObject(user_process);
        return false;
	}

    if (user_operation.user_connected)
    {
        log("User process already connected.\n");
    }

	BYTE driverconnected = 1;
	//write to usermode process memory to signal connection
    if(!NT_SUCCESS(instance_cpy.write_memory(user_cr3, connect.allocaddr + offsetof(DriverOperation, driver_connected), &driverconnected, sizeof(bool))))
    {
		log("Failed to write to user process memory.\n");
        ObDereferenceObject(user_process);
        return false;
	}

	log("Successfully signaled connection to user process.\n");


	//Game instance info

	//get PID of game process
    int process_id = 0;
    if (!NT_SUCCESS(instance_cpy.read_memory(user_cr3, connect.allocaddr + offsetof(DriverOperation, pid), &process_id, sizeof(int))))
    {
		log("Failed to read PID from user process memory.\n");
        ObDereferenceObject(user_process);
        return false;
    }
    if(!process_id)
    {
        log("User process PID is 0.\n");
        ObDereferenceObject(user_process);
        return false;
	}

	log("User process PID: %d\n", process_id);

	//get CR3 of game process
	uint64_t read_cr3 = instance_dirbase.get_process_cr3ByPid(process_id);

	//write to usermode process memory the CR3
	if (!NT_SUCCESS(instance_cpy.write_memory(user_cr3, connect.allocaddr + offsetof(DriverOperation, cr3), &read_cr3, sizeof(uint64_t))))
	{
		log("Failed to write CR3 to user process memory.\n");
        ObDereferenceObject(user_process);
        return false;
    }

	log("Successfully wrote CR3 to user process memory.\n");


    ObDereferenceObject(user_process);

	int last_heart_beat = 0;   
    int heart_beat = 0;
	int old_pid = connect.pid;
    while(run_comm)
    {
        static bool try_reconnect = false;
        if(try_reconnect)
        {
		 connect = { 0 };

            if (!NT_SUCCESS(instance_cpy.read_memory(target_cr3, (uint64_t)scanner_addr, &connect, sizeof(Connexion))))
            {
                log("Failed to read connection structure from target process memory.\n");
               // ObDereferenceObject(target_process);
                continue;
            }

            //log("Read connection structure: key=%llx, allocaddr=%llx, pid=%d\n",
            //    connect.key, connect.allocaddr, connect.pid);

            if (connect.pid == old_pid)continue;
			log("New PID detected: %d\n", connect.pid);
            old_pid = connect.pid;
            if (!NT_SUCCESS(PsLookupProcessByProcessId(hproc, &user_process)))
            {
                log("Failed to get EPROCESS\n");
                break;
            }

            user_cr3 = instance_dirbase.get_process_cr3ByPid(connect.pid);

            if (!user_cr3)
            {
                log("Failed to get CR3\n");
                break;
            }
            process_id = connect.pid;

            log("User process CR3: %llx\n", user_cr3);

            if (!NT_SUCCESS(instance_cpy.read_memory(user_cr3, connect.allocaddr, &user_operation, sizeof(DriverOperation))))
            {
                log("Failed to read DriverOperation from user process memory.\n");
                ObDereferenceObject(user_process);
                continue;
            }

            if (user_operation.user_connected)
            {
                log("User process already connected.\n");
            }

           
            //write to usermode process memory to signal connection
            if (!NT_SUCCESS(instance_cpy.write_memory(user_cr3, connect.allocaddr + offsetof(DriverOperation, driver_connected), &driverconnected, sizeof(bool))))
            {
                log("Failed to write to user process memory.\n");
                ObDereferenceObject(user_process);
                break;
            }

            log("Successfully signaled connection to user process.\n");


            //Game instance info

            //get PID of game process
        
            if (!NT_SUCCESS(instance_cpy.read_memory(user_cr3, connect.allocaddr + offsetof(DriverOperation, pid), &process_id, sizeof(int))))
            {
                log("Failed to read PID from user process memory.\n");
                ObDereferenceObject(user_process);
                break;
            }
            if (!process_id)
            {
                log("User process PID is 0.\n");
                ObDereferenceObject(user_process);
                break;
            }

            log("User process PID: %d\n", process_id);

            //get CR3 of game process
             read_cr3 = instance_dirbase.get_process_cr3ByPid(process_id);

            //write to usermode process memory the CR3
            if (!NT_SUCCESS(instance_cpy.write_memory(user_cr3, connect.allocaddr + offsetof(DriverOperation, cr3), &read_cr3, sizeof(uint64_t))))
            {
                log("Failed to write CR3 to user process memory.\n");
                ObDereferenceObject(user_process);
                break;
            }

            log("Successfully wrote CR3 to user process memory.\n");


            ObDereferenceObject(user_process);

			try_reconnect = false;

        }
      
        //cela evite bsod et dautre problem peut etre utilisé pour refaire une tentative de connection 
        if (!NT_SUCCESS(instance_cpy.read_memory(user_cr3, connect.allocaddr + offsetof(DriverOperation, HeartBeat), &heart_beat, sizeof(int))))
        {
			log("Failed to read HeartBeat from user process memory.\n");
           
            try_reconnect = true;
			//a la place on peut refaire une tentative de connection
            //break;
           // continue;
        }
        
		//on accept un delay de 1999999 avant couper la connection
      /*  if (heart_beat + 1999999 < last_heart_beat)
        {
            log("Heartbeat timeout. Disconnecting.\n");
            break;
        }w
		last_heart_beat++;*/


		if (!read_cr3)continue;

		bool read_request = false;
        if (!NT_SUCCESS(instance_cpy.read_memory(user_cr3, connect.allocaddr + offsetof(DriverOperation, read_operation), &read_request, sizeof(bool))))
        {
            //log("Failed to read read_request from user process memory.\n");
            continue;
        }

        if (read_request)
        {


            uint64_t va = 0;
            if (!NT_SUCCESS(instance_cpy.read_memory(user_cr3, connect.allocaddr + offsetof(DriverOperation, address), &va, sizeof(uint64_t))))
            {
                //log("Failed to read va address from user process memory.\n");
                continue;
            }


			size_t Readsize = 0;
            if (!NT_SUCCESS(instance_cpy.read_memory(user_cr3, connect.allocaddr + offsetof(DriverOperation, size), &Readsize, sizeof(size_t))))
            {
                //log("Failed to read size from user process memory.\n");
                continue;
			}

            if (va == 0 || Readsize == 0)
                continue;

			//log("Read request for VA: %llx\n", va);

            uint64_t Readbuffer = 0;
            if (!NT_SUCCESS(instance_cpy.read_memory(read_cr3, va, &Readbuffer, Readsize)))
            {
                //log("Failed to read buffer address from user process memory.\n");
                continue;
            }

           // log("Read value at VA %llx: %llx\n", va, buffer);

            if (!NT_SUCCESS(instance_cpy.write_memory(user_cr3, connect.allocaddr + offsetof(DriverOperation, buffer), &Readbuffer, Readsize)))
            {
               // log("Failed to read buffer address from user process memory.\n");
                continue;
            }


        }
	}
    
    return true;
}
