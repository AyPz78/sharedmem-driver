#include "../includes.h"


HANDLE g_thread = NULL;
VOID ThreadFunc(PVOID ctx)
{
	UNREFERENCED_PARAMETER(ctx);
	//PETHREAD current = PsGetCurrentThread();
	//// Offset ThreadListEntry in ETHREAD for each Windows version
	//PLIST_ENTRY thread_list = (PLIST_ENTRY)((PBYTE)current + 0x4e8); // Win10 22H2 
	//RemoveEntryList(thread_list);
	//thread_list->Flink = thread_list;
	//thread_list->Blink = thread_list;
	instance_handler.SetupHooks();
	PsTerminateSystemThread(STATUS_SUCCESS);
}


NTSTATUS FakeEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath) {
	UNREFERENCED_PARAMETER(DriverObject);
	UNREFERENCED_PARAMETER(RegistryPath);

	

	return STATUS_SUCCESS;
}



void DriverUnload(PDRIVER_OBJECT DriverObject) {
	UNREFERENCED_PARAMETER(DriverObject);

	if (g_thread) ZwClose(g_thread);

}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath) {
	UNREFERENCED_PARAMETER(RegistryPath);
	SPOOF_FUNC;
	//FakeEntry(DriverObject, RegistryPath);

	DriverObject->DriverUnload = DriverUnload;
	instance_cpy.init_identity_map();
	PsCreateSystemThread(&g_thread, 0, NULL, NULL, NULL, ThreadFunc, NULL);


	return STATUS_SUCCESS;
}
