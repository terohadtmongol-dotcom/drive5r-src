#include "mouse.h"

MOUSE_OBJECT mouse;

NTSTATUS MouseMovement::mousecallback(PMOUSE_OBJECT mouse_obj)
{
    UNICODE_STRING mouclass;
    RtlInitUnicodeString(&mouclass, E(L"\\Driver\\MouClass"));

    PDRIVER_OBJECT mouclass_obj = NULL;
    NTSTATUS status = ObReferenceObjectByName(&mouclass, OBJ_CASE_INSENSITIVE, NULL, 0, *IoDriverObjectType, KernelMode, NULL, (PVOID*)&mouclass_obj);

    UNICODE_STRING mouhid;
    RtlInitUnicodeString(&mouhid, E(L"\\Driver\\MouHID"));

    PDRIVER_OBJECT mouhid_obj = NULL;
    status = ObReferenceObjectByName(&mouhid, OBJ_CASE_INSENSITIVE, NULL, 0, *IoDriverObjectType, KernelMode, NULL, (PVOID*)&mouhid_obj);

    PDEVICE_OBJECT mouhid_deviceobj = mouhid_obj->DeviceObject;

    while (mouhid_deviceobj && !mouse_obj->service_callback)
    {
        PDEVICE_OBJECT mouclass_deviceobj = mouclass_obj->DeviceObject;
        while (mouclass_deviceobj && !mouse_obj->service_callback)
        {
            if (!mouclass_deviceobj->NextDevice && !mouse_obj->mouse_device)
            {
                mouse_obj->mouse_device = mouclass_deviceobj;
            }

            PULONG_PTR deviceobj_extension = (PULONG_PTR)mouhid_deviceobj->DeviceExtension;
            ULONG_PTR deviceobj_ext_size = ((ULONG_PTR)mouhid_deviceobj->DeviceObjectExtension - (ULONG_PTR)mouhid_deviceobj->DeviceExtension) / 4;

            for (ULONG_PTR i = 0; i < deviceobj_ext_size; i++)
            {
                if (deviceobj_extension[i] == (ULONG_PTR)mouclass_deviceobj && deviceobj_extension[i + 1] > (ULONG_PTR)mouclass_obj)
                {
                    mouse_obj->service_callback = (MouseClassServiceCallback)(deviceobj_extension[i + 1]);
                    break;
                }
            }
            mouclass_deviceobj = mouclass_deviceobj->NextDevice;
        }
        mouhid_deviceobj = mouhid_deviceobj->AttachedDevice;
    }

    if (!mouse_obj->mouse_device)
    {
        PDEVICE_OBJECT target_device_object = mouclass_obj->DeviceObject;
        while (target_device_object)
        {
            if (!target_device_object->NextDevice)
            {
                mouse_obj->mouse_device = target_device_object;
                break;
            }
            target_device_object = target_device_object->NextDevice;
        }
    }

    ObDereferenceObject(mouclass_obj);
    ObDereferenceObject(mouhid_obj);

    return status;
}

NTSTATUS MouseMovement::SetCursorPos(MouseMovementStruct x)
{
    if (!mouse.service_callback || !mouse.mouse_device)
    {
        MouseMovement::mousecallback(&mouse);
    }

    MOUSE_INPUT_DATA input;
    KIRQL irql{ 0 };
    input.LastX         = x->x;
    input.LastY         = x->y;
    input.ButtonFlags   = x->button_flags;

    ULONG ret;
    KeRaiseIrql(DISPATCH_LEVEL, &irql);
    mouse.service_callback(mouse.mouse_device, &input, (PMOUSE_INPUT_DATA)&input + 1, &ret);
    KeLowerIrql(irql);

    return STATUS_SUCCESS;

}
