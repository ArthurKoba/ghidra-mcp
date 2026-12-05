// Headless registration and resource smoke for the pinned firmware extension.
import firmware.common.UUIDUtils;
import ghidra.app.script.GhidraScript;
import ghidra.app.script.GhidraScriptUtil;
import ghidra.app.util.opinion.Loader;
import ghidra.formats.gfilesystem.factory.FileSystemFactoryMgr;
import ghidra.framework.Application;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.FileDataTypeManager;
import ghidra.util.classfinder.ClassSearcher;
import util.JNILibraryLoader;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

public class FirmwareUtilsSmoke extends GhidraScript {
    private void require(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }

    @Override
    public void run() throws Exception {
        List<String> fileSystems = FileSystemFactoryMgr.getInstance().getAllFilesystemNames();
        for (String name : List.of("Intel Flash Descriptor", "UEFI Firmware Volume",
                "Coreboot File System", "Flash Map", "PCI Option ROM")) {
            require(fileSystems.contains(name), "Missing filesystem: " + name);
        }
        require(ClassSearcher.getInstances(Loader.class).stream().anyMatch(
                loader -> loader.getClass().getName().equals("firmware.uefi_te.TELoader")),
                "TE loader not registered");
        require(UUIDUtils.dbContains(UUID.fromString("00000000-0000-0000-0000-000000000000")),
                "GUID database not loaded");
        JNILibraryLoader.loadLibrary("efidecompress");
        require(GhidraScriptUtil.findScriptByName("UEFIHelper.java") != null,
                "UEFIHelper not discoverable");
        for (String arch : List.of("ia32", "x64", "arm", "aarch64")) {
            var file = Application.getModuleDataFile("ghidra-firmware-utils", "uefi_" + arch + ".gdt");
            FileDataTypeManager archive = FileDataTypeManager.openFileArchive(file, false);
            try {
                List<DataType> types = new ArrayList<>();
                archive.findDataTypes("EFI_SYSTEM_TABLE", types);
                require(!types.isEmpty(), "Missing EFI_SYSTEM_TABLE in " + arch);
            } finally {
                archive.close();
            }
        }
        println("FIRMWARE_UTILS_SMOKE_PASS");
    }
}
