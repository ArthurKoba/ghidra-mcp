package com.xebyte.headless;

import ghidra.GhidraApplicationLayout;
import ghidra.framework.Application;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.Program;
import org.junit.BeforeClass;
import org.junit.Test;

import java.io.File;
import java.util.List;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

/** Opt-in test of the actual pinned EDK II archives after native resolution
 * into IA32/X64 program type managers. Archive-local pointer sizes are not
 * evidence of the final ABI; never apply raw archive field offsets. */
public class FirmwareUefiAbiTest {
    @BeforeClass public static void initialize() throws Exception {
        assumeTrue("1".equals(System.getenv("FIRMWARE_UTILS_FIXTURE")));
        String install = System.getenv("GHIDRA_INSTALL_DIR");
        assertNotNull(install);
        if (!Application.isInitialized()) {
            var configuration = new HeadlessGhidraApplicationConfiguration();
            configuration.setInitializeLogging(false);
            Application.initializeApplication(new GhidraApplicationLayout(new File(install)), configuration);
        }
    }

    private static DataType unwrap(DataType t) {
        while (t instanceof TypeDef alias) t = alias.getBaseDataType();
        return t;
    }

    private static DataType resolve(Program p, FileDataTypeManager archive, String path) {
        DataType source = archive.getDataType(path);
        assertNotNull(path, source);
        DataType result = p.getDataTypeManager().resolve(source, DataTypeConflictHandler.KEEP_HANDLER);
        assertEquals(path, result.getPathName());
        return result;
    }

    private static void pointer(DataType type, int size, int depth, String target) {
        DataType current = type;
        for (int i = 0; i < depth; i++) {
            assertEquals(size, current.getLength());
            assertTrue(current.getPathName(), unwrap(current) instanceof Pointer);
            current = ((Pointer) unwrap(current)).getDataType();
        }
        assertEquals(target, current.getName());
    }

    private static DataTypeComponent field(Structure s, String name, int offset, int size) {
        var fields = java.util.Arrays.stream(s.getDefinedComponents())
            .filter(c -> name.equals(c.getFieldName())).toList();
        assertEquals(s.getName() + "." + name, 1, fields.size());
        var result = fields.getFirst();
        assertEquals(name, offset, result.getOffset());
        assertEquals(name, size, result.getLength());
        return result;
    }

    private static void check(String arch, int size) throws Exception {
        String language = size == 4 ? "x86:LE:32:default" : "x86:LE:64:default";
        var builder = new ProgramBuilder("uefi-abi-contract", language, "windows", null);
        Program p = builder.getProgram();
        int tx = p.startTransaction("Resolve native UEFI ABI fixture");
        try (var archive = FileDataTypeManager.openFileArchive(
                Application.getModuleDataFile("ghidra-firmware-utils", "uefi_" + arch + ".gdt"), false)) {
            assertEquals(size, p.getDefaultPointerSize());
            assertEquals(size, p.getDataTypeManager().getDataOrganization().getPointerSize());
            String convention = size == 4 ? "__cdecl" : "__fastcall";
            assertNotNull(p.getCompilerSpec().getCallingConvention(convention));
            // The archive declares unknown calling conventions; the target
            // compiler's default is not an authoritative EFIAPI selection.
            assertEquals(size == 4 ? "__stdcall" : "__fastcall",
                p.getCompilerSpec().getDefaultCallingConvention().getName());

            var system = (Structure) unwrap(resolve(p, archive, "/UefiSpec.h/EFI_SYSTEM_TABLE"));
            var boot = (Structure) unwrap(resolve(p, archive, "/UefiSpec.h/EFI_BOOT_SERVICES"));
            var runtime = (Structure) unwrap(resolve(p, archive, "/UefiSpec.h/EFI_RUNTIME_SERVICES"));
            var pei = (Structure) unwrap(resolve(p, archive, "/PiPeiCis.h/EFI_PEI_SERVICES"));
            var descriptor = (Structure) unwrap(resolve(p, archive, "/PiPeiCis.h/EFI_PEI_PPI_DESCRIPTOR"));
            assertEquals(size == 4 ? 72 : 120, system.getLength());
            assertEquals(size == 4 ? 200 : 376, boot.getLength());
            assertEquals(size == 4 ? 80 : 136, runtime.getLength());
            assertEquals(size == 4 ? 136 : 248, pei.getLength());
            assertEquals(3 * size, descriptor.getLength());
            pointer(field(system, "RuntimeServices", size == 4 ? 56 : 88, size).getDataType(),
                size, 1, "EFI_RUNTIME_SERVICES");
            pointer(field(system, "BootServices", size == 4 ? 60 : 96, size).getDataType(),
                size, 1, "EFI_BOOT_SERVICES");
            field(descriptor, "Flags", 0, size);
            pointer(field(descriptor, "Guid", size, size).getDataType(), size, 1, "EFI_GUID");
            pointer(field(descriptor, "Ppi", 2 * size, size).getDataType(), size, 1, "void");
            assertEquals(16, resolve(p, archive, "/UefiBaseType.h/EFI_GUID").getLength());

            var install = field(pei, "InstallPpi", 24, size).getDataType();
            var locate = field(pei, "LocatePpi", 24 + 2 * size, size).getDataType();
            assertTrue(unwrap(install) instanceof Pointer);
            assertTrue(unwrap(locate) instanceof Pointer);
            var installFn = (FunctionDefinition) unwrap(((Pointer) unwrap(install)).getDataType());
            var locateFn = (FunctionDefinition) unwrap(((Pointer) unwrap(locate)).getDataType());
            assertEquals("EFI_PEI_INSTALL_PPI", installFn.getName());
            assertEquals("EFI_PEI_LOCATE_PPI", locateFn.getName());
            assertEquals(2, installFn.getArguments().length);
            assertEquals(5, locateFn.getArguments().length);
            pointer(installFn.getArguments()[1].getDataType(), size, 1, "EFI_PEI_PPI_DESCRIPTOR");
            pointer(locateFn.getArguments()[0].getDataType(), size, 2, "EFI_PEI_SERVICES");
            pointer(locateFn.getArguments()[1].getDataType(), size, 1, "EFI_GUID");

            var peim = (FunctionDefinition) resolve(p, archive, "/PiPeiCis.h/functions/EFI_PEIM_ENTRY_POINT2");
            var dxe = (FunctionDefinition) resolve(p, archive, "/UefiSpec.h/functions/EFI_IMAGE_ENTRY_POINT");
            assertEquals("unknown", peim.getCallingConventionName());
            assertEquals("unknown", dxe.getCallingConventionName());
            for (var entry : List.of(peim, dxe)) {
                assertEquals(2, entry.getArguments().length);
                assertEquals(size, entry.getReturnType().getLength());
                assertEquals(size, entry.getArguments()[0].getDataType().getLength());
                assertFalse(entry.hasVarArgs());
            }
            assertEquals("EFI_PEI_FILE_HANDLE", peim.getArguments()[0].getDataType().getName());
            pointer(peim.getArguments()[1].getDataType(), size, 2, "EFI_PEI_SERVICES");
            assertEquals("EFI_HANDLE", dxe.getArguments()[0].getDataType().getName());
            pointer(dxe.getArguments()[1].getDataType(), size, 1, "EFI_SYSTEM_TABLE");
        } finally {
            p.endTransaction(tx, false);
            builder.dispose();
        }
    }

    @Test public void actualIa32ArchiveResolvesPeimAndDxeAbi() throws Exception { check("ia32", 4); }
    @Test public void actualX64ArchiveResolvesPeimAndDxeAbi() throws Exception { check("x64", 8); }
}
