package com.xebyte.core;

import ghidra.base.project.GhidraProject;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.listing.Program;
import org.junit.BeforeClass;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import static org.junit.Assert.*;

public class FirmwareGuidRelationsTest {
    @Rule public TemporaryFolder temp = new TemporaryFolder();
    private static final String SCOPE = "c".repeat(64);
    private static final String GUID = "78 56 34 12 34 12 34 12 12 34 12 34 56 78 9a bc";

    @BeforeClass
    public static void initialize() throws Exception {
        DirectCallRecoveryTest.initializeGhidra();
    }

    private void saveFixture(GhidraProject project, String name, String sha) throws Exception {
        ProgramBuilder builder = new ProgramBuilder(name, ProgramBuilder._X64, "gcc", null);
        try {
            Program p = builder.getProgram();
            builder.createMemory(".data", "0x1000", 0x100);
            builder.setBytes("0x1000", GUID);
            builder.setBytes("0x1020", GUID); // untyped bytes never count
            builder.applyDataType("0x1000", new StructureDataType("EFI_GUID", 16));
            builder.withTransaction(() -> p.setExecutableSHA256(sha));
            project.getRootFolder().createFile(name, p, ghidra.util.task.TaskMonitor.DUMMY);
        } finally {
            builder.dispose();
        }
    }

    @Test
    public void candidateMatchesAreNativePersistedAndNotCallEdges() throws Exception {
        String root = temp.getRoot().getAbsolutePath();
        GhidraProject project = GhidraProject.createProject(root, "guid-fixture", false);
        project.setDeleteOnClose(false);
        try {
            saveFixture(project, "a.efi", "a".repeat(64));
            saveFixture(project, "b.efi", "b".repeat(64));
        } finally {
            project.close();
        }
        project = GhidraProject.openProject(root, "guid-fixture");
        String digest;
        try {
            Program source = project.openProgram("/", "a.efi", false);
            Program target = project.openProgram("/", "b.efi", false);
            var inventory = FirmwareGuidRelations.collect(source, SCOPE);
            assertEquals(true, inventory.get("complete"));
            assertTrue(inventory.toString(), inventory.toString().contains("12345678-1234-1234-1234-123456789abc"));
            var preview = FirmwareGuidRelations.link(source, target, SCOPE, true);
            assertEquals(1, preview.get("relation_count"));
            assertEquals(0, FirmwareGuidRelations.read(source, "/b.efi", SCOPE).get("relation_count"));
            var threading = new com.xebyte.headless.DirectThreadingStrategy();
            var written = threading.executeWrite(source, "fixture GUID links",
                    () -> FirmwareGuidRelations.link(source, target, SCOPE, false));
            assertEquals(1, written.get("relation_count"));
            assertEquals(0, written.get("resolved_calls"));
            assertEquals("candidate_guid_match", written.get("kind"));
            digest = (String) written.get("relation_sha256");
            var repeated = threading.executeWrite(source, "fixture idempotence",
                    () -> FirmwareGuidRelations.link(source, target, SCOPE, false));
            assertEquals(false, repeated.get("changed"));
            project.save(source);
        } finally {
            project.close();
        }
        project = GhidraProject.openProject(root, "guid-fixture");
        try {
            Program source = project.openProgram("/", "a.efi", false);
            var reopened = FirmwareGuidRelations.read(source, "/b.efi", SCOPE);
            assertEquals(1, reopened.get("relation_count"));
            assertEquals(digest, reopened.get("relation_sha256"));
            assertEquals(false, reopened.get("target_currently_verified"));
            assertEquals(0, FirmwareGuidRelations.read(source, "/b.efi", "d".repeat(64)).get("relation_count"));
            assertEquals(0, source.getReferenceManager().getReferencesFrom(source.getAddressFactory().getAddress("0x1000")).length);
            assertThrows(IllegalArgumentException.class,()->FirmwareGuidRelations.removeRelation(
                source,"/b.efi",SCOPE,false,"wrong",0,0));
            var tx=new com.xebyte.headless.DirectThreadingStrategy();
            var removed=tx.executeWrite(source,"remove one candidate",()->FirmwareGuidRelations.removeRelation(
                source,"/b.efi",SCOPE,false,digest,0,0));
            assertEquals(true,removed.get("automatic_recomputation_may_restore"));
            assertEquals(0,FirmwareGuidRelations.read(source,"/b.efi",SCOPE).get("relation_count"));
            project.save(source);
        } finally {
            project.close();
        }
        project=GhidraProject.openProject(root,"guid-fixture");
        try {
            Program source=project.openProgram("/","a.efi",false);
            assertEquals(0,FirmwareGuidRelations.read(source,"/b.efi",SCOPE).get("relation_count"));
            assertEquals(1,((java.util.List<?>)FirmwareGuidRelations.collect(source,SCOPE).get("observations")).size());
        } finally {project.close();}
    }
}
