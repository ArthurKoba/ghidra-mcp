package com.xebyte.core;

import ghidra.GhidraApplicationLayout;
import ghidra.framework.Application;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.listing.Program;
import org.junit.After;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;

import java.io.File;
import java.util.Map;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

public class DirectCallRecoveryTest {
    private ProgramBuilder builder;
    private Program program;

    @BeforeClass
    public static void initializeGhidra() throws Exception {
        String install = System.getenv("GHIDRA_INSTALL_DIR");
        assumeTrue(install != null && !install.isBlank());
        if (!Application.isInitialized()) {
            var configuration = new HeadlessGhidraApplicationConfiguration();
            configuration.setInitializeLogging(false);
            Application.initializeApplication(new GhidraApplicationLayout(new File(install)), configuration);
        }
    }

    @Before
    public void setUp() throws Exception {
        builder = new ProgramBuilder("direct-call-recovery", ProgramBuilder._X64, "gcc", null);
        program = builder.getProgram();
        builder.createMemory(".text", "0x1000", 0x300);
        builder.withTransaction(() -> program.getMemory().getBlock(".text").setExecute(true));
        // A decoded direct call to a decoded return-only function, plus an
        // unrelated decoded return that has no incoming call evidence.
        builder.setBytes("0x1000", "e8 fb 00 00 00 c3");
        builder.setBytes("0x1100", "c3");
        builder.setBytes("0x1200", "c3");
        builder.disassemble("0x1100", 1);
        builder.disassemble("0x1200", 1);
        builder.disassemble("0x1000", 6);
        builder.createFunction("0x1000");
        builder.withTransaction(() -> program.getFunctionManager().removeFunction(builder.addr("0x1100")));
        assertNull(program.getFunctionManager().getFunctionAt(builder.addr("0x1100")));
    }

    @After
    public void tearDown() {
        if (builder != null) builder.dispose();
    }

    private Map<String, Object> recover(boolean dryRun, int passes) throws Exception {
        var threading = new com.xebyte.headless.DirectThreadingStrategy();
        return dryRun
            ? threading.executeRead(() -> DirectCallRecovery.run(program, true, 16, passes))
            : threading.executeWrite(program, "fixture recovery",
                () -> DirectCallRecovery.run(program, false, 16, passes));
    }

    @Test
    public void previewDoesNotCreateFunctionsAndRecoveryIsIdempotent() throws Exception {
        int initial = program.getFunctionManager().getFunctionCount();
        var preview = recover(true, 4);
        assertEquals(0, preview.get("created"));
        assertTrue(preview.toString(), preview.toString().contains("candidate"));
        assertEquals(initial, program.getFunctionManager().getFunctionCount());
        var recovered = recover(false, 4);
        assertEquals(recovered.toString(), 1, recovered.get("created"));
        assertEquals(true, recovered.get("converged"));
        assertNotNull(program.getFunctionManager().getFunctionAt(builder.addr("0x1100")));
        assertNull(program.getFunctionManager().getFunctionAt(builder.addr("0x1200")));
        assertEquals(0, recover(false, 4).get("created"));
    }

    @Test
    public void nonExecutableTargetIsNotPromoted() throws Exception {
        builder.withTransaction(() -> program.getMemory().getBlock(".text").setExecute(false));
        assertEquals(0, recover(false, 4).get("created"));
        assertNull(program.getFunctionManager().getFunctionAt(builder.addr("0x1100")));
    }

    @Test
    public void typedFunctionPointerAndNativeEntryRecoverButUntypedPointerDoesNot() throws Exception {
        builder.createMemory(".data", "0x2000", 0x100);
        builder.setBytes("0x2000", "00 12 00 00 00 00 00 00");
        builder.setBytes("0x2008", "10 12 00 00 00 00 00 00");
        builder.setBytes("0x1210", "c3");
        builder.setBytes("0x1220", "c3");
        builder.disassemble("0x1210", 1);
        builder.disassemble("0x1220", 1);
        var signature = new ghidra.program.model.data.FunctionDefinitionDataType("fixture_callback");
        builder.applyDataType("0x2000", new ghidra.program.model.data.PointerDataType(signature, 8));
        builder.applyDataType("0x2008", new ghidra.program.model.data.PointerDataType(
            ghidra.program.model.data.VoidDataType.dataType, 8));
        builder.createMemoryReference("0x2000", "0x1200", ghidra.program.model.symbol.RefType.DATA,
                ghidra.program.model.symbol.SourceType.ANALYSIS, 0);
        builder.createMemoryReference("0x2008", "0x1210", ghidra.program.model.symbol.RefType.DATA,
                ghidra.program.model.symbol.SourceType.ANALYSIS, 0);
        builder.withTransaction(() -> program.getSymbolTable().addExternalEntryPoint(builder.addr("0x1220")));
        var threading = new com.xebyte.headless.DirectThreadingStrategy();
        var result = threading.executeWrite(program, "fixture evidenced recovery",
                () -> DirectCallRecovery.run(program, false, 16, 4, true));
        assertEquals(result.toString(), 3, result.get("created"));
        assertTrue(result.toString(), result.toString().contains("typed_function_pointer"));
        assertTrue(result.toString(), result.toString().contains("native_external_entry_point"));
        assertNotNull(program.getFunctionManager().getFunctionAt(builder.addr("0x1200")));
        assertNotNull(program.getFunctionManager().getFunctionAt(builder.addr("0x1220")));
        assertNull(program.getFunctionManager().getFunctionAt(builder.addr("0x1210")));
        var repeat = threading.executeWrite(program, "fixture idempotence",
                () -> DirectCallRecovery.run(program, false, 16, 4, true));
        assertEquals(0, repeat.get("created"));
    }

    @Test
    public void constantStoreToTypedFunctionPointerIsNativeEvidence() throws Exception {
        builder.createMemory(".data","0x2000",0x100);
        builder.withTransaction(() -> program.getMemory().getBlock(".data").setWrite(true));
        var signature=new ghidra.program.model.data.FunctionDefinitionDataType("fixture_callback");
        builder.applyDataType("0x2000",new ghidra.program.model.data.PointerDataType(signature,8));
        builder.setBytes("0x1040","48 c7 04 25 00 20 00 00 00 12 00 00 c3");
        builder.disassemble("0x1040",13);
        builder.createFunction("0x1040");
        var threading=new com.xebyte.headless.DirectThreadingStrategy();
        var result=threading.executeWrite(program,"typed store fixture",
            ()->DirectCallRecovery.run(program,false,16,4,true));
        assertTrue(result.toString(),result.toString().contains("native_typed_pointer_store"));
        assertNotNull(program.getFunctionManager().getFunctionAt(builder.addr("0x1200")));
    }

    @Test
    public void invalidBoundsRejectedWithoutChanges() throws Exception {
        assertThrows(IllegalArgumentException.class, () -> recover(false, 0));
        assertNull(program.getFunctionManager().getFunctionAt(builder.addr("0x1100")));
    }
    @Test public void evidencedUndecodedEntryUsesNativeDisassemblyWithoutOverwritingData() throws Exception {
        var target=builder.addr("0x1100");
        var unrelated=builder.addr("0x1200");
        builder.withTransaction(()->{
            program.getListing().clearCodeUnits(target,target,false);
            program.getListing().clearCodeUnits(unrelated,unrelated,false);
        });
        var threading=new com.xebyte.headless.DirectThreadingStrategy();
        var preview=threading.executeRead(()->DirectCallRecovery.run(program,true,16,4,true));
        assertTrue(preview.toString(),preview.toString().contains("bounded disassembly required"));
        assertNull(program.getListing().getInstructionAt(target));
        assertEquals(0,recover(false,4).get("created"));
        var actual=threading.executeWrite(program,"native evidenced disassembly",
            ()->DirectCallRecovery.run(program,false,16,4,true));
        assertEquals(actual.toString(),1,actual.get("created"));
        assertEquals(1,actual.get("decoded_entries"));
        assertNotNull(program.getFunctionManager().getFunctionAt(target));
        assertNull(program.getListing().getInstructionAt(unrelated));
    }

    @Test public void evidencedTargetWithDefinedDataIsNotDecoded() throws Exception {
        var target=builder.addr("0x1100");
        builder.withTransaction(()->program.getListing().clearCodeUnits(target,target,false));
        builder.applyDataType("0x1100",ghidra.program.model.data.ByteDataType.dataType);
        var threading=new com.xebyte.headless.DirectThreadingStrategy();
        var result=threading.executeWrite(program,"protected data recovery",
            ()->DirectCallRecovery.run(program,false,16,4,true));
        assertEquals(0,result.get("created"));
        assertNull(program.getListing().getInstructionAt(target));
        assertNotNull(program.getListing().getDefinedDataAt(target));
    }
    @Test public void incompleteNativeDecodeRollsBackBeforeNextRecovery() throws Exception {
        var target=builder.addr("0x1100");
        var boundary=target.add(1);
        builder.withTransaction(()->program.getListing().clearCodeUnits(target,target,false));
        builder.setBytes("0x1100","90");
        builder.applyDataType("0x1101",ghidra.program.model.data.ByteDataType.dataType);
        var threading=new com.xebyte.headless.DirectThreadingStrategy();
        assertThrows(IllegalStateException.class,()->threading.executeWrite(program,"reject partial native decode",
            ()->DirectCallRecovery.run(program,false,16,4,true)));
        assertNull(program.getListing().getInstructionAt(target));
        assertNull(program.getFunctionManager().getFunctionAt(target));
        assertNotNull(program.getListing().getDefinedDataAt(boundary));
    }
}
