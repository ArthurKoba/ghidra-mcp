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
        builder = new ProgramBuilder("direct-call-recovery", ProgramBuilder._X64, "gcc", this);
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
    public void invalidBoundsRejectedWithoutChanges() throws Exception {
        assertThrows(IllegalArgumentException.class, () -> recover(false, 0));
        assertNull(program.getFunctionManager().getFunctionAt(builder.addr("0x1100")));
    }
}
