package com.xebyte.core;

import com.xebyte.headless.HeadlessProgramProvider;
import ghidra.base.project.GhidraProject;
import org.junit.BeforeClass;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.Assert.*;

public class HeadlessImportIdentityTest {
    @Rule public TemporaryFolder temp=new TemporaryFolder();
    @BeforeClass public static void initialize() throws Exception {DirectCallRecoveryTest.initializeGhidra();}

    @Test public void identicalImportIsIdempotentButChangedBytesAndAmbiguousNamesAreNot() throws Exception {
        Path root=temp.getRoot().toPath();
        Path a=Files.createDirectory(root.resolve("source-a")).resolve("module.bin");
        Path b=Files.createDirectory(root.resolve("source-b")).resolve("module.bin");
        Files.write(a,new byte[]{(byte)0x31,(byte)0xc0,(byte)0xc3});
        Files.write(b,new byte[]{(byte)0x90,(byte)0xc3});
        GhidraProject project=GhidraProject.createProject(root.toString(),"identity",false);
        project.setDeleteOnClose(false);
        HeadlessProgramProvider provider=new HeadlessProgramProvider(project.getProject());
        try {
            String language="x86:LE:64:default";
            var first=provider.importProgramDetailed(a.toFile(),"/a",language,"gcc");
            assertTrue(first.error,first.success());
            var same=provider.importProgramDetailed(a.toFile(),"/a",language,"gcc");
            assertTrue(same.error,same.success());assertSame(first.program,same.program);
            var collision=provider.importProgramDetailed(b.toFile(),"/a",language,"gcc");
            assertFalse(collision.success());assertTrue(collision.error,collision.error.contains("SHA-256"));
            assertSame(first.program,provider.getProgram("/a/module.bin"));
            var distinct=provider.importProgramDetailed(b.toFile(),"/b",language,"gcc");
            assertTrue(distinct.error,distinct.success());assertNotSame(first.program,distinct.program);
            assertEquals(2,provider.getAllOpenPrograms().length);
            assertNull(provider.getProgram("module.bin"));
            assertSame(distinct.program,provider.getProgram("/b/module.bin"));
            assertTrue(provider.closeProgram(distinct.program));
            assertSame(first.program,provider.getProgram("module.bin"));
            assertEquals(1,provider.getAllOpenPrograms().length);
        } finally {provider.closeAllPrograms();project.close();}
    }
}
