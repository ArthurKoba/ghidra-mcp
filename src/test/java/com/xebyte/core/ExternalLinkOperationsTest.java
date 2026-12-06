package com.xebyte.core;

import ghidra.base.project.GhidraProject;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitor;
import com.xebyte.headless.DirectThreadingStrategy;
import org.junit.BeforeClass;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.util.List;
import java.util.Map;
import static org.junit.Assert.*;

public class ExternalLinkOperationsTest {
    @Rule public TemporaryFolder temp=new TemporaryFolder();

    @BeforeClass public static void initialize() throws Exception {
        DirectCallRecoveryTest.initializeGhidra();
    }

    private void seed(GhidraProject project,String name) throws Exception {
        var builder=new ProgramBuilder(name,ProgramBuilder._X64,"gcc",null);
        try {
            builder.createMemory(".data","0x1000",0x100);
            builder.setBytes("0x1000","11 22 33 44 55 66 77 88");
            builder.applyDataType("0x1000",ghidra.program.model.data.DWordDataType.dataType);
            builder.applyDataType("0x1004",ghidra.program.model.data.DWordDataType.dataType);
            project.getRootFolder().createFile(name,builder.getProgram(),TaskMonitor.DUMMY);
        } finally {builder.dispose();}
    }

    private Program open(GhidraProject project,String name,List<Program> handles,Object consumer) throws Exception {
        // GhidraProject.openProgram starts an outer transaction. The native
        // headless provider opens DomainFile directly and owns its consumer.
        Program p=(Program)project.getRootFolder().getFile(name).getDomainObject(consumer,true,false,TaskMonitor.DUMMY);
        handles.add(p);
        return p;
    }

    @SuppressWarnings("unchecked")
    @Test public void nativeExternalDataLinkPersistsAndCanBeRemoved() throws Exception {
        String root=temp.getRoot().getAbsolutePath();
        GhidraProject project=GhidraProject.createProject(root,"external-link-fixture",false);
        project.setDeleteOnClose(false);
        try {seed(project,"a.elf");seed(project,"b.elf");seed(project,"c.elf");}
        finally {project.close();}
        project=GhidraProject.openProject(root,"external-link-fixture");
        var tx=new DirectThreadingStrategy();
        String external;
        String manualDigest;
        Object consumer=new Object();
        List<Program> handles=new java.util.ArrayList<>();
        try {
            Program a=open(project,"a.elf",handles,consumer);
            Program b=open(project,"b.elf",handles,consumer);
            Program c=open(project,"c.elf",handles,consumer);
            assertEquals(true,tx.executeWrite(a,"bind",()->ExternalLinkOperations.bind(a,b,"fixture",null,false)).get("changed"));
            assertEquals("/b.elf",a.getExternalManager().getExternalLibraryPath("fixture"));
            assertThrows(IllegalArgumentException.class,()->tx.executeWrite(a,"conflict",
                ()->ExternalLinkOperations.bind(a,c,"fixture","",false)));
            var first=tx.executeWrite(a,"add",
                ()->ExternalLinkOperations.add(a,b,"fixture","ram:1000","ram:1004",-1,"DATA"));
            assertEquals(true,first.get("changed"));
            Map<String,Object> ref=(Map<String,Object>)first.get("reference");
            external=(String)ref.get("external_address");
            assertEquals("/b.elf",ref.get("target_path"));
            assertEquals("USER_DEFINED",ref.get("source_type"));
            assertEquals(false,tx.executeWrite(a,"repeat",()->ExternalLinkOperations.add(a,b,"fixture","ram:1000","ram:1004",-1,"DATA")).get("changed"));
            assertThrows(IllegalArgumentException.class,()->tx.executeWrite(a,"overwrite",
                ()->ExternalLinkOperations.add(a,b,"fixture","ram:1000","ram:1000",-1,"DATA")));
            assertEquals(0x44332211,a.getMemory().getInt(a.getAddressFactory().getAddress("1000")));
            assertEquals(1,((List<?>)ExternalLinkOperations.read(a,"ram:1000").get("references")).size());
            var manual=tx.executeWrite(a,"manual annotation",()->SemanticRelationOperations.set(a,b,
                "reviewed",null, "ram:1000","ram:1004","related_data","initial review"));
            manualDigest=(String)manual.get("relation_sha256");
            assertEquals(true,manual.get("changed"));
            assertEquals(false,tx.executeWrite(a,"repeat annotation",()->SemanticRelationOperations.set(a,b,
                "reviewed",null, "ram:1000","ram:1004","related_data","initial review")).get("changed"));
            tx.executeWrite(a,"independent annotation",()->SemanticRelationOperations.set(a,b,
                "keep","", "ram:1004","ram:1000","related_data","independent"));
            assertThrows(IllegalArgumentException.class,()->tx.executeWrite(a,"stale edit",
                ()->SemanticRelationOperations.set(a,b,"reviewed","", "ram:1000","ram:1000","related_data","wrong")));
            assertEquals(2,SemanticRelationOperations.read(a,"/b.elf").get("count"));
            a.save("fixture",TaskMonitor.DUMMY);
        }finally{for(var p:handles)p.release(consumer);handles.clear();project.close();}
        project=GhidraProject.openProject(root,"external-link-fixture");
        try {
            Program a=open(project,"a.elf",handles,consumer);
            Program b=open(project,"b.elf",handles,consumer);
            var rows=(List<Map<String,Object>>)ExternalLinkOperations.read(a,"ram:1000").get("references");
            assertEquals(1,rows.size());
            assertEquals(external,rows.getFirst().get("external_address"));
            assertEquals("/b.elf",rows.getFirst().get("target_path"));
            assertEquals(2,SemanticRelationOperations.read(a,"/b.elf").get("count"));
            var updated=tx.executeWrite(a,"correct annotation",()->SemanticRelationOperations.set(a,b,
                "reviewed",manualDigest,"ram:1004","ram:1004","related_data","corrected"));
            String updatedDigest=(String)updated.get("relation_sha256");
            assertNotEquals(manualDigest,updatedDigest);
            assertThrows(IllegalArgumentException.class,()->tx.executeWrite(a,"stale removal",
                ()->SemanticRelationOperations.remove(a,"/b.elf","reviewed",manualDigest)));
            assertEquals(true,tx.executeWrite(a,"remove annotation",
                ()->SemanticRelationOperations.remove(a,"/b.elf","reviewed",updatedDigest)).get("removed"));
            assertEquals(1,SemanticRelationOperations.read(a,"/b.elf").get("count"));
            assertEquals(true,tx.executeWrite(a,"remove",()->ExternalLinkOperations.remove(a,"ram:1000",external,-1)).get("removed"));
            assertEquals(false,tx.executeWrite(a,"repeat remove",()->ExternalLinkOperations.remove(a,"ram:1000",external,-1)).get("removed"));
            assertEquals(true,tx.executeWrite(a,"clear",()->ExternalLinkOperations.bind(a,b,"fixture","/b.elf",true)).get("changed"));
            a.save("fixture",TaskMonitor.DUMMY);
        }finally{for(var p:handles)p.release(consumer);handles.clear();project.close();}
        project=GhidraProject.openProject(root,"external-link-fixture");
        try {
            Program a=open(project,"a.elf",handles,consumer);
            assertTrue(((List<?>)ExternalLinkOperations.read(a,"ram:1000").get("references")).isEmpty());
            assertNull(a.getExternalManager().getExternalLibraryPath("fixture"));
            var manualRows=(List<Map<String,Object>>)SemanticRelationOperations.read(a,"/b.elf").get("relations");
            assertEquals(1,manualRows.size());
            assertEquals("keep",manualRows.getFirst().get("relation_id"));
            assertEquals(true,manualRows.getFirst().get("source_identity_matches"));
            assertEquals(false,manualRows.getFirst().get("resolved_call"));
            assertEquals(0,a.getReferenceManager().getReferencesFrom(a.getAddressFactory().getAddress("1004")).length);
        }finally{for(var p:handles)p.release(consumer);handles.clear();project.close();}
    }
}
