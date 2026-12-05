package com.xebyte.core;

import ghidra.base.project.GhidraProject;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitor;
import org.junit.BeforeClass;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.util.ArrayList;
import java.util.List;

import static org.junit.Assert.*;

public class FirmwareServiceEvidenceTest {
    @Rule public TemporaryFolder temp=new TemporaryFolder();
    private static final String SCOPE="e".repeat(64);

    @BeforeClass public static void initialize() throws Exception {
        DirectCallRecoveryTest.initializeGhidra();
    }

    private void saveFixture(GhidraProject project,String name,boolean producer) throws Exception {
        ProgramBuilder builder=new ProgramBuilder(name,ProgramBuilder._X64,"gcc",null);
        try {
            Program p=builder.getProgram();
            builder.createMemory(".data","0x1000",0x100);
            builder.setBytes("0x1000","78 56 34 12 34 12 34 12 12 34 12 34 56 78 9a bc");
            builder.applyDataType("0x1000",new StructureDataType("EFI_GUID",16));
            builder.createMemory(".text","0x2000",0x200);
            builder.withTransaction(() -> p.getMemory().getBlock(".text").setExecute(true));
            builder.setBytes("0x2000",producer
                    ? "31 ff be 00 10 00 00 31 d2 31 c9 e8 f0 00 00 00 c3"
                    : "bf 00 10 00 00 31 f6 31 d2 e8 f2 00 00 00 c3");
            builder.setBytes("0x2100","31 c0 c3");
            builder.disassemble("0x2100",3);
            builder.disassemble("0x2000",producer?17:15);
            builder.createFunction("0x2100");
            builder.createFunction("0x2000");
            new com.xebyte.headless.DirectThreadingStrategy().executeWrite(p,"fixture signature",() -> {
                Function callee=p.getFunctionManager().getFunctionAt(builder.addr("0x2100"));
                callee.setName(producer?"EFI_INSTALL_PROTOCOL_INTERFACE":"EFI_LOCATE_PROTOCOL",SourceType.USER_DEFINED);
                DataType guid=p.getListing().getDefinedDataAt(builder.addr("0x1000")).getDataType();
                List<Parameter> params=new ArrayList<>();
                for(int i=0;i<(producer?4:3);i++) {
                    DataType type=i==(producer?1:0)?new PointerDataType(guid,8)
                            :new PointerDataType(VoidDataType.dataType,8);
                    params.add(new ParameterImpl("arg"+i,type,p));
                }
                callee.updateFunction(null,new ReturnParameterImpl(IntegerDataType.dataType,p),params,
                    Function.FunctionUpdateType.DYNAMIC_STORAGE_FORMAL_PARAMS,false,SourceType.USER_DEFINED);
                if (producer) p.getSymbolTable().addExternalEntryPoint(builder.addr("0x2100"));
                p.setExecutableSHA256((producer?"b":"a").repeat(64));
                return null;
            });
            project.getRootFolder().createFile(name,p,TaskMonitor.DUMMY);
        } finally {builder.dispose();}
    }

    @Test public void typedStaticServiceDependenciesAndNativeBindingsPersistWithoutInventedCalls() throws Exception {
        String root=temp.getRoot().getAbsolutePath();
        GhidraProject project=GhidraProject.createProject(root,"typed-services",false);
        project.setDeleteOnClose(false);
        try {saveFixture(project,"consumer.efi",false);saveFixture(project,"producer.efi",true);}
        finally {project.close();}
        project=GhidraProject.openProject(root,"typed-services");
        String digest;
        try {
            Program a=project.openProgram("/","consumer.efi",false);
            Program b=project.openProgram("/","producer.efi",false);
            var threading=new com.xebyte.headless.DirectThreadingStrategy();
            var preview=FirmwareServiceEvidence.analyze(a,SCOPE,true);
            assertEquals(preview.toString(),1,preview.get("observation_count"));
            assertEquals(0,FirmwareServiceEvidence.read(a,SCOPE,null).count());
            var ca=threading.executeWrite(a,"consumer evidence",()->FirmwareServiceEvidence.analyze(a,SCOPE,false));
            var pb=threading.executeWrite(b,"producer evidence",()->FirmwareServiceEvidence.analyze(b,SCOPE,false));
            assertEquals(ca.toString(),true,ca.get("complete"));
            assertEquals(pb.toString(),true,pb.get("complete"));
            assertEquals(ca.toString(),1,ca.get("observation_count"));
            assertEquals(pb.toString(),1,pb.get("observation_count"));
            String ah=(String)ca.get("evidence_sha256"),bh=(String)pb.get("evidence_sha256");
            var linked=threading.executeWrite(a,"static dependency",
                ()->FirmwareGuidRelations.linkServices(a,b,SCOPE,ah,bh,false));
            assertEquals(linked.toString(),1,linked.get("relation_count"));
            assertEquals(0,linked.get("resolved_calls"));
            assertEquals(0,FirmwareGuidRelations.linkServices(b,a,SCOPE,bh,ah,true).get("relation_count"));
            digest=(String)linked.get("relation_sha256");
            threading.executeWrite(a,"native import fixture",()->{
                var em=a.getExternalManager();
                em.addExtFunction("fixture_library","EFI_INSTALL_PROTOCOL_INTERFACE",null,SourceType.IMPORTED);
                em.setExternalPath("fixture_library","/producer.efi",true);
                return null;
            });
            var bindings=threading.executeWrite(a,"native import bindings",()->FirmwareGuidRelations.link(a,b,SCOPE,false));
            assertEquals(bindings.toString(),1,bindings.get("native_import_binding_count"));
            project.save(a);project.save(b);
        } finally {project.close();}
        project=GhidraProject.openProject(root,"typed-services");
        try {
            Program a=project.openProgram("/","consumer.efi",false);
            var graph=FirmwareGuidRelations.readServices(a,"/producer.efi",SCOPE);
            assertEquals(digest,graph.get("relation_sha256"));
            assertEquals(1,graph.get("relation_count"));
            assertEquals(0,graph.get("resolved_calls"));
            assertTrue(graph.toString().contains("runtime_success_verified=false"));
            assertEquals(1,FirmwareGuidRelations.read(a,"/producer.efi",SCOPE).get("native_import_binding_count"));
        } finally {project.close();}
    }
}
