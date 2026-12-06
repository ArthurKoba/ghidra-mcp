package com.xebyte.headless;

import com.xebyte.core.JsonHelper;
import ghidra.app.util.opinion.PeLoader;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.DomainFolder;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;
import ghidra.util.task.TimeoutTaskMonitor;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.TimeUnit;

/** Adopt existing saved analysis only by a complete, unambiguous original-byte match.
 * No imports, moves, renames or analysis. Default binding only changes provenance;
 * explicit compact PE recovery can restore a verified previously uninitialized block.
 */
final class FirmwareExistingBinding {
    private static final String KEY = "Briareus Firmware Provenance v1";
    private static final int MAX_PROGRAMS=512;
    private static final long MAX_BYTES=512L<<20, MAX_SECTION=128L<<20;
    private record Match(String section,String sha,String path,String fileId,String language,long size,boolean executableMapping) {}

    /** In-memory authorization of the exact plan, owned by this worker and staged source. */
    static final class Plan {
        final ghidra.framework.model.Project project;
        final FirmwareContainerInventory.Snapshot snapshot;
        final Map<String,Match> matches;
        Plan(ghidra.framework.model.Project project,FirmwareContainerInventory.Snapshot snapshot, Map<String,Match> matches) {
            this.project=project; this.snapshot=snapshot;this.matches=Collections.unmodifiableMap(new TreeMap<>(matches));
        }
        Map<String,Object> describe() {
            return JsonHelper.mapOf("success",true,"complete",true,
                "container_sha256",snapshot.inventory().get("container_sha256"),"count",matches.size(),
                "matches",matches.values().stream().map(m->JsonHelper.mapOf("section_path",m.section(),
                    "section_sha256",m.sha(),"path",m.path(),"domain_file_id",m.fileId(),"language",m.language(),
                    "native_mapping_verified",m.executableMapping())).toList());
        }
    }

    private static void collect(DomainFolder dir,List<DomainFile> files,int depth,int[] nodes,TaskMonitor monitor) throws Exception {
        monitor.checkCancelled();
        if(++nodes[0]>16384) throw new IllegalArgumentException("Existing folder traversal bound exceeded");
        if(depth>32 || files.size()>MAX_PROGRAMS) throw new IllegalArgumentException("Existing program inventory bound exceeded");
        for(var f:dir.getFiles()) {
            if(files.size()>=MAX_PROGRAMS) throw new IllegalArgumentException("Existing program inventory bound exceeded");
            if(!Program.class.isAssignableFrom(f.getDomainObjectClass()))
                throw new IllegalArgumentException("Existing firmware scope contains non-program files");
            files.add(f);
        }
        for(var child:dir.getFolders())collect(child,files,depth+1,nodes,monitor);
    }

    private static String loader(Map<?,?> row) {
        return switch(String.valueOf(row.get("section_type"))) {
            case "PE32 Image Section" -> "ghidra.app.util.opinion.PeLoader";
            case "TE Image Section" -> "firmware.uefi_te.TELoader";
            default -> throw new IllegalArgumentException("Unsupported native firmware executable");
        };
    }

    private static String originalDigest(Program p,long size,TaskMonitor monitor) throws Exception {
        var sources=p.getMemory().getAllFileBytes();
        if(sources.size()!=1 || size<=0 || size>MAX_SECTION ||
                sources.getFirst().getFileOffset()!=0 || sources.getFirst().getSize()!=size)
            throw new IllegalArgumentException("Original native FileBytes do not identify one complete executable");
        var source=sources.getFirst();
        var digest=MessageDigest.getInstance("SHA-256");
        byte[] buffer=new byte[65536];
        for(long offset=0;offset<size;) {
            monitor.checkCancelled();
            int len=(int)Math.min(buffer.length,size-offset);
            if(source.getOriginalBytes(offset,buffer,0,len)!=len) throw new IllegalArgumentException("Incomplete native FileBytes read");
            digest.update(buffer,0,len);offset+=len;
        }
        return HexFormat.of().formatHex(digest.digest());
    }

    private static void verify(Program p,DomainFile f,Map<?,?> row,Match m,TaskMonitor monitor) throws Exception {
        verify(p,f,row,m,m.executableMapping(),monitor);
    }

    private static void verify(Program p,DomainFile f,Map<?,?> row,Match m,boolean expectedMapping,TaskMonitor monitor) throws Exception {
        if(!m.path().equals(f.getPathname()) || !m.fileId().equals(f.getFileID()) ||
                !m.language().equals(p.getLanguageID().toString()) ||
                !m.sha().equalsIgnoreCase(p.getExecutableSHA256()) ||
                !m.sha().equals(originalDigest(p,m.size(),monitor)))
            throw new IllegalArgumentException("Existing program identity differs from native firmware bytes");
        String format="ghidra.app.util.opinion.PeLoader".equals(loader(row))?PeLoader.PE_NAME:"Terse Executable (TE)";
        if(!format.equals(p.getExecutableFormat()))
            throw new IllegalArgumentException("Existing native executable format differs: "+m.path());
        if(executableMapping(p)!=expectedMapping)
            throw new IllegalArgumentException("Existing native executable mapping changed after preflight: "+m.path());
    }

    private static boolean executableMapping(Program p) {
        return java.util.Arrays.stream(p.getMemory().getBlocks()).anyMatch(b->b.isInitialized() && b.isExecute() &&
            !b.isOverlay() && !b.isExternalBlock());
    }

    private static Map<?,?> section(FirmwareContainerInventory.Snapshot snapshot,Match m) {
        return ((List<?>)snapshot.inventory().get("sections")).stream().map(r->(Map<?,?>)r)
            .filter(r->m.section().equals(r.get("path")) && m.sha().equals(r.get("sha256")) &&
                "native_executable_section_candidate".equals(r.get("kind"))).findFirst().orElseThrow();
    }

    private static String provenance(FirmwareContainerInventory.Snapshot snapshot,Map<?,?> row,Match m) {
        var fields=FirmwareContainerInventory.provenanceFields(snapshot.inventory(),row,loader(row));
        fields.put("existing_binding",JsonHelper.mapOf("path",m.path(),"domain_file_id",m.fileId(),
            "language",m.language(),"original_file_sha256",m.sha()));
        String value=JsonHelper.toJson(fields);
        if(value.getBytes(StandardCharsets.UTF_8).length>4*1024*1024)throw new IllegalArgumentException("Provenance budget exceeded");
        return value;
    }

    private static void checkExisting(Program p,String expected) {
        String previous=p.getOptions(Program.PROGRAM_INFO).getString(KEY,null);
        if(previous!=null && !previous.equals(expected))
            throw new IllegalArgumentException("Existing firmware provenance differs; no replacement authorized");
    }

    static Plan prepare(HeadlessProgramProvider owner,File file,String sha,String folder,
            FirmwareContainerInventory.Snapshot snapshot) throws Exception {
        var project=owner.getProject();
        if(project==null || owner.getAllOpenPrograms().length!=0)
            throw new IllegalArgumentException("Open project with no program handles required");
        if(folder==null || !folder.startsWith("/") || folder.length()>4096 || folder.contains("\\") ||
            folder.chars().anyMatch(Character::isISOControl) ||
            (!"/".equals(folder) && java.util.Arrays.stream(folder.substring(1).split("/",-1))
                .anyMatch(part->part.isEmpty() || ".".equals(part) || "..".equals(part))))
            throw new IllegalArgumentException("Exact existing project folder required");
        var monitor=TimeoutTaskMonitor.timeoutIn(120,TimeUnit.SECONDS);
        try {
            FirmwareContainerInventory.verifySnapshot(snapshot,file,sha,monitor);
            var byHash=new TreeMap<String,Map<?,?>>();
            long total=0;
            for(Object value:(List<?>)snapshot.inventory().get("sections")) {
                var row=(Map<?,?>)value;
                if(!"native_executable_section_candidate".equals(row.get("kind")))continue;
                String sectionSha=(String)row.get("sha256");
                long size=((Number)row.get("size_bytes")).longValue();
                if(size<=0 || size>MAX_SECTION || (total+=size)>MAX_BYTES ||
                    byHash.size()>=MAX_PROGRAMS || byHash.putIfAbsent(sectionSha,row)!=null)
                    throw new IllegalArgumentException("Firmware executable inventory ambiguous or outside bounds");
            }
            var directory=project.getProjectData().getFolder(folder);
            if(directory==null || !folder.equals(directory.getPathname()))
                throw new IllegalArgumentException("Existing firmware folder not found");
            var files=new ArrayList<DomainFile>();collect(directory,files,0,new int[]{0},monitor);
            if(files.isEmpty() || files.size()!=byHash.size())
                throw new IllegalArgumentException("Existing scope does not exactly cover source executable sections");
            files.sort(Comparator.comparing(DomainFile::getPathname));
            var matches=new TreeMap<String,Match>();
            for(var f:files) {
                monitor.checkCancelled();
                if(f.isReadOnly() || f.isVersioned())throw new IllegalArgumentException("Existing scope contains protected program files");
                Object consumer=new Object();
                var object=f.getReadOnlyDomainObject(consumer,DomainFile.DEFAULT_VERSION,monitor);
                try {
                    if(!(object instanceof Program p) || f.getFileID()==null || f.getFileID().isBlank())
                        throw new IllegalArgumentException("Existing program identity unavailable");
                    String digest=p.getExecutableSHA256();
                    var row=digest==null?null:byHash.remove(digest.toLowerCase(java.util.Locale.ROOT));
                    if(row==null)throw new IllegalArgumentException("Existing program has no unique source section: "+f.getPathname());
                    var m=new Match((String)row.get("path"),(String)row.get("sha256"),f.getPathname(),
                        f.getFileID(),p.getLanguageID().toString(),((Number)row.get("size_bytes")).longValue(),executableMapping(p));
                    verify(p,f,row,m,monitor);
                    checkExisting(p,provenance(snapshot,row,m));
                    matches.put(m.section(),m);
                } finally {if(object!=null)object.release(consumer);}
            }
            if(!byHash.isEmpty())throw new IllegalArgumentException("Unmatched source sections");
            FirmwareContainerInventory.verifySnapshot(snapshot,file,sha,monitor);
            return new Plan(project,snapshot,matches);
        } finally {monitor.finished();}
    }

    static Map<String,Object> bind(HeadlessProgramProvider owner,File file,String sha,String section,String sectionSha,
            String path,String fileId,Plan plan) throws Exception {
        return bind(owner,file,sha,section,sectionSha,path,fileId,plan,false);
    }

    static Map<String,Object> bind(HeadlessProgramProvider owner,File file,String sha,String section,String sectionSha,
            String path,String fileId,Plan plan,boolean repairCompactPeMappings) throws Exception {
        if(plan==null || plan.project!=owner.getProject() || owner.getAllOpenPrograms().length!=0)
            throw new IllegalArgumentException("Matching existing firmware preflight and no open handles required");
        Match m=plan.matches.get(section);
        if(m==null || !m.sha().equals(sectionSha) || !m.path().equals(path) || !m.fileId().equals(fileId))
            throw new IllegalArgumentException("Binding is not in verified existing firmware plan");
        var monitor=TimeoutTaskMonitor.timeoutIn(60,TimeUnit.SECONDS);
        try {
            FirmwareContainerInventory.verifySnapshot(plan.snapshot,file,sha,monitor);
            var f=plan.project.getProjectData().getFile(path);
            if(f==null || f.isReadOnly() || f.isVersioned() || !fileId.equals(f.getFileID()))
                throw new IllegalArgumentException("Existing native program no longer matches plan");
            var row=section(plan.snapshot,m);
            String expected=provenance(plan.snapshot,row,m);
            boolean changed;
            FirmwareCompactPeRepair.Repair repair=null;
            String repairReason=null;
            Object consumer=new Object();
            var object=f.getDomainObject(consumer,false,false,monitor);
            try {
                if(!(object instanceof Program p) || p.isChanged())
                    throw new IllegalArgumentException("Clean saved existing program required");
                verify(p,f,row,m,monitor);
                checkExisting(p,expected);
                changed=p.getOptions(Program.PROGRAM_INFO).getString(KEY,null)==null;
                if(repairCompactPeMappings && !m.executableMapping()) {
                    try {repair=FirmwareCompactPeRepair.prepare(p,m.size(),m.sha(),monitor);}
                    catch(IllegalArgumentException ineligible) {repairReason=ineligible.getMessage();}
                }
                if(changed || repair!=null) {
                    int tx=p.startTransaction("Bind verified existing firmware provenance and requested mapping recovery");
                    boolean committed=false;
                    try {
                        if(changed)p.getOptions(Program.PROGRAM_INFO).setString(KEY,expected);
                        if(repair!=null)repair.apply(p,monitor);
                        FirmwareContainerInventory.verifySnapshot(plan.snapshot,file,sha,monitor);
                        committed=true;
                    } finally {p.endTransaction(tx,committed);}
                    f.save(monitor);
                }
            } finally {if(object!=null)object.release(consumer);}
            Object reader=new Object();
            var reopened=f.getReadOnlyDomainObject(reader,DomainFile.DEFAULT_VERSION,monitor);
            try {
                if(!(reopened instanceof Program p))throw new IllegalStateException("Saved native program unavailable");
                boolean mapped=m.executableMapping() || repair!=null;
                verify(p,f,row,m,mapped,monitor);
                if(repair!=null)repair.verify(p);
                if(!expected.equals(p.getOptions(Program.PROGRAM_INFO).getString(KEY,null)))
                    throw new IllegalStateException("Saved existing provenance readback differs");
                return JsonHelper.mapOf("success",true,"verified",true,"corpus_complete",false,"reused",true,
                    "existing_binding",true,"provenance_changed",changed,"native_inventory_reused",true,
                    "path",path,"domain_file_id",fileId,"source_sha256",sectionSha,"language",m.language(),
                    "native_mapping_verified",mapped,"mapping_repaired",repair!=null,
                    "mapping_repair_reason",repairReason,
                    "module_name",p.getName(),"mapped_base",p.getImageBase().toString());
            } finally {if(reopened!=null)reopened.release(reader);}
        } finally {monitor.finished();}
    }
    private FirmwareExistingBinding() {}
}
