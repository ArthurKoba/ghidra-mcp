package com.xebyte.core;

import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/** User-reviewed semantic annotations in the native Program database.
 * Separate from generated evidence; never a CALL reference or proof of execution.
 */
final class SemanticRelationOperations {
    private static final String PREFIX="BriareusSemanticRelations.v1.";
    private static final int MAX_ROWS=4096, MAX_BYTES=4*1024*1024;

    private SemanticRelationOperations() {}
    private static String hash(String text) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                .digest(text.getBytes(StandardCharsets.UTF_8)));
    }
    private static Map<String,Object> identity(Program p) {
        var file=p.getDomainFile();
        String id=file.getFileID();
        if(id==null || id.isBlank())throw new IllegalArgumentException("Native domain identity required");
        return JsonHelper.mapOf("path",file.getPathname(),"domain_file_id",id,
            "source_sha256",Objects.toString(p.getExecutableSHA256(),""),"language",p.getLanguageID().toString(),
            "image_base",p.getImageBase().toString(true));
    }
    private static String canonicalPath(String path) {
        if(path==null || !path.startsWith("/") || path.length()>1024 ||
                path.contains("\\") || path.chars().anyMatch(Character::isISOControl))
            throw new IllegalArgumentException("Exact canonical target path required");
        for(String part:path.substring(1).split("/",-1))
            if(part.isEmpty() || part.equals(".") || part.equals(".."))
                throw new IllegalArgumentException("Invalid target path");
        return path;
    }
    private static String name(String path) throws Exception {
        return PREFIX+hash(canonicalPath(path));
    }
    private static Address address(Program p,String value) {
        Address a=ServiceUtils.parseAddress(p,value);
        if(a==null || !a.isMemoryAddress() || !p.getMemory().contains(a))
            throw new IllegalArgumentException("Mapped native address required");
        return a;
    }
    private static void idle(Program p) {
        if(p.isClosed() || AutoAnalysisManager.getAnalysisManager(p).isAnalyzing())
            throw new IllegalArgumentException("Open idle program required");
    }
    private static void pair(Program a,Program b) {
        idle(a);idle(b);
        var owner=a.getDomainFile().getProjectLocator();
        if(owner==null || !owner.equals(b.getDomainFile().getProjectLocator()) ||
            a==b || a.getDomainFile().getPathname().equals(b.getDomainFile().getPathname()))
            throw new IllegalArgumentException("Two distinct programs in the same project required");
    }
    private static void id(String id) {
        if(id==null || !id.matches("[A-Za-z0-9_-]{1,80}"))
            throw new IllegalArgumentException("Stable relation ID required");
    }
    private static Map<String,Object> point(Program p,Address a) {
        return JsonHelper.mapOf("address",a.toString(true),"address_space",a.getAddressSpace().getName(),
            "rva",a.getAddressSpace().equals(p.getImageBase().getAddressSpace()) && a.compareTo(p.getImageBase())>=0
                ?Long.toUnsignedString(a.subtract(p.getImageBase()),16):null);
    }
    private record Row(Address at,Map<String,Object> value,String digest) {}

    private static List<Row> rows(Program p,String path) throws Exception {
        var manager=p.getUsrPropertyManager();
        String name=name(path);
        var map=manager.getStringPropertyMap(name);
        if(map==null && manager.getPropertyMap(name)!=null)
            throw new IllegalStateException("Unexpected native semantic map type");
        List<Row> rows=new ArrayList<>();
        if(map==null)return rows;
        var it=map.getPropertyIterator();
        int bytes=0;
        var ids=new java.util.HashSet<String>();
        while(it.hasNext()) {
            Address at=it.next();
            String raw=map.getString(at);
            if(raw==null || raw.length()>MAX_BYTES)
                throw new IllegalStateException("Invalid semantic map row");
            bytes=Math.addExact(bytes,raw.getBytes(StandardCharsets.UTF_8).length);
            if(bytes>MAX_BYTES)throw new IllegalStateException("Semantic map byte bound exceeded");
            var parsed=JsonHelper.parseJson(raw);
            if(!(parsed.get("relations") instanceof List<?> list))
                throw new IllegalStateException("Invalid semantic relations");
            for(Object item:list) {
                if(!(item instanceof Map<?,?> m))throw new IllegalStateException("Invalid semantic record");
                Map<String,Object> v=new LinkedHashMap<>();
                for(var entry:m.entrySet())v.put(String.valueOf(entry.getKey()),entry.getValue());
                if(!(v.get("relation_id") instanceof String id))
                    throw new IllegalStateException("Missing semantic relation ID");
                id(id);
                if(!ids.add(id) || rows.size()>=MAX_ROWS || !"manual_semantic_relation".equals(v.get("kind")) ||
                        !"USER_DEFINED".equals(v.get("source_type")) ||
                        !Boolean.FALSE.equals(v.get("resolved_call")) ||
                        !Boolean.FALSE.equals(v.get("runtime_verified")) ||
                        !(v.get("target_identity") instanceof Map<?,?> target) || !path.equals(target.get("path")) ||
                        !(v.get("source") instanceof Map<?,?> source) || !at.toString(true).equals(source.get("address")))
                    throw new IllegalStateException("Invalid or duplicate semantic relation");
                rows.add(new Row(at,v,hash(JsonHelper.toJson(v))));
            }
        }
        return rows;
    }
    static Map<String,Object> read(Program p,String targetPath) throws Exception {
        List<Map<String,Object>> records=new ArrayList<>();
        var identity=identity(p);
        for(var row:rows(p,targetPath)) {
            var v=new LinkedHashMap<>(row.value());
            v.put("relation_sha256",row.digest());
            v.put("source_identity_matches",identity.equals(v.get("source_identity")));
            v.put("target_currently_verified",false);
            records.add(v);
        }
        return JsonHelper.mapOf("success",true,"program",p.getDomainFile().getPathname(),
            "target_path",targetPath,"relations",records,"count",records.size());
    }
    private static Row select(List<Row> rows,String id) {
        return rows.stream().filter(r->id.equals(r.value().get("relation_id"))).findFirst().orElse(null);
    }
    private static void write(Program p,String path,List<Row> next) throws Exception {
        if(next.size()>MAX_ROWS)throw new IllegalArgumentException("Semantic relation limit exceeded");
        var grouped=new java.util.TreeMap<Address,List<Map<String,Object>>>();
        for(var row:next)grouped.computeIfAbsent(row.at(),k->new ArrayList<>()).add(row.value());
        var encoded=new java.util.TreeMap<Address,String>();
        int bytes=0;
        for(var entry:grouped.entrySet()) {
            String json=JsonHelper.toJson(JsonHelper.mapOf("relations",entry.getValue()));
            bytes=Math.addExact(bytes,json.getBytes(StandardCharsets.UTF_8).length);
            if(bytes>MAX_BYTES)throw new IllegalArgumentException("Semantic map byte limit exceeded");
            encoded.put(entry.getKey(),json);
        }
        var manager=p.getUsrPropertyManager();
        String name=name(path);
        if(manager.getPropertyMap(name)!=null)manager.removePropertyMap(name);
        if(!encoded.isEmpty()) {
            var map=manager.createStringPropertyMap(name);
            for(var entry:encoded.entrySet())map.add(entry.getKey(),entry.getValue());
        }
        var actual=rows(p,path);
        if(actual.size()!=next.size() || !actual.stream().map(Row::digest).sorted().toList()
                .equals(next.stream().map(Row::digest).sorted().toList()))
            throw new IllegalStateException("Native semantic readback failed");
    }
    static Map<String,Object> set(Program p,Program target,String id,String expected,String from,
            String to,String relation,String note) throws Exception {
        pair(p,target);id(id);
        note=Objects.toString(note,"");
        if(relation==null || relation.isBlank() || relation.length()>128 || note.length()>4096 ||
                relation.chars().anyMatch(Character::isISOControl))
            throw new IllegalArgumentException("Bounded relation label and note required");
        String path=target.getDomainFile().getPathname();
        Address a=address(p,from),b=address(target,to);
        var rows=rows(p,path);
        Row old=select(rows,id);
        Map<String,Object> value=JsonHelper.mapOf("kind","manual_semantic_relation","relation_id",id,
            "source_identity",identity(p),"target_identity",identity(target),"source",point(p,a),
            "target",point(target,b),"relation",relation,"note",note,
            "source_type","USER_DEFINED","runtime_verified",false,"resolved_call",false);
        String digest=hash(JsonHelper.toJson(value));
        if(old!=null && digest.equals(old.digest()))
            return JsonHelper.mapOf("success",true,"changed",false,"relation_sha256",digest,"relation",old.value());
        if(!Objects.toString(expected,"").equals(old==null?"":old.digest()))
            throw new IllegalArgumentException("Semantic relation changed; read current digest");
        if(old!=null)rows.remove(old);
        rows.add(new Row(a,value,digest));
        write(p,path,rows);
        return JsonHelper.mapOf("success",true,"changed",true,"relation_sha256",digest,"relation",value);
    }
    static Map<String,Object> remove(Program p,String path,String id,String expected) throws Exception {
        idle(p);id(id);
        var rows=rows(p,path);
        Row old=select(rows,id);
        if(old==null)return JsonHelper.mapOf("success",true,"removed",false);
        if(!old.digest().equals(expected))
            throw new IllegalArgumentException("Semantic relation changed; read current digest");
        rows.remove(old);
        write(p,path,rows);
        return JsonHelper.mapOf("success",true,"removed",true,"relation_id",id);
    }
}
