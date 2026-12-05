package com.xebyte.core;

import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.FunctionDefinition;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionSignature;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitor;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

/** Static, typed UEFI service-call observations. Never assert successful
 * execution or an interface method target from a GUID coincidence. */
final class FirmwareServiceEvidence {
    private static final String PREFIX = "BriareusFirmwareServices.v1.";
    private static final int MAX_FUNCTIONS = 512;
    private static final int MAX_ITEMS = 250_000;
    private static final int MAX_ROWS = 2048;
    private static final int MAX_RECORD_BYTES = 16 * 1024;
    private static final int MAX_BYTES = 4 * 1024 * 1024;
    private record Service(String family, String role, int argument, int arity, boolean descriptor) {}
    private static final Map<String,Service> SERVICES = Map.of(
        "EFI_LOCATE_PROTOCOL", new Service("protocol","consumer",0,3,false),
        "EFI_HANDLE_PROTOCOL", new Service("protocol","consumer",1,3,false),
        "EFI_OPEN_PROTOCOL", new Service("protocol","consumer",1,6,false),
        "EFI_INSTALL_PROTOCOL_INTERFACE", new Service("protocol","producer",1,4,false),
        "EFI_PEI_LOCATE_PPI", new Service("ppi","consumer",1,5,false),
        "EFI_PEI_INSTALL_PPI", new Service("ppi","producer",1,2,true)
    );

    static DataType unwrap(DataType t) {
        for (int i=0;i<16 && t instanceof TypeDef alias;i++) t=alias.getBaseDataType();
        return t;
    }

    private static boolean named(DataType type, String name) {
        for (int i=0; type!=null && i<16; i++) {
            if (name.equals(type.getName())) return true;
            if (!(type instanceof TypeDef alias)) break;
            type=alias.getBaseDataType();
        }
        return false;
    }

    private static boolean pointerTo(DataType t, String name) {
        return unwrap(t) instanceof Pointer p && named(p.getDataType(),name);
    }

    /** Do not equate an arbitrary RAM varnode (a value loaded from memory)
     * with the address of that RAM cell. Only a pointer-sized constant or
     * transparent, same-sized COPY/CAST chain is accepted. */
    static Address constantAddress(Program p, Varnode value) {
        if (value==null || value.getSize()!=p.getDefaultPointerSize()) return null;
        for (int i=0;i<8;i++) {
            if (value.isConstant()) {
                try {
                    Address a=p.getAddressFactory().getDefaultAddressSpace().getAddress(value.getOffset());
                    return p.getMemory().getLoadedAndInitializedAddressSet().contains(a) ? a : null;
                } catch (RuntimeException e) { return null; }
            }
            PcodeOp def=value.getDef();
            // The native decompiler represents an address constant as
            // PTRSUB(constant zero, constant address). Accept exactly
            // this representation, not an arbitrary computed pointer.
            if (def!=null && def.getOpcode()==PcodeOp.PTRSUB && def.getNumInputs()==2
                    && def.getInput(0).isConstant() && def.getInput(0).getOffset()==0
                    && def.getInput(1).isConstant() && def.getInput(1).getSize()==value.getSize()
                    && def.getInput(0).getSize()==value.getSize()) {
                value=def.getInput(1);
                continue;
            }
            if (def==null || (def.getOpcode()!=PcodeOp.COPY && def.getOpcode()!=PcodeOp.CAST)
                    || def.getNumInputs()!=1 || def.getInput(0).getSize()!=value.getSize()) return null;
            value=def.getInput(0);
        }
        return null;
    }

    private static Data definedAt(Program p, Address address, String type) {
        Data d=p.getListing().getDefinedDataContaining(address);
        for (int depth=0; d!=null && depth<16; depth++) {
            if (d.getAddress().equals(address) && d.isDefined() && named(d.getDataType(),type)) return d;
            if (d.isUnion() || (!d.isStructure() && !d.isArray())) return null;
            long offset=address.subtract(d.getAddress());
            if (offset<0 || offset>Integer.MAX_VALUE) return null;
            d=d.getComponentContaining((int)offset);
        }
        return null;
    }

    private static String guid(Program p, Address address) throws Exception {
        Data data=definedAt(p,address,"EFI_GUID");
        if (data==null || data.getLength()!=16 || p.getLanguage().isBigEndian()
                || !p.getMemory().getLoadedAndInitializedAddressSet().contains(data.getMinAddress(),data.getMaxAddress())) return null;
        byte[] bytes=new byte[16];
        if (p.getMemory().getBytes(address,bytes)!=16) return null;
        ByteBuffer b=ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        long high=Integer.toUnsignedLong(b.getInt())<<32 | (long)Short.toUnsignedInt(b.getShort())<<16 | Short.toUnsignedInt(b.getShort());
        UUID id=new UUID(high,b.order(ByteOrder.BIG_ENDIAN).getLong());
        return id.equals(new UUID(0,0)) ? null : id.toString();
    }

    private static Data field(Data descriptor,String name) {
        Data match=null;
        if (descriptor.getNumComponents()>64) return null;
        for (int i=0;i<descriptor.getNumComponents();i++) {
            Data field=descriptor.getComponent(i);
            if (field!=null && name.equals(field.getFieldName())) {
                if (match!=null) return null;
                match=field;
            }
        }
        return match;
    }

    private static Address pointerValue(Data d) {
        if (d==null || !d.isDefined() || !(unwrap(d.getDataType()) instanceof Pointer)
                || !(d.getValue() instanceof Address a)) return null;
        boolean found=false;
        for (var ref:d.getValueReferences()) {
            if (ref.isMemoryReference() && ref.getReferenceType().isData()) {
                if (!a.equals(ref.getToAddress())) return null;
                found=true;
            }
        }
        return found?a:null;
    }

    /** Only a fully defined single, terminating PPI descriptor. Lists and
     * runtime-built descriptors remain unresolved rather than guessed. */
    private static Address descriptorGuid(Program p,Address address) {
        Data d=definedAt(p,address,"EFI_PEI_PPI_DESCRIPTOR");
        if (d==null) return null;
        Data flags=field(d,"Flags");
        if (flags==null || !(flags.getValue() instanceof Scalar scalar)) return null;
        long value=scalar.getUnsignedValue();
        if ((value & 0x80000070L)!=0x80000010L) return null;
        return pointerValue(field(d,"Guid"));
    }

    private record TypedSignature(String name, FunctionSignature signature, String evidence) {}

    private static TypedSignature signature(Program p, PcodeOp op) {
        Varnode destination=op.getInput(0);
        if (destination==null) return null;
        if (op.getOpcode()==PcodeOp.CALL) {
            Function f=p.getFunctionManager().getFunctionAt(destination.getAddress());
            if (f==null || f.getSignatureSource()==SourceType.DEFAULT || !SERVICES.containsKey(f.getName())) return null;
            return new TypedSignature(f.getName(),f.getSignature(),"native_typed_direct_call");
        }
        if (op.getOpcode()!=PcodeOp.CALLIND || destination.getHigh()==null) return null;
        DataType t=destination.getHigh().getDataType();
        if (!(unwrap(t) instanceof Pointer pointer)) return null;
        DataType pointee=pointer.getDataType();
        DataType base=unwrap(pointee);
        if (!(base instanceof FunctionDefinition def)) return null;
        String name=SERVICES.containsKey(pointee.getName())?pointee.getName():def.getName();
        if (!SERVICES.containsKey(name)) return null;
        return new TypedSignature(name,def,"native_typed_indirect_call");
    }

    private static Map<String,Object> address(Program p, Address a) {
        var result=new LinkedHashMap<>(ServiceUtils.addressToJson(a,p));
        result.put("address_space",a.getAddressSpace().getName());
        if (a.getAddressSpace().equals(p.getImageBase().getAddressSpace()) && a.compareTo(p.getImageBase())>=0)
            result.put("rva",Long.toUnsignedString(a.subtract(p.getImageBase()),16));
        return result;
    }

    private static Map<String,Object> observation(Program p,Function caller,PcodeOp op) throws Exception {
        if (op.getOpcode()!=PcodeOp.CALL && op.getOpcode()!=PcodeOp.CALLIND) return null;
        TypedSignature signature=signature(p,op);
        if (signature==null) return null;
        Service service=SERVICES.get(signature.name());
        var args=signature.signature().getArguments();
        if (signature.signature().hasVarArgs() || args.length!=service.arity() || op.getNumInputs()!=service.arity()+1
                || !pointerTo(args[service.argument()].getDataType(),service.descriptor()?"EFI_PEI_PPI_DESCRIPTOR":"EFI_GUID"))
            return null;
        Address call=op.getSeqnum().getTarget();
        var instruction=p.getListing().getInstructionAt(call);
        if (instruction==null || !instruction.getFlowType().isCall() || !caller.getBody().contains(call)) return null;
        Address argument=constantAddress(p,op.getInput(service.argument()+1));
        if (argument==null) return null;
        Address guidAddress=service.descriptor()?descriptorGuid(p,argument):argument;
        if (guidAddress==null) return null;
        String id=guid(p,guidAddress);
        if (id==null) return null;
        var row=JsonHelper.mapOf("kind","typed_static_service_call","evidence_kind",signature.evidence(),
                "service",signature.name(),"family",service.family(),"role",service.role(),
                "guid",id,"call",address(p,call),"caller",address(p,caller.getEntryPoint()),
                "guid_address",address(p,guidAddress),"argument",address(p,argument),
                "signature",signature.signature().getPrototypeString(),"runtime_success_verified",false);
        if (service.descriptor()) row.put("descriptor",address(p,argument));
        return row;
    }

    private static boolean hasRelevantCall(Program p,Function f,int[] budget) {
        var it=p.getListing().getInstructions(f.getBody(),true);
        while (it.hasNext()) {
            if (++budget[0]>MAX_ITEMS) return false;
            var instruction=it.next();
            if (!instruction.getFlowType().isCall()) continue;
            if (instruction.getFlowType().isComputed()) return true;
            for (Address target:instruction.getFlows()) {
                Function callee=p.getFunctionManager().getFunctionAt(target);
                if (callee!=null && SERVICES.containsKey(callee.getName())) return true;
            }
        }
        return false;
    }

    private static String name(String scope) {
        if (scope==null || !scope.matches("[0-9a-f]{64}")) throw new IllegalArgumentException("Invalid scope SHA-256");
        return PREFIX+scope;
    }

    record Snapshot(Map<Address,String> rows, int count, String digest) {}

    private static Snapshot snapshot(Map<Address,String> rows) throws Exception {
        int count=0,bytes=0;
        var hash=MessageDigest.getInstance("SHA-256");
        for (var item:rows.entrySet()) {
            byte[] data=item.getValue().getBytes(StandardCharsets.UTF_8);
            bytes=Math.addExact(bytes,data.length);
            if (data.length>MAX_RECORD_BYTES || bytes>MAX_BYTES || ++count>MAX_ROWS)
                throw new IllegalArgumentException("Static service evidence output bound exceeded");
            hash.update(item.getKey().toString().getBytes(StandardCharsets.UTF_8));
            hash.update((byte)0);hash.update(data);hash.update((byte)0);
        }
        return new Snapshot(rows,count,HexFormat.of().formatHex(hash.digest()));
    }

    static Snapshot read(Program p,String scope,String expectedDigest) throws Exception {
        var manager=p.getUsrPropertyManager();
        String key=name(scope);
        if (manager.getPropertyMap(key)!=null && manager.getStringPropertyMap(key)==null)
            throw new IllegalStateException("Unexpected static service evidence map type");
        var map=manager.getStringPropertyMap(key);
        Map<Address,String> rows=new TreeMap<>();
        if (map!=null) {
            var it=map.getPropertyIterator();
            int bytes=0;
            while(it.hasNext()) {
                Address a=it.next();String row=map.getString(a);
                if (row==null || row.length()>MAX_RECORD_BYTES || rows.size()>=MAX_ROWS)
                    throw new IllegalStateException("Invalid static service evidence row");
                bytes=Math.addExact(bytes,row.length());
                if (bytes>MAX_BYTES) throw new IllegalStateException("Static service evidence map exceeds bound");
                rows.put(a,row);
            }
        }
        Snapshot result=snapshot(rows);
        if (expectedDigest!=null && !expectedDigest.equals(result.digest()))
            throw new IllegalStateException("Static service evidence digest changed");
        return result;
    }

    static Map<String,Object> analyze(Program p,String scope,boolean dryRun) throws Exception {
        String key=name(scope);
        var identity=FirmwareGuidRelations.identity(p);
        Map<Address,String> rows=new TreeMap<>();
        int[] scanned={0};
        int decompiled=0,failures=0;
        boolean bounded=false;
        long deadline=System.nanoTime()+TimeUnit.SECONDS.toNanos(45);
        var decompiler=new DecompInterface();
        try {
            decompiler.toggleCCode(false);
            if (!decompiler.openProgram(p)) throw new IllegalStateException("Native decompiler initialization failed");
            for (Function f:p.getFunctionManager().getFunctions(true)) {
                if (++scanned[0]>MAX_ITEMS || System.nanoTime()-deadline>=0) {bounded=true;break;}
                boolean relevant=hasRelevantCall(p,f,scanned);
                if (scanned[0]>MAX_ITEMS) {bounded=true;break;}
                if (!relevant) continue;
                if (decompiled>=MAX_FUNCTIONS) {bounded=true;break;}
                decompiled++;
                int seconds=(int)Math.max(1,Math.min(5,TimeUnit.NANOSECONDS.toSeconds(deadline-System.nanoTime())));
                var result=decompiler.decompileFunction(f,seconds,TaskMonitor.DUMMY);
                if (!result.decompileCompleted() || result.getHighFunction()==null) {failures++;continue;}
                var ops=result.getHighFunction().getPcodeOps();
                while(ops.hasNext()) {
                    if (++scanned[0]>MAX_ITEMS || System.nanoTime()-deadline>=0) {bounded=true;break;}
                    PcodeOp op=ops.next();
                    Map<String,Object> row=observation(p,f,op);
                    if (row==null) continue;
                    Address call=op.getSeqnum().getTarget();
                    row.put("program_identity",identity);
                    String text=JsonHelper.toJson(row);
                    String old=rows.putIfAbsent(call,text);
                    if (old!=null && !old.equals(text))
                        throw new IllegalStateException("Ambiguous typed service call at one native instruction");
                    if (rows.size()>MAX_ROWS) throw new IllegalArgumentException("Static service evidence row bound exceeded");
                }
                if (bounded) break;
            }
        } finally { decompiler.dispose(); }
        boolean complete=!bounded && failures==0;
        Snapshot next=snapshot(rows);
        Snapshot old=read(p,scope,null);
        boolean changed=!next.rows().equals(old.rows());
        // Do not replace previously saved evidence with an incomplete scan.
        if (!dryRun && complete && changed) {
            var manager=p.getUsrPropertyManager();
            if (manager.getPropertyMap(key)!=null) manager.removePropertyMap(key);
            if (!rows.isEmpty()) {
                var map=manager.createStringPropertyMap(key);
                for (var row:rows.entrySet()) map.add(row.getKey(),row.getValue());
            }
            read(p,scope,next.digest());
        }
        return JsonHelper.mapOf("success",true,"program_identity",identity,"scope_sha256",scope,
            "dry_run",dryRun,"complete",complete,"bounded",bounded,"decompile_failures",failures,
            "decompiled_functions",decompiled,"observation_count",next.count(),"evidence_sha256",next.digest(),
            "changed",changed,"persisted",!dryRun&&complete,
            "kind","typed_static_service_call","runtime_success_verified",false);
    }

    static List<Map<String,Object>> records(Program p,String scope,String digest) throws Exception {
        List<Map<String,Object>> rows=new ArrayList<>();
        var identity=FirmwareGuidRelations.identity(p);
        for(String row:read(p,scope,digest).rows().values()) {
            var decoded=JsonHelper.parseJson(row);
            if (!"typed_static_service_call".equals(decoded.get("kind")) || !identity.equals(decoded.get("program_identity")))
                throw new IllegalStateException("Static service evidence identity changed");
            rows.add(decoded);
        }
        return rows;
    }
    private FirmwareServiceEvidence() {}
}
