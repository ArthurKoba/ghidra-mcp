package com.xebyte.core;

import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.FunctionDefinition;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.data.Structure;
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
    private static final Map<String,Service> SERVICES = Map.ofEntries(
        Map.entry("EFI_LOCATE_PROTOCOL", new Service("protocol","consumer",0,3,false)),
        Map.entry("EFI_HANDLE_PROTOCOL", new Service("protocol","consumer",1,3,false)),
        Map.entry("EFI_OPEN_PROTOCOL", new Service("protocol","consumer",1,6,false)),
        Map.entry("EFI_INSTALL_PROTOCOL_INTERFACE", new Service("protocol","producer",1,4,false)),
        Map.entry("EFI_PEI_LOCATE_PPI", new Service("ppi","consumer",1,5,false)),
        Map.entry("EFI_PEI_INSTALL_PPI", new Service("ppi","producer",1,2,true)),
        Map.entry("EFI_REINSTALL_PROTOCOL_INTERFACE",new Service("protocol","producer",1,4,false)),
        Map.entry("EFI_CREATE_EVENT_EX",new Service("event_group","observer",4,6,false))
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

    /** The method ABI is explicit and native, not inferred from a GUID.
     * Unknown conventions and incompatible method signatures stay unresolved. */
    private static String abi(Program p,FunctionSignature signature) {
        String cc=p.getDefaultPointerSize()==4?"__cdecl":"__fastcall";
        if (!"windows".equals(p.getCompilerSpec().getCompilerSpecID().toString()) ||
                !cc.equals(signature.getCallingConventionName()) || signature.hasVarArgs() ||
                signature.getArguments().length>16) return null;
        var types=new ArrayList<String>();
        var returnType=signature.getReturnType();
        if(!(unwrap(returnType) instanceof ghidra.program.model.data.VoidDataType) && !abiScalar(p,returnType)) return null;
        types.add(returnType.getPathName()+":"+returnType.getLength());
        for(var arg:signature.getArguments()) {
            if(!abiScalar(p,arg.getDataType())) return null;
            types.add(arg.getDataType().getPathName()+":"+arg.getDataType().getLength());
        }
        return p.getLanguageID()+":"+cc+":"+String.join(";",types);
    }

    private static boolean abiScalar(Program p,DataType type) {
        DataType base=unwrap(type);
        return (base instanceof Pointer && type.getLength()==p.getDefaultPointerSize()) ||
            (base instanceof ghidra.program.model.data.AbstractIntegerDataType &&
                java.util.Set.of(1,2,4,8).contains(type.getLength()));
    }

    private static FunctionDefinition method(DataType type) {
        return unwrap(type) instanceof Pointer ptr && unwrap(ptr.getDataType()) instanceof FunctionDefinition def?def:null;
    }

    private static Map<String,Object> publication(Program p,Address interfaceAddress) {
        var data=p.getListing().getDefinedDataAt(interfaceAddress);
        if(data==null || !(unwrap(data.getDataType()) instanceof Structure structure) ||
            data.getNumComponents()>64 || structure.getLength()>4096) return null;
        var methods=new ArrayList<Map<String,Object>>();
        for(int i=0;i<data.getNumComponents();i++) {
            var component=data.getComponent(i);
            if(component==null || component.getLength()!=p.getDefaultPointerSize()) continue;
            var def=method(component.getDataType());
            if(def==null) continue;
            String key=abi(p,def);
            Address target=pointerValue(component);
            Function f=target==null?null:p.getFunctionManager().getFunctionAt(target);
            if(key==null || f==null || f.isExternal() || f.isThunk() || f.getSignatureSource()==SourceType.DEFAULT ||
                    !key.equals(abi(p,f.getSignature()))) continue;
            var block=p.getMemory().getBlock(target);
            if(block==null || !block.isInitialized() || !block.isExecute() || p.getListing().getInstructionAt(target)==null) continue;
            methods.add(JsonHelper.mapOf("slot_offset",component.getAddress().subtract(interfaceAddress),
                "slot",address(p,component.getAddress()),"target",address(p,target),
                "abi",key,"method",def.getName()));
            if(methods.size()>=16) break;
        }
        if(methods.isEmpty()) return null;
        return JsonHelper.mapOf("interface",address(p,interfaceAddress),"type",structure.getPathName(),
            "size",structure.getLength(),"methods",methods,"kind","typed_static_interface_table");
    }

    private static Varnode strip(Varnode v) {
        for(int i=0;i<8;i++) {
            if(v==null) return null;
            var d=v.getDef();
            if(d==null || !(d.getOpcode()==PcodeOp.COPY || d.getOpcode()==PcodeOp.CAST) ||
                d.getNumInputs()!=1 || d.getInput(0).getSize()!=v.getSize()) return v;
            v=d.getInput(0);
        }
        return null;
    }

    private static boolean ram(Program p,PcodeOp load) {
        return load.getOpcode()==PcodeOp.LOAD && load.getNumInputs()==2 && load.getInput(0).isConstant() &&
            (int)load.getInput(0).getOffset()==p.getAddressFactory().getDefaultAddressSpace().getSpaceID();
    }

    private static boolean callEffect(PcodeOp op,PcodeOp call,Address output) {
        return op.getOpcode()==PcodeOp.INDIRECT && op.getNumInputs()==2 &&
            op.getOutput()!=null && op.getOutput().isAddress() &&
            output.equals(op.getOutput().getAddress()) &&
            op.getSeqnum().getTarget().equals(call.getSeqnum().getTarget()) &&
            op.getInput(1).getOffset()==Integer.toUnsignedLong(call.getSeqnum().getTime());
    }

    /** Restricted single-basic-block use of one exact LocatePpi/LocateProtocol
     * output slot. Other calls or writes between the two invalidate this proof.
     * The result is conditional on successful publication/lookup at runtime.
     */
    private static List<Map<String,Object>> interfaceUses(Program p,Function caller,PcodeOp locate,Address output) {
        var data=p.getListing().getDefinedDataAt(output);
        if(data==null || data.getLength()!=p.getDefaultPointerSize() ||
            !(unwrap(data.getDataType()) instanceof Pointer pointer) ||
            !(unwrap(pointer.getDataType()) instanceof Structure structure) || structure.getLength()>4096 ||
            locate.getParent()==null) return List.of();
        var rows=new ArrayList<Map<String,Object>>();
        var iter=locate.getParent().getIterator();
        boolean after=false;
        var available=java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<PcodeOp,Boolean>());
        int count=0;
        while(iter.hasNext()) {
            if(++count>4096) return List.of();
            var op=iter.next();
            if(op==locate) {after=true;continue;}
            if(!after) continue;
            if(op.getOpcode()==PcodeOp.CALLIND) {
                var dest=strip(op.getInput(0));
                var load=dest==null?null:dest.getDef();
                if(load==null || !ram(p,load) || !available.contains(load)) break;
                Varnode addr=strip(load.getInput(1));
                if(addr==null) break;
                long offset=0;
                var add=addr.getDef();
                if(add!=null && (add.getOpcode()==PcodeOp.PTRSUB || add.getOpcode()==PcodeOp.INT_ADD) &&
                        add.getNumInputs()==2 && add.getInput(1).isConstant()) {
                    offset=add.getInput(1).getOffset();addr=strip(add.getInput(0));
                }
                if(addr==null || offset<0 || offset>=structure.getLength()) break;
                // Native high pcode can represent the global pointer as a RAM
                // input value or an explicit LOAD from the exact output slot.
                boolean from=false;
                if(addr.isAddress() && addr.getAddress().equals(output) &&
                    addr.getSize()==p.getDefaultPointerSize() &&
                    (addr.getDef()==null || callEffect(addr.getDef(),locate,output))) {
                    var first=locate.getSeqnum().getTarget();
                    var last=load.getSeqnum().getTarget();
                    var refs=p.getReferenceManager().getReferencesTo(output);
                    int inspected=0;
                    while(refs.hasNext() && ++inspected<=4096) {
                        var ref=refs.next();
                        var read=ref.getFromAddress();
                        if(ref.getReferenceType().isRead() && read.compareTo(first)>0 && read.compareTo(last)<=0 &&
                            read.compareTo(locate.getParent().getStart())>=0 && read.compareTo(locate.getParent().getStop())<=0) from=true;
                    }
                    if(inspected>4096) from=false;
                }
                var fromLoad=addr.getDef();
                if(!from && fromLoad!=null && ram(p,fromLoad) && available.contains(fromLoad))
                    from=output.equals(constantAddress(p,fromLoad.getInput(1)));
                if(!from) break;
                var field=structure.getComponentAt((int)offset);
                var def=field==null?null:method(field.getDataType());
                if(def==null || field.getOffset()!=offset || field.getLength()!=p.getDefaultPointerSize() ||
                    op.getNumInputs()!=def.getArguments().length+1) break;
                String key=abi(p,def);
                var actual=dest.getHigh()==null?null:method(dest.getHigh().getDataType());
                if(actual==null || key==null || !key.equals(abi(p,actual))) break;
                var insn=p.getListing().getInstructionAt(op.getSeqnum().getTarget());
                if(key!=null && insn!=null && insn.getFlowType().isCall() && insn.getFlowType().isComputed() &&
                        caller.getBody().contains(insn.getAddress())) {
                    rows.add(JsonHelper.mapOf("kind","conditional_located_interface_method",
                        "output_slot",address(p,output),"call",address(p,insn.getAddress()),
                        "slot_offset",offset,"type",structure.getPathName(),"size",structure.getLength(),
                        "abi",key,"method",def.getName(),"runtime_success_verified",false));
                }
                break;
            }
            // INDIRECT is the decompiler's SSA call-effect marker, not a
            // native intervening store. Only accept the marker of this call
            // or of the subsequent computed call at its own instruction.
            if(op.getOpcode()==PcodeOp.INDIRECT) {
                if(callEffect(op,locate,output)) {available.add(op);continue;}
                var at=p.getListing().getInstructionAt(op.getSeqnum().getTarget());
                if(at!=null && at.getFlowType().isCall() && at.getFlowType().isComputed()
                    && op.getSeqnum().getTarget().compareTo(locate.getSeqnum().getTarget())>0) continue;
                break;
            }
            if(op.getOpcode()==PcodeOp.CALL || op.getOpcode()==PcodeOp.STORE ||
                (op.getOutput()!=null && op.getOutput().isAddress() &&
                    op.getOutput().getAddress().getAddressSpace().equals(p.getAddressFactory().getDefaultAddressSpace()))) break;
            available.add(op);
        }
        return rows;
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
        Address published=null,output=null;
        if ("EFI_PEI_INSTALL_PPI".equals(signature.name()))
            published=pointerValue(field(definedAt(p,argument,"EFI_PEI_PPI_DESCRIPTOR"),"Ppi"));
        else if ("EFI_INSTALL_PROTOCOL_INTERFACE".equals(signature.name()) ||
                 "EFI_REINSTALL_PROTOCOL_INTERFACE".equals(signature.name()))
            published=constantAddress(p,op.getInput(4));
        else if ("EFI_PEI_LOCATE_PPI".equals(signature.name())) output=constantAddress(p,op.getInput(5));
        else if ("EFI_LOCATE_PROTOCOL".equals(signature.name())) output=constantAddress(p,op.getInput(3));
        if(published!=null) {
            var table=publication(p,published);
            if(table!=null) row.put("interface_publication",table);
        }
        if(output!=null) {
            var uses=interfaceUses(p,caller,op,output);
            if(!uses.isEmpty()) row.put("interface_uses",uses);
        }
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
